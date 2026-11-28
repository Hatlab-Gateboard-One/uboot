// SPDX-License-Identifier: GPL-2.0+
/*
 * Web recovery page: one page from which a browser can flash the
 * firmware, replace U-Boot, back up and restore the factory data, or
 * boot an image straight out of RAM -- without a serial console and
 * without a TFTP server on the other machine.
 *
 * The structure and several hard-won details follow the Airoha Web
 * U-Boot by Loong <1031313955@qq.com> (net/httpd.c in
 * https://github.com/Loong1996/immortalwrt, GPL-2.0+): a request is
 * classified in on_rcv_nxt_update() rather than in rx(), an upload
 * lands at $loadaddr through the rx() stream offset and is written
 * from where it landed, the write runs one step per net_loop() timeout
 * so that the page can follow it, and the DHCP server below is a port
 * of that file's.
 *
 * Built on net/tcp.c, which holds exactly one stream.  One connection
 * is served at a time, every buffer here belongs to that one
 * connection, and the page queues its requests.
 */

#include <command.h>
#include <env.h>
#include <env_internal.h>
#include <event.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/libfdt.h>
#include <linux/mtd/mtd.h>
#include <linux/string.h>
#include <linux/types.h>
#include <clk.h>
#include <dm.h>
#include <dm/uclass.h>
#include <dt-bindings/clock/mt7621-clk.h>
#include <mapmem.h>
#include <membuf.h>
#include <mtd.h>
#include <net.h>
#include <net/tcp.h>
#include <search.h>
#include <asm/cache.h>
#include <asm/global_data.h>
#include <asm/unaligned.h>
#include <u-boot/crc.h>
#include <ubi_uboot.h>
#include <version_string.h>
#include <vsprintf.h>

#include "httpd_page.h"

DECLARE_GLOBAL_DATA_PTR;

#define HTTPD_PORT		80
#define WEB_VERSION		"0.1"
/*
 * Bumped whenever a default environment variable this feature relies on
 * changes; httpd_env_refresh() puts the new defaults on a board whose
 * saved environment predates them.
 */
#define WEB_ENVVER		"1"

/* Variables this feature introduces. */
#define ENV_IP			"web_uboot_ipaddr"
#define ENV_MASK		"web_uboot_netmask"
#define ENV_DHCP		"web_uboot_dhcp"
#define ENV_DHCP_GW		"web_uboot_dhcp_gw"
#define ENV_ENVVER		"web_uboot_envver"
#define ENV_BOOTREQ		"web_uboot_boot"
/*
 * The board's own variables, with compiled-in values for a board whose
 * saved environment does not have them: a rescue tool must not depend
 * on what is in flash.
 */
#define ENV_EWDT		"ewdt_disable"
#define ENV_UBI_PART		"ubi_part"
#define ENV_UBI_MTD		"ubi_mtd"
#define ENV_VOL_KERNEL		"ubi_volume_kernel"
#define ENV_VOL_ROOTFS		"ubi_volume_rootfs"
#define ENV_VOL_DATA		"ubi_volume_data"
#define ENV_VOL_DATA_SIZE	"ubi_volume_data_size"
#define ENV_ROOTFS_INDEX	"ubi_volume_rootfs_index"
#define ENV_BOOTARGS		"bootargs_template"
/*
 * VID-header offset for "ubi part", when set: boards whose UBI is
 * mounted with a non-default one, and the sandbox NAND emulator,
 * which allows one program per page like real NAND but no subpage
 * writes.
 */
#define ENV_VID_OFF		"web_uboot_vid_off"

#define HEAD_SZ			1024	/* start of a request, kept for parsing */
#define RESP_MAX		8192
#define HDR_MAX			256	/* room in front of a response body */
#define MAX_PARTS		8
#define PART_NAME_MAX		24
#define VOL_NAME_MAX		(UBI_VOL_NAME_MAX + 1)
/*
 * libfdt wants a FIT on an 8-byte boundary, and a NAND layer may read
 * the buffer with wider-than-byte accesses; a part lands wherever the
 * form data put it.
 */
#define FLASH_ALIGN		64
/* Room for the stack, which grows down from where U-Boot's own data
 * ends, between an upload and that data. */
#define UPLOAD_MARGIN		(4 << 20)
#define WR_LOG_SZ		4096
#define TICK_MS			120
/*
 * A step is announced one tick before it runs, so that the page can say
 * what the board is doing before the board stops answering, and then
 * waits until a /wr answer has carried the announcement out.
 */
#define WR_HOLD_MS		1500
#define WR_GRACE_MS		250
/* How long an answered /reboot, /boot or try-boot keeps the network
 * loop up, for its FIN to be acknowledged. */
#define ACT_GRACE_MS		400
#define VERIFY_CHUNK		(64 << 10)
#define DUMP_WIN		(64 << 10)
#define DUMP_HDR_MAX		384
#define DUMP_ALIGN		4096

#define LEGACY_IMG_MAGIC	0x27051956	/* include/image.h */
#define FIT_MAGIC		0xd00dfeed
#define SQUASHFS_MAGIC		0x73717368	/* "hsqs" */
/* Where the TPL of this SoC keeps { magic, length }, in native order */
#define MT7621_TPL_OFF		0x40
#define MT7621_TPL_MAGIC	0x31323637	/* "7621" */

enum conn_kind {
	C_NONE = 0,	/* request line not complete yet */
	C_PAGE, C_INFO, C_PING, C_LOG, C_ENV, C_ENVRESET, C_WR,
	C_CONSOLE,
	C_DUMP, C_DUMPINFO, C_REBOOT, C_BOOT,
	C_POST,		/* an upload being received */
	C_DRAIN,	/* answered; swallow whatever is still coming */
};

enum act {
	ACT_NONE = 0, ACT_REBOOT, ACT_BOOT, ACT_TRY,
};

static enum conn_kind conn;
static const char *reply;	/* what tx() sends, headers included */
static u32 reply_len;
static int act_pending;		/* what to do once the answer is out */
static char req_qs[192];	/* query string of the request being served */

static char resp[RESP_MAX];
static int resp_ofs, resp_ovf;

static char page_buf[HTTPD_PAGE_MAX];
static int wdt_off;		/* the board watchdog is off, or there is none */

/* ---- upload: one at a time, staged at $loadaddr ---- */

struct upart {
	char	name[PART_NAME_MAX];
	ulong	addr;		/* payload, FLASH_ALIGN-aligned */
	u32	size;
};

static struct upart	uparts[MAX_PARTS];
/* The two members a sysupgrade container unpacks into. */
static struct upart	su_kernel, su_rootfs;
static int		nuparts;
static ulong		up_base, up_limit;
static int	up_active, up_claimed, up_parsed, up_failed;
static u32	up_body;		/* stream offset of the first body byte */
static u32	up_total;		/* headers + Content-Length */
static char	up_bound[80];	/* "\r\n--" + boundary */
static int	up_bound_len;
static char	req_head[HEAD_SZ + 1];

/* ---- the write, one step at a time ---- */

enum job_type { JOB_NONE, JOB_FW, JOB_TRY, JOB_BIOS, JOB_RAW };
enum job_state { JOB_IDLE, JOB_READY, JOB_RUN };
enum step_id {
	S_WDT, S_ATTACH, S_FORMAT, S_RECREATE, S_WRITE_VOL, S_VERIFY_VOL,
	S_WRITE_NOR, S_VERIFY_NOR,
};

struct step {
	enum step_id	id;
	const char	*vol;		/* volume or partition name */
	struct upart	*file;		/* where the payload is, if any */
	int		kernel;		/* the kernel volume: static */
};

struct job {
	enum job_type	type;
	enum job_state	state;
	int		result;		/* 1 written, -1 failed, 0 none yet */
	int		keep;		/* firmware: leave rootfs_data alone */
	struct upart	*kernel, *rootfs, *image;
	char		kvol[VOL_NAME_MAX], rvol[VOL_NAME_MAX];
	char		cmd[256];
	struct step	steps[8];
	int		nsteps, cur, said;
	char		why[8];		/* why a step failed, as the page knows it */
};

static struct job	job;

static char	wr_log[WR_LOG_SZ];
static int	wr_used, wr_full;
static int	wr_hold, wr_sent;
static ulong	wr_hold_t0, wr_sent_t;

static u8	verify_buf[VERIFY_CHUNK] __aligned(ARCH_DMA_MINALIGN);

/* ---- backup download ---- */

static u8	dump_buf[DUMP_HDR_MAX + DUMP_WIN] __aligned(ARCH_DMA_MINALIGN);
static int	dump_active, dump_is_vol;
static char	dump_what[VOL_NAME_MAX];
static ulong	dump_base;	/* offset in the volume or partition */
static u32	dump_len;	/* bytes of data, headers not included */
static u32	dump_total;	/* the whole response */
static int	dump_hdr_len;
static u32	dump_w0, dump_wlen;	/* data offset of the window, and its length */
static u32	dump_crc, dump_crc_pos;
static int	dump_crc_ok;
/* What /dumpinfo reports about the latest download. */
static u32	dump_seq, dump_crc_out;
static int	dump_delivered_ok;
static char	dump_name[64];

/* ---- console record ---- */

#if IS_ENABLED(CONFIG_CONSOLE_RECORD)
static char	log_buf[CONFIG_CONSOLE_RECORD_OUT_SIZE + 512];
#endif

/* ---- DHCP ---- */

#define DHCP_SERVER_PORT	67
#define DHCP_CLIENT_PORT	68
#define DHCP_MAGIC		0x63825363
#define DHCP_DISCOVER		1
#define DHCP_OFFER		2
#define DHCP_REQUEST		3
#define DHCP_DECLINE		4
#define DHCP_ACK		5
#define DHCP_NAK		6
#define DHCP_MIN_LEN		240
#define DHCP_LEASE_SECS		3600

static int		dhcp_on;
static struct in_addr	dhcp_client_ip;

/*
 * ---- small helpers --------------------------------------------------------
 */

/* A variable's value, or the build's own when the environment has no value. */
static const char *env_or(const char *name, const char *dflt)
{
	const char *s = env_get(name);

	return s && *s ? s : dflt;
}

static ulong env_or_hex(const char *name, ulong dflt)
{
	const char *s = env_get(name);
	ulong v;

	if (!s || !*s || strict_strtoul(s, 16, &v))
		return dflt;

	return v;
}

static const char *ubi_part_name(void)
{
	return env_or(ENV_UBI_PART, CONFIG_HTTPD_UBI_PART);
}

/*
 * Find the first needle in hay, or -1.  Horspool for needles long
 * enough to profit from it: the multipart boundary is searched for
 * across a whole upload, and a memcmp at every offset is seconds of
 * nothing else happening.  (Airoha Web U-Boot)
 */
static int mem_find(const char *hay, int hlen, const char *needle, int nlen)
{
	const u8 *h = (const u8 *)hay, *nd = (const u8 *)needle;
	u8 skip[256];
	int i, last;

	if (nlen <= 0 || hlen < nlen)
		return -1;

	if (nlen < 8 || nlen > 255) {
		for (i = 0; i <= hlen - nlen; i++)
			if (h[i] == nd[0] && !memcmp(h + i, nd, nlen))
				return i;
		return -1;
	}

	last = nlen - 1;
	memset(skip, nlen, sizeof(skip));
	for (i = 0; i < last; i++)
		skip[nd[i]] = last - i;

	for (i = 0; i <= hlen - nlen; i += skip[h[i + last]])
		if (h[i + last] == nd[last] && !memcmp(h + i, nd, last))
			return i;

	return -1;
}

/* One value out of "a=1&b=2"; 0 when the key is not there. */
static int qs_get(const char *qs, const char *key, char *out, int max)
{
	int n = strlen(key);
	const char *p = qs;

	while (*p) {
		const char *amp = strchr(p, '&');
		int len = amp ? amp - p : (int)strlen(p);

		if (len > n + 1 && !strncmp(p, key, n) && p[n] == '=') {
			int v = len - n - 1;

			if (v > max - 1)
				v = max - 1;
			memcpy(out, p + n + 1, v);
			out[v] = '\0';

			return 1;
		}
		if (!amp)
			break;
		p = amp + 1;
	}

	return 0;
}

/* A query value as a number; decimal unless it has an 0x prefix. */
static int qs_num(const char *qs, const char *key, ulong *out)
{
	char s[24];

	if (!qs_get(qs, key, s, sizeof(s)))
		return 0;

	return !strict_strtoul(s, 0, out);
}

/*
 * The MTD partition of that name, looked up for the duration of one
 * operation: partitions are re-created whenever "mtdparts" is touched,
 * so no pointer to one is kept.
 */
static struct mtd_info *mtd_open(const char *name)
{
	struct mtd_info *m;

	mtd_probe_devices();
	m = get_mtd_device_nm(name);

	return IS_ERR(m) ? NULL : m;
}

/*
 * ---- building a response --------------------------------------------------
 *
 * Every reply is assembled in whole before any of it goes out, into
 * resp[] or a buffer of its own, and tx() hands out pieces of that.
 * Sound only because there is never a second connection: a buffer is
 * not rebuilt until the next request is classified, by which time the
 * previous reply has been acknowledged in full.
 */

static void resp_begin(void)
{
	resp_ofs = HDR_MAX;
	resp_ovf = 0;
}

static void resp_vprintf(const char *fmt, va_list ap)
{
	int n, room = sizeof(resp) - resp_ofs;

	if (resp_ovf)
		return;
	n = vsnprintf(resp + resp_ofs, room, fmt, ap);
	if (n >= room) {
		resp[resp_ofs] = '\0';
		resp_ovf = 1;
		return;
	}
	resp_ofs += n;
}

static void resp_printf(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	resp_vprintf(fmt, ap);
	va_end(ap);
}

/* A string as JSON: quoted, with what would end it early escaped. */
static void resp_json(const char *s)
{
	resp_printf("\"");
	for (; s && *s; s++) {
		unsigned char c = *s;

		if (c == '"' || c == '\\')
			resp_printf("\\%c", c);
		else if (c < 0x20)
			resp_printf("\\u%04x", c);
		else
			resp_printf("%c", c);
	}
	resp_printf("\"");
}

static void resp_end(int code, const char *reason, const char *type)
{
	int body = resp_ofs - HDR_MAX;
	int hdr;

	if (resp_ovf) {
		resp_begin();
		resp_printf("reply too large\n");
		body = resp_ofs - HDR_MAX;
		code = 500;
		reason = "Internal Server Error";
		type = "text/plain";
	}
	/* The body was built behind HDR_MAX free bytes; put the header there. */
	hdr = snprintf(resp, HDR_MAX + 1,
		       "HTTP/1.0 %d %s\r\n"
		       "Content-Type: %s\r\n"
		       "Content-Length: %d\r\n"
		       "Cache-Control: no-store\r\n"
		       "Connection: close\r\n"
		       "\r\n", code, reason, type, body);
	memmove(resp + hdr, resp + HDR_MAX, body);
	reply = resp;
	reply_len = hdr + body;
}

static void reply_text(int code, const char *reason, const char *fmt, ...)
{
	va_list ap;

	resp_begin();
	va_start(ap, fmt);
	resp_vprintf(fmt, ap);
	va_end(ap);
	resp_end(code, reason, "text/plain; charset=utf-8");
}

static void reply_json(int code, const char *reason, const char *fmt, ...)
{
	va_list ap;

	resp_begin();
	va_start(ap, fmt);
	resp_vprintf(fmt, ap);
	va_end(ap);
	resp_end(code, reason, "application/json");
}

/* An upload turned away; the page shows "err" next to its progress bar. */
static void reject(const char *fmt, ...)
{
	char why[160];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(why, sizeof(why), fmt, ap);
	va_end(ap);
	if (n >= (int)sizeof(why))
		why[sizeof(why) - 1] = '\0';
	printf("httpd: refusing upload: %s\n", why);

	up_failed = 1;
	resp_begin();
	resp_printf("{\"ok\":0,\"err\":");
	resp_json(why);
	resp_printf("}");
	resp_end(400, "Bad Request", "application/json");
}

static void busy_reply(void)
{
	reply_json(503, "Service Unavailable",
		   "{\"ok\":0,\"err\":\"the device is busy, try again shortly\"}");
}

/* True while the staging area or the only stream is taken. */
static int httpd_busy(void)
{
	return up_active || job.state != JOB_IDLE || dump_active;
}

static const char *job_state(void)
{
	if (job.state == JOB_RUN)
		return "run";
	if (job.result < 0)
		return "fail";
	if (job.result > 0)
		return "ok";

	return "idle";
}

/* The CPU clock, as the boot banner reports it; 0 when there is no
 * mt7621 clock driver in this build (the sandbox). */
static int cpu_mhz(void)
{
#if IS_ENABLED(CONFIG_SOC_MT7621)
	struct udevice *dev;
	struct clk clk;

	if (uclass_get_device_by_driver(UCLASS_CLK, DM_DRIVER_GET(mt7621_clk),
					&dev))
		return 0;
	clk.dev = dev;
	clk.id = MT7621_CLK_CPU;
	return clk_get_rate(&clk) / 1000000;
#else
	return 0;
#endif
}

/*
 * ---- GET /info ------------------------------------------------------------
 *
 * What the page shows about the board, read each time it is asked.
 * Nothing about the board is compiled into the page.
 */

static void info_reply(void)
{
	struct mtd_info *m;
	struct ubi_device *ubi;
	u8 mac[6] = {};
	const char *model;
	int first, i, cpu = cpu_mhz();

	eth_env_get_enetaddr("ethaddr", mac);
	model = fdt_getprop(gd->fdt_blob, 0, "model", NULL);

	resp_begin();
	resp_printf("{\"ver\":");
	resp_json(WEB_VERSION);
	resp_printf(",\"uboot\":");
	resp_json(version_string);
	resp_printf(",\"model\":");
	resp_json(model);
	resp_printf(",\"ram\":%lu,\"up\":%lu,\"uploadmax\":%lu,\"wdt\":%d,",
		    (ulong)gd->ram_size, get_timer(0), up_limit, wdt_off);
	if (cpu)
		resp_printf("\"cpu\":%d,", cpu);

	resp_printf("\"mac\":\"%pM\",\"ip\":", mac);
	resp_json(env_get("ipaddr"));
	resp_printf(",\"mask\":");
	resp_json(env_get("netmask"));
	resp_printf(",\"client\":\"%pI4\",\"dhcp\":%d,\"mtd\":[",
		    &dhcp_client_ip, dhcp_on);

	first = 1;
	mtd_probe_devices();
	mtd_for_each_device(m) {
		resp_printf("%s{\"name\":", first ? "" : ",");
		resp_json(m->name);
		resp_printf(",\"size\":%lu,\"erase\":%lu,\"off\":%lu,\"part\":%d}",
			    (ulong)m->size, (ulong)m->erasesize,
			    (ulong)m->offset, mtd_is_partition(m));
		first = 0;
	}

	resp_printf("],\"ubi\":");
	ubi = ubi_get_device(0);
	if (!ubi && !ubi_part(ubi_part_name(), NULL))
		ubi = ubi_get_device(0);	/* first visit: attach */
	if (!ubi) {
		resp_printf("null");
	} else {
		resp_printf("{\"avail\":%lld,\"vols\":[",
			    (long long)ubi->avail_pebs * ubi->leb_size);
		first = 1;
		for (i = 0; i < ubi->vtbl_slots; i++) {
			struct ubi_volume *vol = ubi->volumes[i];

			if (!vol || vol->vol_id >= UBI_INTERNAL_VOL_START)
				continue;
			resp_printf("%s{\"name\":", first ? "" : ",");
			resp_json(vol->name);
			resp_printf(",\"size\":%lld,\"used\":%lld,\"type\":\"%s\"}",
				    (long long)vol->reserved_pebs * vol->usable_leb_size,
				    vol->used_bytes,
				    vol->vol_type == UBI_STATIC_VOLUME ?
				    "static" : "dynamic");
			first = 0;
		}
		resp_printf("]}");
		ubi_put_device(ubi);
	}

	resp_printf(",\"vols\":{\"kernel\":");
	resp_json(env_or(ENV_VOL_KERNEL, CONFIG_HTTPD_VOL_KERNEL));
	resp_printf(",\"rootfs\":");
	resp_json(env_or(ENV_VOL_ROOTFS, CONFIG_HTTPD_VOL_ROOTFS));
	resp_printf(",\"data\":");
	resp_json(env_or(ENV_VOL_DATA, CONFIG_HTTPD_VOL_DATA));
	resp_printf("},\"parts\":{\"uboot\":");
	resp_json(CONFIG_HTTPD_PART_UBOOT);
	resp_printf(",\"factory\":");
	resp_json(CONFIG_HTTPD_PART_FACTORY);
	resp_printf(",\"env\":");
	resp_json(CONFIG_HTTPD_PART_ENV);
	resp_printf("}}");
	resp_end(200, "OK", "application/json");
}

/* Two numbers of work, polled every few seconds: is the server
 * answering, and how long has this U-Boot been up.  Uptime rather than
 * a token because it answers a second question for free -- when it goes
 * backwards the board rebooted underneath the page.  (Airoha Web U-Boot) */
static void ping_reply(void)
{
	reply_json(200, "OK",
		   "{\"up\":%lu,\"busy\":%d,\"st\":\"%s\",\"ovf\":%d,\"seq\":%u}",
		   get_timer(0), httpd_busy(), job_state(),
		   IS_ENABLED(CONFIG_CONSOLE_RECORD) &&
		   (gd->flags & GD_FLG_RECORD_OVF) ? 1 : 0, dump_seq);
}

/*
 * ---- GET /log?from=N ------------------------------------------------------
 *
 * The console record.  Without "from" it is the whole record; with it
 * the answer is one line saying how far it reaches, then only what is
 * new.  The record is read, not consumed, so it is always the output
 * since boot, up to its size.
 */
static void log_reply(void)
{
#if IS_ENABLED(CONFIG_CONSOLE_RECORD)
	struct membuf copy = *(struct membuf *)&gd->console_out;
	char from[24], first;
	ulong skip = 0;
	char *data;
	int n, len, i, tail;

	n = HDR_MAX;
	/* The record is a ring, so it can take two calls to get all of it. */
	for (i = 0; i < 2; i++) {
		len = membuf_getraw(&copy, sizeof(log_buf) - n - 64, true,
				    &data);
		if (len <= 0)
			break;
		memcpy(log_buf + n, data, len);
		n += len;
	}

	if (qs_get(req_qs, "from", from, sizeof(from)))
		skip = dectoul(from, NULL);
	if (skip > (ulong)(n - HDR_MAX))
		skip = n - HDR_MAX;
	tail = n - HDR_MAX - (int)skip;

	/*
	 * The text cannot move: the page decodes each answer on its own, so
	 * it is read backwards from the end and the offset line put in the
	 * room in front.
	 */
	memmove(log_buf + HDR_MAX + 24, log_buf + HDR_MAX + skip, tail);
	len = snprintf(log_buf + HDR_MAX, 25, "%lu\n", skip + tail);
	memmove(log_buf + HDR_MAX + len, log_buf + HDR_MAX + 24, tail);
	tail += len;

	/*
	 * The header goes in front of that.  It would overwrite the first
	 * byte with its terminator, which is saved and put back.
	 */
	first = log_buf[HDR_MAX];
	len = snprintf(log_buf, HDR_MAX + 1,
		       "HTTP/1.0 200 OK\r\n"
		       "Content-Type: text/plain; charset=utf-8\r\n"
		       "Content-Length: %d\r\n"
		       "Cache-Control: no-store\r\n"
		       "Connection: close\r\n"
		       "\r\n", tail);
	log_buf[HDR_MAX] = first;
	memmove(log_buf + len, log_buf + HDR_MAX, tail);
	reply = log_buf;
	reply_len = len + tail;
#else
	reply_text(404, "Not Found",
		   "this U-Boot was built without CONFIG_CONSOLE_RECORD\n");
#endif
}

/*
 * ---- GET /env -------------------------------------------------------------
 *
 * The environment, read only.  A board that will not boot usually has a
 * bootcmd somebody edited by hand, and without a serial console there
 * is no way to see it.  Editing is deliberately not offered: one wrong
 * bootcmd from a page whose whole purpose is rescuing a board that will
 * not boot is a bad trade.  The one write is /envreset below.
 */
static void env_reply(void)
{
	char *envs = NULL;
	ssize_t len;

	len = hexport_r(&env_htab, '\n', H_MATCH_KEY | H_MATCH_IDENT,
			&envs, 0, 0, NULL);
	resp_begin();
	if (len > 0)
		resp_printf("%s", envs);
	free(envs);
	resp_end(200, "OK", "text/plain; charset=utf-8");
}

/* Everything back to the defaults, saved.  The MAC address is kept: it
 * is the one value a board may hold that the defaults do not have. */
static void envreset_reply(void)
{
	u8 mac[6];
	int have_mac = eth_env_get_enetaddr("ethaddr", mac);
	int ret;

	ret = run_command("env default -a", 0);
	if (!ret && have_mac)
		eth_env_set_enetaddr("ethaddr", mac);
	if (!ret && env_save())
		ret = 1;

	if (ret)
		reply_text(500, "Internal Server Error",
			   "resetting the environment failed, see the console\n");
	else
		reply_text(200, "OK", "ok defaults saved\n");
}

/*
 * ---- POST /console --------------------------------------------------------
 *
 * A serial console in the browser: the body is one command line, the
 * answer is whatever the command printed.  Output is captured by
 * swapping the console record for a scratch buffer for the duration of
 * the command -- the serial port itself keeps printing it live, and the
 * /log stream resumes untouched afterwards, since the real record never
 * saw it.
 *
 * Runs to completion before the reply is sent, so a command that never
 * returns (bootm, reset, httpd itself) never sends one.  Network
 * commands re-enter the net loop and drop this connection; the server
 * comes back around afterwards.
 */
#define CON_BUF_SZ	4096
#define CON_CMD_MAX	512

static char con_buf[CON_BUF_SZ];

static void console_parse(u32 got)
{
	char hdr[HEAD_SZ + 1];
	const char *base = map_sysmem(up_base, got);
	const char *p;
	ulong clen;
	int n, hdr_end;

	n = got < HEAD_SZ ? got : HEAD_SZ;
	memcpy(hdr, base, n);
	hdr[n] = '\0';

	hdr_end = mem_find(hdr, n, "\r\n\r\n", 4);
	if (hdr_end < 0) {
		if (n >= HEAD_SZ)
			reject("request headers are longer than the %d bytes this server reads",
			       HEAD_SZ);

		return;
	}
	hdr_end += 4;

	p = strstr(hdr, "Content-Length:");
	if (!p) {
		reject("missing Content-Length");

		return;
	}
	p += 15;
	while (*p == ' ' || *p == '\t')
		p++;
	clen = dectoul(p, NULL);
	if (!clen || clen > CON_CMD_MAX) {
		reject("the command is empty or longer than %d bytes", CON_CMD_MAX);

		return;
	}

	up_body = hdr_end;
	up_total = hdr_end + clen;
	up_parsed = 1;
}

static void console_reply(void)
{
	struct membuf after = *(struct membuf *)&gd->console_out;
	char cmd[CON_CMD_MAX + 1];
	u32 len = up_total - up_body;
	int had, k, skip;
	char *data;

	memcpy(cmd, map_sysmem(up_base + up_body, len), len);
	cmd[len] = '\0';

	/* What the record already held, before the command runs. */
	had = membuf_avail(&after);

	run_command(cmd, 0);

	/*
	 * A copy of the record now, not the live one: nothing consumes it
	 * (/log reads a copy too), so everything the command printed is
	 * simply the bytes past the first `had`.  Skip them and read the
	 * rest out, in the two installments a ring may need.
	 */
	after = *(struct membuf *)&gd->console_out;
	resp_begin();
	for (k = 0; k < 6; k++) {
		int want = skip ? skip : sizeof(resp) - resp_ofs - 16;
		int got_ = membuf_getraw(&after, want, true, &data);

		if (got_ <= 0)
			break;
		if (skip) {
			skip -= got_;

			continue;
		}
		memcpy(resp + resp_ofs, data, got_);
		resp_ofs += got_;
	}
	resp_end(200, "OK", "text/plain; charset=utf-8");
}

/*
 * ---- GET /wr?from=N -------------------------------------------------------
 *
 * How far the write has got.  Same shape as /log?from=: the first line
 * is the new offset and the state, then the text after the one asked
 * for.  The board answers nothing while a volume is being written, so
 * the page polls and simply misses some; every line stands on its own,
 * and the offset it is told is the offset of what it actually got.
 *
 * The text is a list of steps in the device's own words, one line each:
 *
 *   s <step> <what>      a step is starting
 *   r <step> <what> <ms> it is done, and how long it took
 *   f <step> <what> <why> it failed, and which way: wdt, cmd, io, verify
 *   o <text>             a note: what was uploaded, with which options
 *
 * The page has the translations; the device only ever prints English.
 */
static void wr_reset(void)
{
	wr_used = 0;
	wr_full = 0;
	wr_log[0] = '\0';
	wr_hold = 0;
	wr_sent = 0;
}

/*
 * Append only: the page reads from a byte offset it remembers, so what
 * is already there can never move.  A full buffer drops the line rather
 * than shifting the rest, and whole lines only -- half of one would be
 * a line that says something else.
 */
static void wr_vprintf(const char *fmt, va_list ap)
{
	int room = WR_LOG_SZ - wr_used, n;

	if (wr_full)
		return;
	n = vsnprintf(wr_log + wr_used, room, fmt, ap);
	if (n >= room) {
		wr_log[wr_used] = '\0';
		wr_full = 1;
	}
}

static void wr_printf(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	wr_vprintf(fmt, ap);
	va_end(ap);
}

/* Whether the step just announced should wait for the page to hear of it. */
static int wr_holding(void)
{
	if (!wr_hold)
		return 0;
	if ((wr_sent >= wr_hold && get_timer(wr_sent_t) >= WR_GRACE_MS) ||
	    get_timer(wr_hold_t0) >= WR_HOLD_MS) {
		wr_hold = 0;

		return 0;
	}

	return 1;
}

static void wr_reply(void)
{
	char from[24];
	int skip = 0, room, cap;

	if (qs_get(req_qs, "from", from, sizeof(from)))
		skip = dectoul(from, NULL);
	if (skip < 0 || skip > wr_used)
		skip = wr_used;

	room = wr_used - skip;
	cap = RESP_MAX - HDR_MAX - 32;
	if (room > cap) {
		room = cap;
		while (room > 0 && wr_log[skip + room - 1] != '\n')
			room--;
		if (!room)
			room = cap;
	}
	if (skip + room > wr_sent) {
		wr_sent = skip + room;
		wr_sent_t = get_timer(0);
	}

	resp_begin();
	resp_printf("%d %s\n", skip + room, job_state());
	if (room > 0) {
		memcpy(resp + resp_ofs, wr_log + skip, room);
		resp_ofs += room;
	}
	resp_end(200, "OK", "text/plain; charset=utf-8");
}

/*
 * ---- GET /dump ------------------------------------------------------------
 *
 * A partition or a UBI volume, as a file: the factory data is worth a
 * copy before anything is written, and once the system on the board no
 * longer starts there is no other way to get one.
 *
 * It streams.  Only a window is held and it is refilled as the browser
 * drains it, so one click is one file whatever the size.  tx() is a
 * pull at an arbitrary offset, which is just the shape this needs: a
 * retransmit inside the window is a memcpy.  (Airoha Web U-Boot)
 */

/* One window of the data, starting at data offset @off. */
static int dump_read(u8 *buf, u32 off, u32 n)
{
	struct mtd_info *m;
	size_t rl = 0;
	int ret;

	if (dump_is_vol)
		return ubi_volume_read(dump_what, buf, dump_base + off, n);

	m = mtd_open(dump_what);
	if (!m)
		return -1;
	ret = mtd_read(m, dump_base + off, n, &rl, buf);
	put_mtd_device(m);
	/* A corrected bit-flip is a read that worked. */

	return (ret && ret != -EUCLEAN) || rl != n ? -1 : 0;
}

static int dump_refill(u32 off)
{
	u32 n = dump_len - off;

	if (off > DUMP_ALIGN - 1)
		off &= ~(DUMP_ALIGN - 1);
	n = dump_len - off;
	if (n > DUMP_WIN)
		n = DUMP_WIN;
	if (dump_read(dump_buf + DUMP_HDR_MAX, off, n))
		return -1;

	/*
	 * The checksum covers the bytes that actually went out, so it is
	 * folded in on the forward pass alone: a window read out of order
	 * or again makes it unknown rather than wrong.
	 */
	if (dump_crc_ok && off == dump_crc_pos) {
		dump_crc = crc32(dump_crc, dump_buf + DUMP_HDR_MAX, n);
		dump_crc_pos = off + n;
	} else {
		dump_crc_ok = 0;
	}
	dump_w0 = off;
	dump_wlen = n;

	return 0;
}

static int dump_tx(u32 off, void *buf, int maxlen)
{
	uchar *out = buf;
	int done = 0;

	while (done < maxlen && off < dump_total) {
		u32 n;

		if (off < (u32)dump_hdr_len) {
			n = dump_hdr_len - off;
			if (n > (u32)(maxlen - done))
				n = maxlen - done;
			memcpy(out + done, dump_buf + off, n);
		} else {
			u32 d = off - dump_hdr_len;

			if (d < dump_w0 || d >= dump_w0 + dump_wlen) {
				if (dump_refill(d))
					return -1;
				if (!dump_wlen)
					break;
			}
			n = dump_w0 + dump_wlen - d;
			if (n > (u32)(maxlen - done))
				n = maxlen - done;
			memcpy(out + done, dump_buf + DUMP_HDR_MAX + (d - dump_w0),
			       n);
		}
		off += n;
		done += n;
	}

	return done;
}

static void dumpinfo_reply(void)
{
	resp_begin();
	resp_printf("{\"seq\":%u,\"active\":%d,\"len\":%u,\"name\":", dump_seq,
		    dump_active, dump_len);
	resp_json(dump_name);
	resp_printf(",\"crc\":\"%08x\",\"ok\":%d}", dump_crc_out,
		    dump_delivered_ok);
	resp_end(200, "OK", "application/json");
}

static int dump_begin(void)
{
	char what[VOL_NAME_MAX];
	const char *kind = "nor";
	struct mtd_info *m;
	struct ubi_device *ubi;
	ulong whole, off = 0, len;
	struct ubi_volume *vol = NULL;
	int i;

	if (httpd_busy())
		return -1;

	what[0] = '\0';
	if (qs_get(req_qs, "vol", what, sizeof(what))) {
		ubi = ubi_get_device(0);
		if (!ubi && !ubi_part(ubi_part_name(), NULL))
			ubi = ubi_get_device(0);	/* first visit: attach */
		for (i = 0; ubi && i < ubi->vtbl_slots; i++) {
			if (ubi->volumes[i] &&
			    !strcmp(ubi->volumes[i]->name, what)) {
				vol = ubi->volumes[i];

				break;
			}
		}
		if (ubi)
			ubi_put_device(ubi);
		if (!vol)
			return -1;
		dump_is_vol = 1;
		kind = "vol";
		whole = len = vol->used_bytes;
	} else if (qs_get(req_qs, "nor", what, sizeof(what))) {
		m = mtd_open(what);
		if (!m)
			return -1;
		dump_is_vol = 0;
		whole = len = m->size;
		put_mtd_device(m);
	} else {
		return -1;
	}

	(void)qs_num(req_qs, "off", &off);
	(void)qs_num(req_qs, "len", &len);
	if (off > whole)
		return -1;
	if (!len || len > whole - off)
		len = whole - off;

	strlcpy(dump_what, what, sizeof(dump_what));
	dump_base = off;
	dump_len = len;
	dump_seq++;
	if (off || len < whole)
		snprintf(dump_name, sizeof(dump_name), "%s-%lx-%lx.bin",
			 what, off, off + len);
	else
		snprintf(dump_name, sizeof(dump_name), "%s.bin", what);
	(void)kind;

	dump_hdr_len = snprintf((char *)dump_buf, DUMP_HDR_MAX,
				"HTTP/1.0 200 OK\r\n"
				"Content-Type: application/octet-stream\r\n"
				"Content-Disposition: attachment; filename=\"%s\"\r\n"
				"Content-Length: %u\r\n"
				"Cache-Control: no-store\r\n"
				"Connection: close\r\n"
				"\r\n", dump_name, dump_len);
	dump_total = dump_hdr_len + dump_len;
	dump_w0 = dump_wlen = 0;
	/* An empty window, so the first tx() refills. */
	dump_w0 = 1;
	dump_crc = 0;
	dump_crc_pos = 0;
	dump_crc_ok = 1;
	dump_crc_out = 0;
	dump_delivered_ok = 0;
	dump_active = 1;
	printf("httpd: download %s, %u bytes\n", dump_name, dump_len);

	return 0;
}

static void dump_delivered(void)
{
	/* Now, not when the read started: this is proof the transfer ran to the end. */
	dump_delivered_ok = dump_crc_ok && dump_crc_pos == dump_len;
	dump_crc_out = dump_crc;
	dump_active = 0;
}

/*
 * ---- writing --------------------------------------------------------------
 */

/* Turn the board watchdog off, so that a board can sit on the page and
 * be written to without resetting itself halfway. */
static int httpd_watchdog(void)
{
	char buf[64];
	int ret;

	if (env_get(ENV_EWDT)) {
		snprintf(buf, sizeof(buf), "run %s", ENV_EWDT);
		ret = run_command(buf, 0);
	} else if (CONFIG_HTTPD_WDT_CMD[0]) {
		printf("httpd: $%s not set, using the built-in command\n",
		       ENV_EWDT);
		ret = run_command(CONFIG_HTTPD_WDT_CMD, 0);
	} else {
		ret = 0;
	}
	wdt_off = !ret;
	if (ret)
		printf("httpd: could not turn the board watchdog off\n");

	return ret ? -1 : 0;
}

/* Write a file into a NOR partition and nothing beyond it: the erase
 * covers whole sectors of that partition, the write exactly the file. */
static int nor_write(const char *part, struct upart *f)
{
	struct mtd_info *m = mtd_open(part);
	struct erase_info ei;
	size_t retlen = 0;
	int ret;

	if (!m)
		return -1;
	if (f->size > m->size) {
		put_mtd_device(m);

		return -1;
	}
	memset(&ei, 0, sizeof(ei));
	ei.mtd = m;
	ei.addr = 0;
	ei.len = ALIGN(f->size, m->erasesize);
	ret = mtd_erase(m, &ei);
	if (!ret)
		ret = mtd_write(m, 0, f->size, &retlen,
				(const u_char *)map_sysmem(f->addr, f->size));
	if (!ret && retlen != f->size)
		ret = -EIO;
	put_mtd_device(m);

	return ret ? -1 : 0;
}

static int nor_verify(const char *part, struct upart *f)
{
	struct mtd_info *m = mtd_open(part);
	u32 off, n;
	size_t rl;
	int ret, bad = 0;

	if (!m)
		return -1;
	for (off = 0; off < f->size && !bad; off += n) {
		n = f->size - off;
		if (n > VERIFY_CHUNK)
			n = VERIFY_CHUNK;
		rl = 0;
		ret = mtd_read(m, off, n, &rl, verify_buf);
		if ((ret && ret != -EUCLEAN) || rl != n ||
		    memcmp(verify_buf, map_sysmem(f->addr + off, n), n))
			bad = 1;
	}
	put_mtd_device(m);
	if (bad)
		printf("httpd: %s reads back different\n", part);

	return bad ? -1 : 0;
}

static int vol_verify(const char *vol, struct upart *f)
{
	u32 off, n;

	for (off = 0; off < f->size; off += n) {
		n = f->size - off;
		if (n > VERIFY_CHUNK)
			n = VERIFY_CHUNK;
		if (ubi_volume_read(vol, verify_buf, off, n) ||
		    memcmp(verify_buf, map_sysmem(f->addr + off, n), n)) {
			printf("httpd: volume %s reads back different at 0x%x\n",
			       vol, off);

			return -1;
		}
	}

	return 0;
}

static int has_magic(const struct upart *f, u32 magic, bool be)
{
	const u8 *p = map_sysmem(f->addr, 4);
	u32 got = be ? get_unaligned_be32(p) : get_unaligned_le32(p);

	return f->size >= 4 && got == magic;
}

/*
 * Whether a file is a U-Boot image the boot stages of this SoC would
 * follow to the end, read the way they read it: the TPL says how long
 * it is, what follows is the SPL as a legacy image, and what follows
 * that the main U-Boot as another.  Wrong files must not get near the
 * only copy of the bootloader.
 */
static int uboot_image_ok(const struct upart *f)
{
	const u8 *p = map_sysmem(f->addr, f->size);
	u32 tpl, spl;

	if (!IS_ENABLED(CONFIG_HTTPD_CHECK_MT7621_IMAGE))
		return 1;

	if (f->size < 0x80 ||
	    get_unaligned_le32(p + MT7621_TPL_OFF) != MT7621_TPL_MAGIC)
		return 0;
	tpl = get_unaligned_le32(p + MT7621_TPL_OFF + 4);
	if (tpl < 0x200 || (u64)tpl + 64 + 64 + 64 > f->size)
		return 0;
	if (get_unaligned_be32(p + tpl) != LEGACY_IMG_MAGIC)
		return 0;
	spl = get_unaligned_be32(p + tpl + 12);
	if ((u64)tpl + 64 + spl + 64 > f->size ||
	    get_unaligned_be32(p + tpl + 64 + spl) != LEGACY_IMG_MAGIC)
		return 0;
	spl += 64 + get_unaligned_be32(p + tpl + 64 + spl + 12);

	return (u64)tpl + 64 + spl == f->size;
}

/*
 * A volume or partition name goes straight into a run_command() string,
 * so anything outside this set would be parsed as more command.  UBI
 * itself allows more than this, but nothing here needs it.
 */
static int name_ok(const char *s)
{
	int n;

	if (!*s || strlen(s) > UBI_VOL_NAME_MAX)
		return 0;
	for (n = 0; s[n]; n++) {
		char c = s[n];
		int good = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			   (c >= '0' && c <= '9') || c == '.' || c == '-' ||
			   c == '_';

		if (!good)
			return 0;
	}

	return 1;
}

static const char *const step_name[] = {
	[S_WDT] = "wdt",		[S_ATTACH] = "attach",
	[S_FORMAT] = "format",		[S_RECREATE] = "recreate",
	[S_WRITE_VOL] = "write",	[S_VERIFY_VOL] = "verify",
	[S_WRITE_NOR] = "write",	[S_VERIFY_NOR] = "verify",
};

static struct step *add_step(enum step_id id, const char *vol,
			     struct upart *file, int kernel)
{
	struct step *s;

	if (job.nsteps >= (int)ARRAY_SIZE(job.steps))
		return NULL;
	s = &job.steps[job.nsteps++];
	s->id = id;
	s->vol = vol;
	s->file = file;
	s->kernel = kernel;

	return s;
}

static int step_run(struct step *s)
{
	ulong dsize = env_or_hex(ENV_VOL_DATA_SIZE, CONFIG_HTTPD_VOL_DATA_SIZE);
	const char *dvol = env_or(ENV_VOL_DATA, CONFIG_HTTPD_VOL_DATA);
	int ret;

	job.why[0] = '\0';
	switch (s->id) {
	case S_WDT:
		strlcpy(job.why, "wdt", sizeof(job.why));

		return httpd_watchdog();
	case S_ATTACH: {
		const char *vid = env_get(ENV_VID_OFF);

		snprintf(job.cmd, sizeof(job.cmd), "ubi detach; ubi part %s%s%s",
			 ubi_part_name(), vid && *vid ? " " : "",
			 vid && *vid ? vid : "");

		break;
	}
	case S_FORMAT: {
		const char *vid = env_get(ENV_VID_OFF);

		snprintf(job.cmd, sizeof(job.cmd),
			 "ubi detach; mtd erase %s; ubi part %s%s%s; "
			 "ubi create %s 0x%x s; ubi create %s 0x%x; "
			 "ubi create %s 0x%lx",
			 env_or(ENV_UBI_MTD, CONFIG_HTTPD_UBI_MTD),
			 ubi_part_name(), vid && *vid ? " " : "",
			 vid && *vid ? vid : "", job.kvol, job.kernel->size,
			 job.rvol, job.rootfs->size, dvol, dsize);

		break;
	}
	case S_RECREATE:
		/* "ubi remove" fails on a volume that is not there, and
		 * a volume that is may be the wrong size for this file. */
		snprintf(job.cmd, sizeof(job.cmd),
			 "ubi check %s && ubi remove %s; ubi create %s 0x%x%s",
			 s->vol, s->vol, s->vol, s->file->size,
			 s->kernel ? " s" : "");

		break;
	case S_WRITE_VOL:
		snprintf(job.cmd, sizeof(job.cmd), "ubi write 0x%lx %s 0x%x",
			 s->file->addr, s->vol, s->file->size);

		break;
	case S_VERIFY_VOL:
		strlcpy(job.why, "verify", sizeof(job.why));

		return vol_verify(s->vol, s->file);
	case S_WRITE_NOR:
		strlcpy(job.why, "io", sizeof(job.why));

		return nor_write(s->vol, s->file);
	case S_VERIFY_NOR:
		strlcpy(job.why, "verify", sizeof(job.why));

		return nor_verify(s->vol, s->file);
	}

	strlcpy(job.why, "cmd", sizeof(job.why));
	ret = run_command(job.cmd, 0);
	printf("httpd: %s: %s\n", ret ? "FAILED" : "done", job.cmd);

	return ret ? -1 : 0;
}

/*
 * One step per call.  Every step is announced in one pass and done in
 * the next: the announcement has to be on the wire before the board
 * vanishes into a write that answers nothing for seconds, or the page
 * would sit there with the previous step on screen.
 *
 * Return: 0 another step is wanted, 1 all done, -1 failed.
 */
static int job_step(void)
{
	struct step *s = &job.steps[job.cur];
	ulong t0;

	if (!job.said) {
		wr_printf("s %s%s%s\n", step_name[s->id], s->vol ? " " : "",
			  s->vol ? s->vol : "");
		wr_hold = wr_used;
		wr_hold_t0 = get_timer(0);
		job.said = 1;

		return 0;
	}
	job.said = 0;

	t0 = get_timer(0);
	if (step_run(s)) {
		wr_printf("f %s%s%s %s\n", step_name[s->id], s->vol ? " " : "",
			  s->vol ? s->vol : "", job.why);
		printf("httpd: step %s %s failed (%s)\n", step_name[s->id],
		       s->vol ? s->vol : "", job.why);

		return -1;
	}
	wr_printf("r %s%s%s %lu\n", step_name[s->id], s->vol ? " " : "",
		  s->vol ? s->vol : "", get_timer(t0));
	job.cur++;

	return job.cur < job.nsteps ? 0 : 1;
}

/* net_loop()'s timeout handler: the one clock that keeps going whether
 * or not a browser is still listening.  Close the tab mid-write and the
 * write still finishes. */
static void httpd_tick(void)
{
	if (job.state == JOB_RUN && !wr_holding()) {
		int r = job_step();

		if (r) {
			/* Hand the verdict to do_httpd() and let it out of the loop. */
			job.result = r;
			net_set_state(NETLOOP_SUCCESS);

			return;
		}
	}
	net_set_timeout_handler(TICK_MS, httpd_tick);
}

/* Leave net_loop() once the answer is out. */
static void httpd_act_go(void)
{
	net_set_timeout_handler(0, NULL);
	net_set_state(NETLOOP_SUCCESS);
}

/*
 * ---- receiving an upload --------------------------------------------------
 */

static struct upart *part_find(const char *name)
{
	int i;

	for (i = 0; i < nuparts; i++)
		if (!strcmp(uparts[i].name, name))
			return &uparts[i];

	return NULL;
}

/* A short text field, as a C string; NULL when absent or too long. */
static const char *part_text(const char *name, char *buf, int max)
{
	struct upart *p = part_find(name);

	if (!p || p->size >= (u32)max)
		return NULL;
	memcpy(buf, map_sysmem(p->addr, p->size), p->size);
	buf[p->size] = '\0';

	return buf;
}

/* Where the value of header @name starts in the request head, or NULL. */
static const char *req_header(const char *name)
{
	int n = strlen(name);
	const char *p;

	for (p = strchr(req_head, '\n'); p; p = strchr(p + 1, '\n')) {
		p++;
		if (*p == '\r' || !*p)
			break;			/* end of the headers */
		if (!strncasecmp(p, name, n) && (p[n] == ':' || p[n] == ' '))
			return p + n;
	}

	return NULL;
}

static void up_reset(void)
{
	memset(&su_kernel, 0, sizeof(su_kernel));
	memset(&su_rootfs, 0, sizeof(su_rootfs));
	up_active = 0;
	up_claimed = 0;
	up_parsed = 0;
	up_failed = 0;
	nuparts = 0;
	up_total = 0;
}

/*
 * Parse the request headers.  Only called once enough contiguous bytes
 * have arrived for them to be whole; the parts are located later, in
 * one pass over the complete body.
 */
static void up_parse(u32 got)
{
	const char *h, *p, *q;
	ulong clen;
	u32 hdr_end;
	int n = got < HEAD_SZ ? got : HEAD_SZ;
	int blen;

	req_head[n] = '\0';
	hdr_end = mem_find(req_head, n, "\r\n\r\n", 4);
	if (hdr_end == (u32)-1) {
		/*
		 * Only the first HEAD_SZ bytes are ever looked at, so once
		 * that much has arrived with no blank line the end of the
		 * headers is never going to be found.  Saying so beats
		 * returning "not yet" forever.
		 */
		if (n >= HEAD_SZ)
			reject("request headers are longer than the %d bytes this server reads",
			       HEAD_SZ);

		return;				/* headers not complete yet */
	}
	hdr_end += 4;

	h = req_header("Content-Length");
	if (!h) {
		reject("missing Content-Length: chunked uploads are not accepted");

		return;
	}
	while (*h == ':' || *h == ' ' || *h == '\t')
		h++;
	/*
	 * Every client sends "Content-Length: N" with a space after the
	 * colon, and U-Boot's simple_strtoul() -- unlike the C library one --
	 * does not skip leading whitespace.  It would return 0 here.
	 */
	clen = dectoul(h, NULL);
	if (!clen || (u64)hdr_end + clen > (u64)up_limit) {
		reject("the upload is %lu bytes, at most %lu fit in RAM", clen,
		       up_limit);

		return;
	}

	h = req_header("Content-Type");
	if (!h || !(p = strstr(h, "boundary="))) {
		reject("not a multipart upload");

		return;
	}
	p += 9;
	if (*p == '"') {
		p++;
		for (q = p; *q && *q != '"'; q++)
			;
	} else {
		for (q = p; *q && *q != '\r' && *q != '\n' && *q != ';'; q++)
			;
	}
	blen = q - p;
	if (blen <= 0 || blen > (int)sizeof(up_bound) - 5) {
		reject("bad multipart boundary");

		return;
	}
	/* Each part ends right before CRLF + "--" + boundary. */
	memcpy(up_bound, "\r\n--", 4);
	memcpy(up_bound + 4, p, blen);
	up_bound_len = blen + 4;

	up_body = hdr_end;
	up_total = hdr_end + clen;
	up_parsed = 1;
	printf("httpd: expecting %lu body bytes at +%u\n", clen, up_body);
}

/*
 * Body fully received: walk the multipart stream once and record where
 * each form field's payload landed.  Nothing is copied -- the parts are
 * written from where they are, which is what keeps a multi-megabyte
 * upload from needing a second copy of itself.
 */
static int multipart_walk(void)
{
	const char *base = map_sysmem(up_base, up_total);
	const char *sep = up_bound + 2;		/* "--" + boundary */
	int seplen = up_bound_len - 2;
	u32 pos = up_body;

	nuparts = 0;
	while (pos < up_total) {
		char ph[512];
		struct upart *part;
		const char *q;
		int off, hoff, dlen, n;

		off = mem_find(base + pos, up_total - pos, sep, seplen);
		if (off < 0)
			break;
		pos += off + seplen;

		/* "--" right after the delimiter closes the body. */
		if (up_total - pos >= 2 && !memcmp(base + pos, "--", 2))
			break;
		if (up_total - pos >= 2 && !memcmp(base + pos, "\r\n", 2))
			pos += 2;

		n = up_total - pos;
		if (n > (int)sizeof(ph) - 1)
			n = sizeof(ph) - 1;
		hoff = mem_find(base + pos, n, "\r\n\r\n", 4);
		if (hoff < 0)
			break;
		memcpy(ph, base + pos, hoff);
		ph[hoff] = '\0';
		pos += hoff + 4;

		dlen = mem_find(base + pos, up_total - pos, up_bound,
				up_bound_len);
		if (dlen < 0)
			break;

		/* An untouched <input type=file> arrives with an empty body. */
		q = strstr(ph, "name=\"");
		if (q && dlen > 0 && nuparts < MAX_PARTS) {
			part = &uparts[nuparts];
			q += 6;
			for (n = 0; n < PART_NAME_MAX - 1 && q[n] && q[n] != '"';
			     n++)
				part->name[n] = q[n];
			part->name[n] = '\0';
			/* base is the mapped pointer; parts keep physical
			 * addresses, so everything stays an offset from up_base. */
			part->addr = up_base + pos;
			part->size = dlen;
			nuparts++;
			printf("httpd: \"%s\": %u bytes at 0x%lx\n", part->name,
			       part->size, part->addr);
		}

		pos += dlen;		/* now sitting on the next delimiter */
	}

	return nuparts;
}

/*
 * One member of the sysupgrade image: an uncompressed ustar, 512-byte
 * headers with the size in octal at offset 124 and the payload right
 * after.  The members worth flashing are <dir>/kernel (the kernel FIT,
 * byte-identical to the standalone kernel.itb) and <dir>/root (the bare
 * squashfs; the standalone rootfs.img is the same data padded).
 */
static int tar_member(ulong base, u32 limit, const char *suffix,
		      ulong *addr, u32 *size)
{
	int slen = strlen(suffix);
	u32 pos = 0;

	while (pos + 512 <= limit) {
		const char *h = map_sysmem(base + pos, 512);
		u64 len = 0;
		int i, nlen;

		if (!h[0] && !h[1])		/* end of archive */
			break;
		for (i = 0; i < 11; i++) {
			if (h[124 + i] < '0' || h[124 + i] > '7')
				break;
			len = (len << 3) + (h[124 + i] - '0');
		}
		nlen = strnlen(h, 100);
		if ((h[156] == '0' || !h[156]) && len &&
		    pos + 512 + len <= limit && nlen > slen &&
		    !memcmp(h + nlen - slen, suffix, slen)) {
			*addr = base + pos + 512;
			*size = len;

			return 0;
		}
		pos += 512 + (u32)((len + 511) / 512 * 512);
	}

	return -1;
}

/* Start a part on a FLASH_ALIGN boundary, moving it down: the bytes
 * stepped on belong to its own multipart header, never to the part
 * before it. */
static void part_align(struct upart *p)
{
	ulong aligned = p->addr & ~(ulong)(FLASH_ALIGN - 1);

	if (aligned != p->addr) {
		memmove(map_sysmem(aligned, p->size),
			 map_sysmem(p->addr, p->size), p->size);
		p->addr = aligned;
	}
}

static int part_fits(struct upart *f, const char *part)
{
	struct mtd_info *m = mtd_open(part);
	int ok;

	if (!m)
		return 0;
	ok = f->size <= m->size;
	put_mtd_device(m);

	return ok;
}

/*
 * The upload is in.  Decide what it is and whether it may be written,
 * while the browser is still listening: everything that can be wrong
 * with it is answered here, with nothing written.
 */
static void up_finish(void)
{
	char act[16], tgt[16], keep[8], dvol[VOL_NAME_MAX];
	const char *action;
	struct upart *k, *r, *img;

	if (!multipart_walk()) {
		reject("no form fields in the upload");

		return;
	}
	action = part_text("action", act, sizeof(act));
	k = part_find("kernel");
	r = part_find("rootfs");
	img = part_find("image");

	if (action && !strcmp(action, "firmware") &&
	    part_find("sysupgrade") && !k && !r) {
		/* One file instead of two: the sysupgrade container. */
		struct upart *su = part_find("sysupgrade");

		if (tar_member(su->addr, su->size, "/kernel",
			       &su_kernel.addr, &su_kernel.size) ||
		    (tar_member(su->addr, su->size, "/root",
				&su_rootfs.addr, &su_rootfs.size) &&
		     tar_member(su->addr, su->size, "/rootfs",
				&su_rootfs.addr, &su_rootfs.size))) {
			reject("the sysupgrade image has no kernel/root member");

			return;
		}
		strlcpy(su_kernel.name, "kernel", sizeof(su_kernel.name));
		strlcpy(su_rootfs.name, "rootfs", sizeof(su_rootfs.name));
		k = &su_kernel;
		r = &su_rootfs;
	}

	if (action && !strcmp(action, "firmware")) {
		strlcpy(job.kvol, env_or(ENV_VOL_KERNEL, CONFIG_HTTPD_VOL_KERNEL),
			sizeof(job.kvol));
		strlcpy(job.rvol, env_or(ENV_VOL_ROOTFS, CONFIG_HTTPD_VOL_ROOTFS),
			sizeof(job.rvol));
		strlcpy(dvol, env_or(ENV_VOL_DATA, CONFIG_HTTPD_VOL_DATA),
			sizeof(dvol));
		if (!name_ok(job.kvol) || !name_ok(job.rvol) || !name_ok(dvol) ||
		    !name_ok(ubi_part_name()) ||
		    !name_ok(env_or(ENV_UBI_MTD, CONFIG_HTTPD_UBI_MTD))) {
			reject("the volume or partition names in the environment are not usable");

			return;
		}
		if (!r) {
			reject("the rootfs image is missing");

			return;
		}
		job.keep = (part_text("keep", keep, sizeof(keep)) &&
			    !strcmp(keep, "1"));
		if (!k && !job.keep) {
			reject("the kernel image is missing");

			return;
		}
		if (k && !has_magic(k, FIT_MAGIC, true)) {
			reject("the kernel file is not a FIT image");

			return;
		}
		if (!has_magic(r, SQUASHFS_MAGIC, false)) {
			reject("the rootfs file is not a squashfs image");

			return;
		}
		if (k)
			part_align(k);
		part_align(r);

		job.type = JOB_FW;
		job.kernel = k;
		job.rootfs = r;
		wr_reset();
		wr_printf("o firmware kernel=%u rootfs=%u keep=%d\n",
			  k ? k->size : 0, r->size, job.keep);
		add_step(S_WDT, NULL, NULL, 0);
		if (job.keep) {
			/* rootfs_data is left alone: the settings survive. */
			add_step(S_ATTACH, NULL, NULL, 0);
			if (k) {
				add_step(S_RECREATE, job.kvol, k, 1);
				add_step(S_WRITE_VOL, job.kvol, k, 0);
				add_step(S_VERIFY_VOL, job.kvol, k, 0);
			}
			add_step(S_RECREATE, job.rvol, r, 0);
		} else {
			/* What the board's own USB flash does, for the files from RAM. */
			add_step(S_FORMAT, NULL, NULL, 0);
			add_step(S_WRITE_VOL, job.kvol, k, 0);
			add_step(S_VERIFY_VOL, job.kvol, k, 0);
		}
		add_step(S_WRITE_VOL, job.rvol, r, 0);
		add_step(S_VERIFY_VOL, job.rvol, r, 0);
	} else if (action && !strcmp(action, "try")) {
		if (!img) {
			reject("the image is missing");

			return;
		}
		if (!has_magic(img, FIT_MAGIC, true)) {
			reject("the file is not a FIT image, and only a FIT can be booted from memory");

			return;
		}
		part_align(img);
		job.type = JOB_TRY;
		job.image = img;
	} else if (action && !strcmp(action, "bios")) {
		if (!img) {
			reject("the U-Boot image is missing");

			return;
		}
		if (!part_fits(img, CONFIG_HTTPD_PART_UBOOT)) {
			reject("no \"%s\" partition on this board, or the image is larger than it",
			       CONFIG_HTTPD_PART_UBOOT);

			return;
		}
		if (!uboot_image_ok(img)) {
			reject("not a U-Boot image for this board: the boot stages would not find their way through it");

			return;
		}
		part_align(img);
		job.type = JOB_BIOS;
		job.image = img;
		wr_reset();
		wr_printf("o bios %u\n", img->size);
		add_step(S_WDT, NULL, NULL, 0);
		add_step(S_WRITE_NOR, CONFIG_HTTPD_PART_UBOOT, img, 0);
		add_step(S_VERIFY_NOR, CONFIG_HTTPD_PART_UBOOT, img, 0);
	} else if (action && !strcmp(action, "raw")) {
		const char *target = part_text("target", tgt, sizeof(tgt));

		if (target && !strcmp(target, "factory"))
			target = CONFIG_HTTPD_PART_FACTORY;
		else if (target && !strcmp(target, "env"))
			target = CONFIG_HTTPD_PART_ENV;
		else {
			reject("unknown write target: pick factory or env");

			return;
		}
		if (!img) {
			reject("the image is missing");

			return;
		}
		if (!part_fits(img, target)) {
			reject("no \"%s\" partition on this board, or the image is larger than it",
			       target);

			return;
		}
		part_align(img);
		job.type = JOB_RAW;
		job.image = img;
		wr_reset();
		wr_printf("o raw %s %u\n", target, img->size);
		add_step(S_WDT, NULL, NULL, 0);
		add_step(S_WRITE_NOR, target, img, 0);
		add_step(S_VERIFY_NOR, target, img, 0);
	} else {
		reject("unknown action: firmware, try, bios or raw");

		return;
	}

	job.result = 0;
	job.cur = 0;
	job.said = 0;
	job.state = JOB_READY;
	reply_json(200, "OK", "{\"ok\":1}");
}

/*
 * ---- the connection -------------------------------------------------------
 *
 * One connection at a time: net/tcp.c holds a single stream, and every
 * buffer above belongs to whoever is being served.
 */

static int httpd_rx(struct tcp_stream *tcp, u32 offs, void *buf, int len)
{
	/*
	 * The head of every request, wherever its bytes end up.  It is
	 * classified and parsed from this copy, never from the staging area:
	 * a request arriving while an image sits staged must not be taken
	 * for that upload's own bytes.
	 */
	if (offs < HEAD_SZ) {
		u32 n = HEAD_SZ - offs;

		if (n > (u32)len)
			n = len;
		memcpy(req_head + offs, buf, n);
	}

	if (conn != C_NONE && conn != C_POST && conn != C_CONSOLE)
		return len;		/* answered already: take it off the wire */
	if (conn == C_NONE && httpd_busy())
		return len;		/* the staging area is taken */
	if (conn == C_POST && up_failed)
		return len;		/* refused: swallow the rest, keep the answer */
	if (conn == C_NONE && !up_claimed) {
		/*
		 * Nothing has claimed the staging area and this is not the
		 * head of a request, so there is nothing for these bytes to
		 * belong to.  0 is "not accepted, send it again", which is
		 * the truth: swallowing them would tell the peer its request
		 * had been read when it had gone nowhere.
		 */
		if (offs != 0)
			return 0;
		up_claimed = 1;
	}

	/*
	 * The staging area runs from $loadaddr to up_limit, and nothing
	 * above that is ours.  Checked in 64 bits because offs + len is
	 * exactly where a 32-bit sum would wrap and land back inside.
	 */
	if ((u64)offs + (u64)len > (u64)up_limit) {
		reject("the upload runs past the %lu bytes of RAM there is room for",
		       up_limit);

		return len;
	}

	memcpy(map_sysmem(up_base + offs, len), buf, len);

	return len;
}

static const struct {
	char		name[10];
	char		len;
	enum conn_kind	kind;
} getmap[] = {
	{ "/",		1, C_PAGE },
	{ "/info",	5, C_INFO },
	{ "/ping",	5, C_PING },
	{ "/log",	4, C_LOG },
	{ "/env",	4, C_ENV },
	{ "/envreset",	9, C_ENVRESET },
	{ "/wr",	3, C_WR },
	{ "/dump",	5, C_DUMP },
	{ "/dumpinfo",	9, C_DUMPINFO },
	{ "/reboot",	7, C_REBOOT },
	{ "/boot",	5, C_BOOT },
};

/* The page, assembled once per request in page_buf. */
static void page_reply(void)
{
	u32 n = 0;
	int i, hdr;

	for (i = 0; i < (int)ARRAY_SIZE(httpd_page); i++) {
		int l = strlen(httpd_page[i]);

		memcpy(page_buf + HDR_MAX + n, httpd_page[i], l);
		n += l;
	}
	hdr = snprintf(page_buf, HDR_MAX + 1,
		       "HTTP/1.0 200 OK\r\n"
		       "Content-Type: text/html; charset=utf-8\r\n"
		       "Content-Length: %u\r\n"
		       "Cache-Control: no-store\r\n"
		       "Connection: close\r\n"
		       "\r\n", n);
	memmove(page_buf + hdr, page_buf + HDR_MAX, n);
	reply = page_buf;
	reply_len = hdr + n;
}

static void httpd_classify(u32 got)
{
	int n = got < HEAD_SZ ? got : HEAD_SZ;
	int eol = mem_find(req_head, n, "\r\n", 2);
	const char *line = req_head;
	int i;

	/* Not all of the line is here yet; ask again later. */
	if (eol < 0 && n < HEAD_SZ)
		return;
	if (eol < 0)
		eol = n;		/* too long to be anybody's request line */

	if (!memcmp(line, "GET ", 4)) {
		const char *path = line + 4, *sp, *q, *end;
		int plen;

		sp = memchr(path, ' ', eol - 4);
		end = sp ? sp : line + eol;
		q = memchr(path, '?', end - path);
		plen = (q ? q : end) - path;
		if (q) {
			int k = end - (q + 1);

			if (k > (int)sizeof(req_qs) - 1)
				k = sizeof(req_qs) - 1;
			if (k > 0)
				memcpy(req_qs, q + 1, k);
			req_qs[k > 0 ? k : 0] = '\0';
		} else {
			req_qs[0] = '\0';
		}

		/* A path that is not one of ours is answered with the page. */
		conn = C_PAGE;
		for (i = 0; i < (int)ARRAY_SIZE(getmap); i++)
			if (plen == getmap[i].len &&
			    !memcmp(path, getmap[i].name, plen)) {
				conn = getmap[i].kind;

				break;
			}
	} else if (!memcmp(line, "POST", 4) &&
		   eol >= 14 && !memcmp(line + 5, "/console", 8) &&
		   line[13] == ' ') {
		if (httpd_busy()) {
			busy_reply();
			conn = C_DRAIN;

			return;
		}
		conn = C_CONSOLE;

		return;
	} else if (!memcmp(line, "POST", 4) &&
		   eol >= 13 && !memcmp(line + 5, "/upload", 7) &&
		   line[12] == ' ') {
		if (httpd_busy()) {
			busy_reply();
			conn = C_DRAIN;

			return;
		}
		conn = C_POST;

		return;
	} else {
		reply_text(404, "Not Found", "unknown request\n");
		conn = C_DRAIN;

		return;
	}

	/* What may not run while the device is busy with an upload, a
	 * write or a download: the endpoints that write or leave. */
	if ((conn == C_ENVRESET || conn == C_REBOOT || conn == C_BOOT) &&
	    httpd_busy()) {
		busy_reply();
		conn = C_DRAIN;

		return;
	}
	if (conn == C_DUMP && dump_begin()) {
		busy_reply();
		conn = C_DRAIN;

		return;
	}

	switch (conn) {
	case C_PAGE:		page_reply();		break;
	case C_INFO:		info_reply();		break;
	case C_PING:		ping_reply();		break;
	case C_LOG:		log_reply();		break;
	case C_ENV:		env_reply();		break;
	case C_ENVRESET:	envreset_reply();	break;
	case C_WR:		wr_reply();		break;
	case C_DUMPINFO:	dumpinfo_reply();	break;
	case C_REBOOT:
	case C_BOOT:
		/* The answer has to go out before the action; on_snd fires it. */
		reply_text(200, "OK", "ok\n");
		break;
	default:		break;	/* C_DUMP set its own reply in dump_begin() */
	}
}

static void httpd_on_rcv(struct tcp_stream *tcp, u32 got)
{
	/*
	 * Classified here rather than in rx(): the first segment may be
	 * shorter than the request line, and this callback guarantees that
	 * bytes [0..got-1] are present and contiguous.  (Airoha Web U-Boot)
	 */
	if (conn == C_NONE) {
		httpd_classify(got);
		if (conn == C_NONE)
			return;
	}
	if ((conn != C_POST && conn != C_CONSOLE) || up_failed)
		return;

	if (!up_parsed) {
		if (conn == C_CONSOLE)
			console_parse(got);
		else
			up_parse(got);
	}
	if (up_parsed && got >= up_total) {
		if (conn == C_CONSOLE)
			console_reply();
		else
			up_finish();
	}
}

static int httpd_tx(struct tcp_stream *tcp, u32 offs, void *buf, int maxlen)
{
	int len;

	if (conn == C_DUMP)
		return dump_tx(offs, buf, maxlen);
	if (!reply || offs >= reply_len)
		return 0;

	len = reply_len - offs;
	if (len > maxlen)
		len = maxlen;
	memcpy(buf, reply + offs, len);

	return len;
}

static void httpd_on_snd(struct tcp_stream *tcp, u32 sent)
{
	if (conn == C_DUMP) {
		if (sent < dump_total)
			return;
		/* The checksum is of the bytes that actually went out;
		 * delivered means delivered in full. */
		dump_delivered();
		tcp_stream_close(tcp);

		return;
	}
	if (!reply || sent < reply_len)
		return;

	/* The answer is out in whole.  Closing from the tx callback would
	 * break the stream, which is why this lives here. */
	tcp_stream_close(tcp);

	if (conn == C_CONSOLE) {
		up_reset();
		conn = C_DRAIN;

		return;
	}
	if (conn == C_POST) {
		if (up_failed) {
			/* Let the user try again without a power cycle. */
			printf("httpd: upload refused, ready for another\n");
			up_reset();
			conn = C_DRAIN;

			return;
		}
		if (job.type == JOB_TRY) {
			/* The one upload that leaves net_loop(): boot it. */
			act_pending = ACT_TRY;
			httpd_act_go();

			return;
		}
		/*
		 * The write starts inside this same net_loop(), off
		 * httpd_tick(): close the tab mid-write and it still
		 * finishes.
		 */
		job.state = JOB_RUN;

		return;
	}
	if (conn == C_REBOOT || conn == C_BOOT) {
		act_pending = conn == C_REBOOT ? ACT_REBOOT : ACT_BOOT;
		httpd_act_go();
	}
}

static void httpd_on_closed(struct tcp_stream *tcp)
{
	/*
	 * The stack destroys the stream on a reset, on running out of
	 * retransmits and after 30 s without a packet, and calls this just
	 * before wiping it.  Nothing else in this file hears about any of
	 * that, and it matters: the staging area is claimed by one
	 * connection and released by the answer to it, so a browser that
	 * dies mid-upload must not leave the server refusing every upload
	 * until the power is cycled.
	 */
	if (conn == C_DUMP && dump_active) {
		printf("httpd: download dropped, ready for another request\n");
		dump_active = 0;
		dump_wlen = 0;
	}
	if (conn == C_POST && job.state == JOB_IDLE) {
		up_reset();
		printf("httpd: upload connection lost, ready for another attempt\n");
	} else if (conn == C_POST) {
		printf("httpd: upload connection lost; the write runs on\n");
	}

	conn = C_NONE;
	reply = NULL;
	reply_len = 0;
	up_claimed = 0;
}

static int httpd_on_create(struct tcp_stream *tcp)
{
	if (tcp->lport != HTTPD_PORT)
		return 0;

	/*
	 * A new connection may arrive with the old one gone or going; the
	 * buffers belong to whoever is served next.  Not up_active: while a
	 * write runs, the staging area still belongs to it.
	 */
	conn = C_NONE;
	reply = NULL;
	reply_len = 0;
	act_pending = ACT_NONE;
	req_qs[0] = '\0';
	up_claimed = 0;
	tcp->rx = httpd_rx;
	tcp->tx = httpd_tx;
	tcp->on_closed = httpd_on_closed;
	tcp->on_rcv_nxt_update = httpd_on_rcv;
	tcp->on_snd_una_update = httpd_on_snd;

	return 1;
}

/*
 * ---- DHCP server ----------------------------------------------------------
 *
 * A close port of the Airoha Web U-Boot's.  One address is handed out,
 * to whoever asks: a cable straight from a PC to the board, and no
 * static address to type into the PC -- the step that fails a rescue
 * when nobody around knows how to do it.
 */

struct dhcp_msg {
	u8	op, htype, hlen, hops;
	u32	xid;
	u16	secs, flags;
	u32	ciaddr, yiaddr, siaddr, giaddr;
	u8	chaddr[16];
	u8	sname[64];
	u8	file[128];
	u32	cookie;
	u8	opts[308];
} __packed;

/*
 * The value of option @want if it is there and exactly @wlen bytes long,
 * else NULL.  Both tests matter on a malformed packet: a truncated
 * option would read the value from past the end of what arrived, and a
 * wrong length means this is not the option it claims to be.
 */
static const u8 *dhcp_opt(const struct dhcp_msg *m, unsigned int len,
			  u8 want, u8 wlen)
{
	unsigned int i, max;

	if (len <= DHCP_MIN_LEN)
		return NULL;
	max = len - DHCP_MIN_LEN;
	if (max > sizeof(m->opts))
		max = sizeof(m->opts);
	for (i = 0; i + 1 < max;) {
		u8 tag = m->opts[i];
		u8 olen = m->opts[i + 1];

		if (tag == 0) {			/* pad */
			i++;
			continue;
		}
		if (tag == 255)			/* end */
			break;
		if (tag == want) {
			if (olen != wlen || i + 2 + olen > max)
				return NULL;

			return &m->opts[i + 2];
		}
		i += 2 + olen;
	}

	return NULL;
}

static int dhcp_msg_type(const struct dhcp_msg *m, unsigned int len)
{
	const u8 *t = dhcp_opt(m, len, 53, 1);

	return t ? *t : 0;
}

/* An address option, or 0 when it is absent or malformed. */
static u32 dhcp_opt_ip(const struct dhcp_msg *m, unsigned int len, u8 tag)
{
	const u8 *v = dhcp_opt(m, len, tag, 4);
	u32 ip = 0;

	if (v)
		memcpy(&ip, v, 4);

	return ip;
}

static u8 *dhcp_put(u8 *o, u8 tag, u8 len, const void *val)
{
	*o++ = tag;
	*o++ = len;
	memcpy(o, val, len);

	return o + len;
}

static void httpd_dhcp_rx(uchar *pkt, unsigned int dport, struct in_addr sip,
			  unsigned int sport, unsigned int len)
{
	static const uchar bcast_mac[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	const struct dhcp_msg *req = (const struct dhcp_msg *)pkt;
	struct dhcp_msg *rep;
	struct in_addr yiaddr, bcast;
	u32 mask, lease;
	int type, reply;
	u8 *o;
	int n;

	if (!dhcp_on)
		return;
	if (dport != DHCP_SERVER_PORT || len < DHCP_MIN_LEN)
		return;
	if (req->op != 1 || req->cookie != htonl(DHCP_MAGIC))
		return;

	yiaddr = dhcp_client_ip;
	type = dhcp_msg_type(req, len);
	if (type == DHCP_DISCOVER) {
		reply = DHCP_OFFER;
	} else if (type == DHCP_REQUEST) {
		/*
		 * RFC 2131 4.3.2.  There is only one address to give, so a
		 * REQUEST for any other one is answered with a NAK -- most
		 * often a PC that held a lease from the system this board
		 * normally runs, asking for it back after the cable came
		 * up.  ACKing it with our address instead left the client
		 * to discard the mismatch and retry until it gave up; a
		 * NAK sends it straight back to DISCOVER.
		 *
		 * A REQUEST naming another server is that client accepting
		 * somebody else's offer, and is none of our business.
		 */
		u32 sid = dhcp_opt_ip(req, len, 54);
		u32 want = dhcp_opt_ip(req, len, 50);

		if (!want)
			want = req->ciaddr;	/* renewing or rebinding */
		if (sid && sid != net_ip.s_addr) {
			printf("httpd: DHCP REQUEST from %pM is for server %pI4, not us; ignored\n",
			       req->chaddr, &sid);

			return;
		}
		if (want && want != yiaddr.s_addr) {
			reply = DHCP_NAK;
			printf("httpd: DHCP REQUEST from %pM for %pI4 -> NAK, the lease here is %pI4\n",
			       req->chaddr, &want, &yiaddr);
		} else {
			reply = DHCP_ACK;
		}
	} else if (type == DHCP_DECLINE) {
		printf("httpd: DHCP DECLINE from %pM: %pI4 is already in use on this link\n",
		       req->chaddr, &yiaddr);

		return;
	} else {
		return;
	}

	rep = (struct dhcp_msg *)(net_tx_packet + net_eth_hdr_size() +
				 IP_UDP_HDR_SIZE);
	memset(rep, 0, sizeof(*rep));
	rep->op = 2;
	rep->htype = 1;
	rep->hlen = 6;
	rep->xid = req->xid;
	rep->flags = req->flags;
	if (reply != DHCP_NAK) {
		rep->yiaddr = yiaddr.s_addr;
		rep->siaddr = net_ip.s_addr;
	}
	memcpy(rep->chaddr, req->chaddr, sizeof(rep->chaddr));
	rep->cookie = htonl(DHCP_MAGIC);

	mask = htonl(0xffffff00);
	lease = htonl(DHCP_LEASE_SECS);

	o = rep->opts;
	*o++ = 53;
	*o++ = 1;
	*o++ = (u8)reply;
	o = dhcp_put(o, 54, 4, &net_ip.s_addr);		/* server id */
	if (reply != DHCP_NAK) {
		o = dhcp_put(o, 1, 4, &mask);		/* subnet mask */
		/*
		 * The router option is handed out unless the board was told
		 * not to: a PC that is also on Wi-Fi keeps its own way out,
		 * so it can still read the guide and fetch images while it
		 * talks to this page.  Stored only when off, and read per
		 * packet so the switch takes effect with the next lease.
		 */
		if (!env_get(ENV_DHCP_GW))
			o = dhcp_put(o, 3, 4, &net_ip.s_addr);
		o = dhcp_put(o, 51, 4, &lease);		/* lease time */
	}
	*o++ = 255;

	n = (int)((u8 *)o - (u8 *)rep);
	if (n < 300)					/* keep BOOTP-sized */
		n = 300;

	bcast.s_addr = 0xffffffff;
	net_send_udp_packet((uchar *)bcast_mac, bcast, DHCP_CLIENT_PORT,
			    DHCP_SERVER_PORT, n);

	printf("httpd: DHCP %s %pI4 -> %pM\n",
	       reply == DHCP_OFFER ? "OFFER" : "ACK", &yiaddr, req->chaddr);
}

/*
 * ---- starting up, and what runs while the command is up ------------------
 */

/*
 * Boot the uploaded image straight out of memory instead of writing it:
 * the whole point is that the flash is not touched -- an image that
 * does not come up costs a power cycle, not a recovery.
 */
static void try_boot(void)
{
	char args[192], cmd[48];
	const char *conf, *ba;

	ba = env_or(ENV_BOOTARGS, "");
	if (*ba) {
		snprintf(args, sizeof(args),
			 "%s ubi.mtd=%s ubi.block=0,%s root=/dev/ubiblock0_%s",
			 ba, ubi_part_name(),
			 env_or(ENV_VOL_ROOTFS, CONFIG_HTTPD_VOL_ROOTFS),
			 env_or(ENV_ROOTFS_INDEX, "1"));
		env_set("bootargs", args);
	}

	conf = env_get("bootconf");
	snprintf(cmd, sizeof(cmd), "bootm 0x%lx%s%s", job.image->addr,
		 conf && *conf ? "#" : "", conf && *conf ? conf : "");
	printf("httpd: booting the upload from memory, flash untouched: %s\n",
	       cmd);
	run_command(cmd, 0);
	printf("httpd: that image did not boot; the flash was not touched\n");
}

/* Where an upload may land: from $loadaddr up to below U-Boot's own
 * data, with room for the stack that grows down from there. */
static void up_limit_init(void)
{
	ulong top = gd->start_addr_sp;

	up_base = env_get_hex("loadaddr", CONFIG_SYS_LOAD_ADDR);
	if (up_base + UPLOAD_MARGIN >= top)
		up_limit = 0;
	else
		up_limit = top - up_base - UPLOAD_MARGIN;
}

/*
 * The addresses this page is reachable on, put on once per command.
 * The ones saved for this purpose win; without them the address the
 * environment already has is left alone, and only a board with none at
 * all gets 192.168.100.1 -- a subnet no home router uses, so a rescue
 * never has to fight one; on a network of one's own, save a different
 * web_uboot_ipaddr once.
 */
static void netmode_boot(void)
{
	const char *s = env_get(ENV_IP);
	struct in_addr mask;

	if (s && *s)
		env_set("ipaddr", s);
	else if (!env_get("ipaddr") || !*env_get("ipaddr"))
		/*
		 * Not 192.168.1.x: that is where home routers live, and a
		 * rescue page must neither fight one for .1 nor answer its
		 * clients' DHCP on somebody else's network.  On a network
		 * of one's own, set web_uboot_ipaddr to a host there.
		 */
		env_set("ipaddr", "192.168.100.1");

	s = env_get(ENV_MASK);
	if (s && *s)
		env_set("netmask", s);

	/*
	 * The address the stack answers on is a C global, and the env
	 * callback that keeps it in step ignores programmatic changes:
	 * on_ipaddr() returns early for H_PROGRAMMATIC, so only the
	 * console's setenv updates it.  A board whose environment never
	 * carried ipaddr then met net_check_prereq() with net_ip == 0,
	 * and the server was turned away before it served a page.
	 */
	net_ip = string_to_ip(env_get("ipaddr"));
	mask = string_to_ip(env_get("netmask"));
	if (mask.s_addr)
		net_netmask = mask;

	dhcp_on = !(env_get(ENV_DHCP) && !strcmp(env_get(ENV_DHCP), "0"));

	/* One address for the PC: our own subnet, host part 100. */
	dhcp_client_ip.s_addr = (net_ip.s_addr & htonl(0xffffff00)) |
				htonl(100);
}

/*
 * A U-Boot upgraded over the page keeps the environment it had, and the
 * variables this feature adds would be missing from it.  Whenever the
 * environment's web_uboot_envver is not the one this build carries, put
 * the new defaults on and save -- without clearing anything else, least
 * of all the MAC.  (Airoha Web U-Boot)
 */
#if CONFIG_IS_ENABLED(EVENT)
static int httpd_env_refresh(void)
{
	const char *v = env_get(ENV_ENVVER);
	char *argv[3] = { ENV_ENVVER, "scan_boot", NULL };

	if (v && !strcmp(v, WEB_ENVVER))
		return 0;
	printf("httpd: refreshing the environment to version %s\n",
	       WEB_ENVVER);
	/* web_uboot_envver for the version itself, scan_boot for the
	 * boot-failure fallback that starts this server. */
	env_set_default_vars(2, argv, H_INTERACTIVE);
	if (env_save())
		printf("httpd: could not save the refreshed variables\n");

	return 0;
}
EVENT_SPY_SIMPLE(EVT_POST_PREBOOT, httpd_env_refresh);
#endif

void httpd_start_server(void)
{
	/*
	 * net_loop() calls this on every entry.  It re-arms the handlers
	 * and touches nothing else: the state a write works from belongs
	 * to the write.
	 *
	 * The MAC cache is cleared because every TCP send this server makes
	 * goes to the address of the last thing that resolved -- not of
	 * the peer of the moment (net_send_tcp_packet uses net_server_ethaddr,
	 * whatever filled it last).  A stale entry from an earlier network
	 * command means SYN-ACKs fly off to the wrong hardware address and
	 * the page opens for nobody; clearing it sends the first reply the
	 * long way round, through ARP, to the right one.
	 */
	memset(net_server_ethaddr, 0, 6);
	tcp_stream_set_on_create_handler(httpd_on_create);
	net_set_udp_handler(httpd_dhcp_rx);
	net_set_timeout_handler(TICK_MS, httpd_tick);
}

static int do_httpd(struct cmd_tbl *cmdtp, int flag, int argc,
		    char *const argv[])
{
	int err;

	/*
	 * Before the first net_loop(), which reads ipaddr on the way in.
	 * It guards itself against the second and later passes through
	 * the loop below.
	 */
	netmode_boot();
	up_limit_init();

	printf("GateBoard web recovery " WEB_VERSION "\n");
	printf("Using %s, MAC %pM\n", eth_get_name(), net_ethaddr);
	printf("Serving the recovery page on http://%s/\n", env_get("ipaddr"));
	if (dhcp_on)
		printf("Handing out DHCP leases, the PC gets %pI4\n",
		       &dhcp_client_ip);
	printf("Press Ctrl-C to abort\n");

	for (;;) {
		err = net_loop(HTTPD);
		if (err == -EINTR) {
			puts("Abort\n");

			return CMD_RET_FAILURE;
		}
		if (err < 0) {
			printf("httpd: network error %d\n", err);

			return CMD_RET_FAILURE;
		}

		/* A finished write is cleaned up here, not inside net_loop(). */
		if (job.state == JOB_READY || job.state == JOB_RUN) {
			if (job.result > 0)
				printf("httpd: written; the page decides about the reboot\n");
			else if (job.result < 0)
				printf("httpd: writing FAILED\n");
			job.state = JOB_IDLE;
			job.type = JOB_NONE;
			up_reset();
		}

		if (act_pending == ACT_TRY) {
			act_pending = ACT_NONE;
			try_boot();
			/* Only here if it did not boot; keep serving. */
		} else if (act_pending == ACT_REBOOT) {
			act_pending = ACT_NONE;
			printf("httpd: rebooting on request\n");
			run_command("reset", 0);

			return CMD_RET_SUCCESS;
		} else if (act_pending == ACT_BOOT) {
			act_pending = ACT_NONE;
			printf("httpd: booting the system on request\n");
			run_command("run scan_boot", 0);
			printf("httpd: the system did not boot; keep serving\n");
		}
	}
}

U_BOOT_CMD(
	httpd,	1,	0,	do_httpd,
	"start the web recovery server",
	"\n"
	"    - serve the recovery page on port 80 and hand out one DHCP lease.\n"
	"      Uploaded images are written by the board's own environment\n"
	"      variables, or by a built-in equivalent when they are not set."
);
