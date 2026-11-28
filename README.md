# HATLab GateBoard-One U-Boot

U-Boot **v2026.10** for the [HATLab GateBoard-One](https://github.com/Hatlab-Gateboard-one)
(MT7621A, DDR3 512MB, SPI-NOR 512KB + SPI-NAND 128MB), with a built-in
**web recovery page** — flash firmware, replace U-Boot, back up factory data,
boot from RAM, and run serial commands, all from a browser.

## Features

- **Web recovery page** at `http://<board-ip>/` (default `192.168.100.1`)
  - Flash sysupgrade image or kernel+rootfs separately
  - Replace U-Boot (three-stage chain validated before writing)
  - Factory data / environment partition restore
  - Volume and partition backup download
  - Serial console in the browser
  - Device info with CPU clock, RAM, flash, volumes
- **Auto-recovery**: boot failure or serial interrupt (2s window) → web page
- **TCP window patch**: 16 segments in flight instead of 1 (from
  [Airoha Web U-Boot](https://github.com/Loong1996/ImmortalWrt-Airoha))
- **DHCP server**: PC gets an address automatically when directly connected

## Build

```sh
git clone https://github.com/Hatlab-Gateboard-One/uboot.git
cd uboot
export CROSS_COMPILE=<your mipsel toolchain prefix>-
mkdir build && cp mt7621_stage_sram.blob build/mt7621_stage_sram.bin
make O=build hatlab_gateboard_one_880_defconfig
make O=build -j$(nproc)
```

Three CPU grades: `hatlab_gateboard_one_{880,1000,1200}_defconfig`.

Output: `build/u-boot-mt7621.bin` (three-stage: TPL → SPL+DDR → LZMA main).

## NOR layout

| Offset | Size | Partition |
|---|---|---|
| 0x00000 | 448KB | u-boot |
| 0x70000 | 32KB | u-boot-env |
| 0x78000 | 32KB | factory (MAC) |

## License

GPL-2.0+ (U-Boot). The web recovery page is also GPL-2.0+.
