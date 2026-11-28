#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0+
"""Turn the web recovery page into a C header for net/httpd.c.

Usage: httpd_gen.py PAGE.html OUT.h

Writes one string literal per source line, so the generated file diffs
line by line against the page it was made from.  Non-ASCII bytes are
left as they are (the C source is UTF-8, like the page); only what would
end a string literal early is escaped.  Run it again after editing the
page; net/httpd.c includes the result and never the HTML.
"""
import sys


def c_string(line):
    out = []
    for ch in line:
        if ch in '"\\?':
            out.append('\\' + ch)
        elif ch == '\n':
            out.append('\\n')
        elif ch == '\r':
            out.append('\\r')
        elif ch == '\t':
            out.append('\\t')
        else:
            out.append(ch)
    return ''.join(out)


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip())
        print('usage: httpd_gen.py PAGE.html OUT.h')
        return 2
    with open(argv[1], 'rb') as f:
        raw = f.read()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as e:
        print('%s: not valid UTF-8: %s' % (argv[1], e))
        return 1
    if '\x00' in text:
        print('%s: contains a NUL byte' % argv[1])
        return 1

    if not text:
        print('%s: empty page' % argv[1])
        return 1
    if not text.endswith('\n'):
        print('%s: warning: no newline at end of file, one is added' % argv[1])
        text += '\n'
    lines = [ln + '\n' for ln in text.split('\n')[:-1]]
    size = len(text.encode('utf-8'))

    # Room for the status line and headers in front of the page.
    room = 512
    cap = 1
    while cap < size + room:
        cap <<= 1

    with open(argv[2], 'w', encoding='utf-8') as f:
        f.write('/*\n'
                ' * Generated from %s by scripts/httpd_gen.py -- DO NOT EDIT.\n'
                ' *\n'
                ' * Edit the page and run the script again.\n'
                ' */\n\n'
                '#ifndef __HTTPD_PAGE_H\n'
                '#define __HTTPD_PAGE_H\n\n'
                '/* The page, %d bytes in %d lines. */\n'
                'static const char *const httpd_page[] = {\n'
                % (argv[1].rsplit('/', 1)[-1], size, len(lines)))
        for ln in lines:
            f.write('\t"%s",\n' % c_string(ln))
        f.write('};\n\n'
                '/* Size of the buffer httpd.c assembles the response in: the\n'
                ' * page, the headers in front of it, and slack. */\n'
                '#define HTTPD_PAGE_MAX\t\t%d\n\n'
                '#endif /* __HTTPD_PAGE_H */\n' % cap)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
