#!/usr/bin/env python3
"""Generate reference results for sample files by running upstream libinjection (C).

Usage:
    python3 -I tools/gen_expected.py <libinjection checkout> <samples dir> <output dir>

For every `*.txt` file in <samples dir> (upstream `data/` format: one
URL-encoded input per line, empty lines and lines starting with `#` skipped,
exactly as upstream `src/reader.c` reads them), writes `<name>.tsv` to
<output dir> with one row per input:

    line  sqli  xss  fp[5]  h5[5]

* line: 1-based line number in the sample file
* sqli: fingerprint from libinjection_sqli(), `-` if benign
* xss:  libinjection_xss() result
* fp:   libinjection_sqli_fingerprint() for the five contexts libinjection_is_sqli()
        uses, `-` if empty
* h5:   for each html5_flags start state, `<last libinjection_h5_next() result>:<tokens>:<FNV-1a 64>`
        over (token type byte, token length as u64 LE, token bytes) of every token

The upstream C sources are compiled with `cc -fsigned-char` into a temporary
directory outside the checkout: upstream assumes a signed `char` (see the
comment in parse_qstring_core()), which x86-64 has and AArch64 Linux has not;
the port follows the signed-char behaviour on every platform. The Rust test
`tests/samples.rs` recomputes the same rows with the port and compares them.
Python 3 standard library only.
"""

import os
import subprocess
import sys
import tempfile

DRIVER = r"""
#include <stdio.h>
#include <string.h>
#include "libinjection.h"
#include "libinjection_html5.h"
#include "libinjection_sqli.h"
#include "libinjection_xss.h"

static int urlcharmap(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return 256;
}

static size_t url_decode(char *dest, const char *s, size_t len) {
    const char *deststart = dest;
    size_t i = 0;
    int d;
    while (i < len) {
        if (s[i] == '+') {
            *dest++ = ' ';
            i += 1;
        } else if (s[i] == '%' && i + 2 < len &&
                   (d = (urlcharmap(s[i + 1]) << 4) | urlcharmap(s[i + 2])) < 256) {
            *dest++ = (char)d;
            i += 3;
        } else {
            *dest++ = s[i];
            i += 1;
        }
    }
    *dest = '\0';
    return (size_t)(dest - deststart);
}

static size_t rtrim(char *str, size_t len) {
    while (len) {
        char c = str[len - 1];
        if (c == ' ' || c == '\n' || c == '\t' || c == '\r') {
            str[len - 1] = '\0';
            len -= 1;
        } else {
            break;
        }
    }
    return len;
}

static unsigned long long fnv(unsigned long long h, const unsigned char *p, size_t n) {
    size_t i;
    for (i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

int main(void) {
    static const int flags[5] = {
        FLAG_QUOTE_NONE | FLAG_SQL_ANSI, FLAG_QUOTE_NONE | FLAG_SQL_MYSQL,
        FLAG_QUOTE_SINGLE | FLAG_SQL_ANSI, FLAG_QUOTE_SINGLE | FLAG_SQL_MYSQL,
        FLAG_QUOTE_DOUBLE | FLAG_SQL_MYSQL};
    char linebuf[8192];
    int linenum = 0;
    while (fgets(linebuf, sizeof(linebuf), stdin)) {
        char fp[8];
        int r, i, k;
        size_t len;
        linenum += 1;
        len = rtrim(linebuf, strlen(linebuf));
        if (len == 0 || linebuf[0] == '#') {
            continue;
        }
        len = url_decode(linebuf, linebuf, len);
        r = libinjection_sqli(linebuf, len, fp);
        printf("%d\t%s\t%d", linenum, r ? fp : "-", (int)libinjection_xss(linebuf, len));
        for (i = 0; i < 5; ++i) {
            sfilter sf;
            const char *f;
            libinjection_sqli_init(&sf, linebuf, len, flags[i]);
            f = libinjection_sqli_fingerprint(&sf, flags[i]);
            printf("\t%s", f[0] ? f : "-");
        }
        for (i = 0; i < 5; ++i) {
            h5_state_t hs;
            unsigned long long h = 1469598103934665603ULL;
            unsigned char hdr[9];
            unsigned long long tl;
            int n = 0;
            libinjection_h5_init(&hs, linebuf, len, (enum html5_flags)i);
            while ((r = libinjection_h5_next(&hs)) == 1) {
                hdr[0] = (unsigned char)hs.token_type;
                tl = (unsigned long long)hs.token_len;
                for (k = 0; k < 8; ++k) {
                    hdr[1 + k] = (unsigned char)(tl >> (8 * k));
                }
                h = fnv(h, hdr, 9);
                h = fnv(h, (const unsigned char *)hs.token_start, hs.token_len);
                n += 1;
            }
            printf("\t%d:%d:%016llx", r, n, h);
        }
        printf("\n");
    }
    return 0;
}
"""


def main():
    if len(sys.argv) != 4:
        sys.stderr.write(__doc__)
        return 2
    upstream, samples, out = (os.path.abspath(a) for a in sys.argv[1:])
    src = os.path.join(upstream, "src")
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        driver_c = os.path.join(tmp, "driver.c")
        driver = os.path.join(tmp, "driver")
        with open(driver_c, "w", encoding="ascii") as handle:
            handle.write(DRIVER)
        subprocess.run(
            [
                "cc",
                "-O1",
                "-fsigned-char",
                "-I" + src,
                "-o",
                driver,
                driver_c,
                os.path.join(src, "libinjection_sqli.c"),
                os.path.join(src, "libinjection_html5.c"),
                os.path.join(src, "libinjection_xss.c"),
            ],
            check=True,
            cwd=tmp,
        )
        names = sorted(n for n in os.listdir(samples) if n.endswith(".txt"))
        for name in names:
            with open(os.path.join(samples, name), "rb") as inp:
                result = subprocess.run([driver], stdin=inp, capture_output=True, check=True, cwd=tmp)
            with open(os.path.join(out, name[:-4] + ".tsv"), "wb") as handle:
                handle.write(result.stdout)
            sys.stdout.write("%s: %d rows\n" % (name, result.stdout.count(b"\n")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
