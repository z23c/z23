/* zsha1 CLI: print the SHA-1 hex digest of files, or stdin.
 *
 *   zsha1              digest stdin
 *   zsha1 FILE...      digest each file, one "hex  FILE" line per file
 */
#include "zsha1/zsha1.h"

#include <stdio.h>
#include <stdlib.h>

static int finish_output(int written)
{
    if (written < 0 || fflush(stdout) != 0 || ferror(stdout)) {
        fputs("zsha1: output write failed; check that the destination is writable and has space, then try again.\n", stderr);
        return 1;
    }
    return 0;
}

static int digest_stream(FILE *f, char out[ZSHA1_HEX_LEN + 1])
{
    zsha1 ctx;
    zsha1_init(&ctx);
    uint8_t buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        zsha1_update(&ctx, buf, n);
    if (ferror(f)) return -1;
    uint8_t d[ZSHA1_DIGEST_LEN];
    zsha1_final(&ctx, d);
    zsha1_hex(d, out);
    out[ZSHA1_HEX_LEN] = '\0';
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        char hex[ZSHA1_HEX_LEN + 1];
        if (digest_stream(stdin, hex) != 0) {
            fprintf(stderr, "zsha1: error reading stdin; check the input file or the program supplying it, then try again.\n");
            return 1;
        }
        return finish_output(printf("%s\n", hex));
    }
    int rc = 0;
    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) {
            fprintf(stderr, "zsha1: cannot open %s; check the file path and read permissions, then try again.\n", argv[i]);
            rc = 1;
            continue;
        }
        char hex[ZSHA1_HEX_LEN + 1];
        if (digest_stream(f, hex) != 0) {
            fprintf(stderr, "zsha1: error reading %s; check that the file is readable and its storage is available, then try again.\n", argv[i]);
            rc = 1;
        } else {
            rc |= finish_output(printf("%s  %s\n", hex, argv[i]));
        }
        fclose(f);
    }
    return rc;
}
