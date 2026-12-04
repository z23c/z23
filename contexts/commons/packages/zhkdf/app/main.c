/* zhkdf demo: derive a 32-byte key from a passphrase with HKDF-SHA256. */
#include "zhkdf/zhkdf.h"

#include <stdio.h>
#include <string.h>

static int print_key(const uint8_t *key, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (printf("%02x", key[i]) < 0) return 1;
    return putchar('\n') == EOF;
}

int main(int argc, char **argv)
{
    uint8_t okm[32];

    if (argc < 2) {
        fprintf(stderr, "usage: %s <passphrase> [salt] [info]\n"
                        "Derive a 32-byte key from text using HKDF-SHA256.\n"
                        "Put text containing spaces in quotes. Salt and info are optional.\n"
                        "Example: zhkdf \"sample text\" salt label\n", argv[0]);
        return 2;
    }
    const char *salt = argc > 2 ? argv[2] : "";
    const char *info = argc > 3 ? argv[3] : "";

    if (zhkdf_sha256(salt, strlen(salt),
                     argv[1], strlen(argv[1]),
                     info, strlen(info),
                     okm, sizeof okm) != 0) {
        fprintf(stderr, "hkdf failed\n"
                        "zhkdf: could not derive the key. Try again with a text argument.\n");
        return 1;
    }
    if (print_key(okm, sizeof okm) || fflush(stdout) != 0 || ferror(stdout)) {
        fputs("zhkdf: output write failed\n"
              "Check that the output file or receiving program can accept the key, then try again.\n", stderr);
        return 1;
    }
    return 0;
}
