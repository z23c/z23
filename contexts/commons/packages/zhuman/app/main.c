/* zhuman CLI: convert between machine and human forms.
 *
 *   zhuman bytes <n>          1536 -> "1.5 KiB"
 *   zhuman bytes --si <n>     1500 -> "1.5 kB"
 *   zhuman parse-bytes <s>    "1.5 KiB" -> 1536
 *   zhuman duration <ms>      90061 -> "1m 30.061s"
 *   zhuman parse-duration <s> "1h30m" -> 5400000
 */
#include "zhuman/zhuman.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int usage(void)
{
    fprintf(stderr,
        "usage: zhuman bytes [--si] <n>\n"
        "       zhuman parse-bytes <s>\n"
        "       zhuman duration <ms>\n"
        "       zhuman parse-duration <s>\n");
    return 2;
}

static int finish_output(int written)
{
    if (written < 0 || fflush(stdout) == EOF || ferror(stdout)) {
        fprintf(stderr, "zhuman: output write failed\n");
        return 1;
    }
    return 0;
}

static int parse_u64(const char *s, uint64_t *out)
{
    const char *p = s;
    while (isspace((unsigned char)*p)) p++;
    if (*p == '-') return 0;
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(s, &end, 10);
    if (end == s || *end != '\0' || errno == ERANGE || value > UINT64_MAX)
        return 0;
    *out = (uint64_t)value;
    return 1;
}

static int format_bytes_cli(int argc, char **argv)
{
    int si = 0;
    const char *num = argv[2];
    if (strcmp(argv[2], "--si") == 0) {
        if (argc != 4) return usage();
        si = 1;
        num = argv[3];
    } else if (argc != 3) return usage();
    uint64_t v;
    if (!parse_u64(num, &v)) return usage();
    char out[32];
    zhuman_err e = si ? zhuman_format_bytes_si(v, out, sizeof out)
                      : zhuman_format_bytes_iec(v, out, sizeof out);
    if (e != ZHUMAN_OK) {
        fprintf(stderr, "zhuman: %s\n", zhuman_err_str(e));
        return 1;
    }
    return finish_output(puts(out));
}

int main(int argc, char **argv)
{
    if (argc < 3) return usage();

    if (strcmp(argv[1], "bytes") == 0) return format_bytes_cli(argc, argv);

    if (strcmp(argv[1], "parse-bytes") == 0) {
        if (argc != 3) return usage();
        uint64_t v;
        zhuman_err e = zhuman_parse_bytes(argv[2], &v);
        if (e != ZHUMAN_OK) {
            fprintf(stderr, "zhuman: %s\n", zhuman_err_str(e));
            return 1;
        }
        return finish_output(printf("%llu\n", (unsigned long long)v));
    }

    if (strcmp(argv[1], "duration") == 0) {
        if (argc != 3) return usage();
        uint64_t ms;
        if (!parse_u64(argv[2], &ms)) return usage();
        char out[64];
        zhuman_err e = zhuman_format_duration(ms, out, sizeof out);
        if (e != ZHUMAN_OK) {
            fprintf(stderr, "zhuman: %s\n", zhuman_err_str(e));
            return 1;
        }
        return finish_output(puts(out));
    }

    if (strcmp(argv[1], "parse-duration") == 0) {
        if (argc != 3) return usage();
        uint64_t ms;
        zhuman_err e = zhuman_parse_duration(argv[2], &ms);
        if (e != ZHUMAN_OK) {
            fprintf(stderr, "zhuman: %s\n", zhuman_err_str(e));
            return 1;
        }
        return finish_output(printf("%llu\n", (unsigned long long)ms));
    }

    return usage();
}
