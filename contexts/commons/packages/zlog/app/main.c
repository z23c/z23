/* zlog CLI: emit log lines to stderr.
 *
 *   zlog [-t tag] [-l level] <level> <message>...
 *   level: trace|debug|info|warn|error (default threshold info)
 */
#include "zlog/zlog.h"

#include <stdio.h>
#include <string.h>

static void stderr_emit(void *ctx, const char *line)
{
    (void)ctx;
    fputs(line, stderr);
}

static int finish_output(FILE *out, int status)
{
    if (fflush(out) == EOF || ferror(out)) {
        fputs("zlog: write error; check that the log destination is writable and has space, then try again\n", stderr);
        return 1;
    }
    return status;
}

static bool parse_level(const char *text, zlog_level *out)
{
    *out = zlog_level_parse(text);
    if (*out != ZLOG_OFF) return true;
    return (text[0] == 'o' || text[0] == 'O') &&
           (text[1] == 'f' || text[1] == 'F') &&
           (text[2] == 'f' || text[2] == 'F') && text[3] == '\0';
}

int main(int argc, char **argv)
{
    const char *tag = NULL;
    const char *threshold = "info";
    int i = 1;
    while (i + 1 < argc && argv[i][0] == '-') {
        if (strcmp(argv[i], "-t") == 0) { tag = argv[i + 1]; i += 2; }
        else if (strcmp(argv[i], "-l") == 0) { threshold = argv[i + 1]; i += 2; }
        else break;
    }
    if (i + 1 >= argc) {
        fprintf(stderr,
            "usage: zlog [-t tag] [-l level] <level> <message>\n");
        return 2;
    }

    zlog_level level = zlog_level_parse(argv[i]);
    if (!parse_level(argv[i], &level)) {
        fprintf(stderr, "zlog: unknown level %s\n", argv[i]);
        return 2;
    }

    zlog_level minimum;
    if (!parse_level(threshold, &minimum)) {
        fprintf(stderr, "zlog: unknown threshold %s\n", threshold);
        return 2;
    }

    /* Match the sink's bounded truncation while retaining all message args. */
    char message[256];
    size_t used = 0;
    for (int arg = i + 1; arg < argc && used < sizeof message - 1; arg++) {
        if (arg > i + 1) message[used++] = ' ';
        for (const char *p = argv[arg]; *p && used < sizeof message - 1; p++)
            message[used++] = *p;
    }
    message[used] = '\0';

    zlog_sink sink = { stderr_emit, NULL, minimum,
                       true, tag };
    zlog_write(&sink, level, message);
    return finish_output(stderr, 0);
}
