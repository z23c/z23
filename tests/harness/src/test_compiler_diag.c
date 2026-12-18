/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * command/compiler_diag.h contract: compiler_diag_line reads
 * "file:line[:col]: severity: message" (fatal error, error, warning, note)
 * and ld's "file:line:(.text+0xN): undefined reference to `symbol'", keeps
 * the file before the first ":line[:col]:" that a severity follows (so a
 * path may contain colons), and is false for every other line, which it
 * leaves untouched; compiler_diag_scan offers the diagnostics of a text in
 * order and stops when the sink refuses one; compiler_diag_line_text gives
 * the text of the line a diagnostic names in what was compiled, whole or
 * not at all. */
#include "test/test_core.h"
#include "command/compiler_diag.h"
#include <string.h>

static const struct compiler_diag *untouched(void)
{
    static struct compiler_diag d;
    memset(&d, 0xA5, sizeof d);
    return &d;
}

static int cd_error(void)
{
    int failures = 0;
    struct compiler_diag d;
    static const char line[] =
        "src/a.c:12:5: error: expected ';' before '}'";
    TEST_CASE("compiler_diag: file, line, column and the words after an error") {
        ASSERT(compiler_diag_line(line, strlen(line), &d));
        ASSERT(strcmp(d.file, "src/a.c") == 0);
        ASSERT(d.line == 12);
        ASSERT(d.col == 5);
        ASSERT(strcmp(d.severity, "error") == 0);
        ASSERT(strcmp(d.message, "expected ';' before '}'") == 0);
    } TEST_END
    return failures;
}

static int cd_severities(void)
{
    int failures = 0;
    struct compiler_diag d;
    static const char warning[] = "a.c:7: warning: unused variable 'x'";
    static const char note[] = "a.c:3:1: note: expected 'int' at 'p' near x:y";
    static const char fatal[] =
        "a.c:1:10: fatal error: b.h: No such file or directory";
    TEST_CASE("compiler_diag: a column is optional; warning, note and fatal error read as themselves") {
        ASSERT(compiler_diag_line(warning, strlen(warning), &d));
        ASSERT(d.line == 7 && d.col == 0);
        ASSERT(strcmp(d.severity, "warning") == 0);
        ASSERT(strcmp(d.message, "unused variable 'x'") == 0);
        ASSERT(compiler_diag_line(note, strlen(note), &d));
        ASSERT(d.line == 3 && d.col == 1);
        ASSERT(strcmp(d.severity, "note") == 0);
        ASSERT(strcmp(d.message, "expected 'int' at 'p' near x:y") == 0);
        ASSERT(compiler_diag_line(fatal, strlen(fatal), &d));
        ASSERT(d.line == 1 && d.col == 10);
        ASSERT(strcmp(d.file, "a.c") == 0);
        ASSERT(strcmp(d.severity, "error") == 0);
        ASSERT(strcmp(d.message, "b.h: No such file or directory") == 0);
    } TEST_END
    return failures;
}

static int cd_colon_path(void)
{
    int failures = 0;
    struct compiler_diag d;
    static const char one[] = "dir/a:b.c:9: error: x";
    static const char two[] = "/x/y/12:34.c:56:78: error: z";
    static const char three[] = "dir:1:2:(.text+0xnotes/a.c:3: error: x";
    TEST_CASE("compiler_diag: a path with colons ends at the location a severity follows") {
        ASSERT(compiler_diag_line(one, strlen(one), &d));
        ASSERT(strcmp(d.file, "dir/a:b.c") == 0);
        ASSERT(d.line == 9 && d.col == 0);
        ASSERT(strcmp(d.message, "x") == 0);
        ASSERT(compiler_diag_line(two, strlen(two), &d));
        ASSERT(strcmp(d.file, "/x/y/12:34.c") == 0);
        ASSERT(d.line == 56 && d.col == 78);
        ASSERT(strcmp(d.message, "z") == 0);
        ASSERT(compiler_diag_line(three, strlen(three), &d));
        ASSERT(strcmp(d.file, "dir:1:2:(.text+0xnotes/a.c") == 0);
        ASSERT(d.line == 3 && d.col == 0);
    } TEST_END
    return failures;
}

static int cd_linker(void)
{
    int failures = 0;
    struct compiler_diag d;
    static const char line[] =
        "main.c:5:(.text+0x12): undefined reference to `zcl_gone'";
    TEST_CASE("compiler_diag: ld's location carries a section offset, not a column") {
        ASSERT(compiler_diag_line(line, strlen(line), &d));
        ASSERT(strcmp(d.file, "main.c") == 0);
        ASSERT(d.line == 5 && d.col == 0);
        ASSERT(strcmp(d.severity, "error") == 0);
        ASSERT(strcmp(d.message, "undefined reference to `zcl_gone'") == 0);
    } TEST_END
    return failures;
}

static int cd_other_lines(void)
{
    int failures = 0;
    static const char *const lines[] = {
        "In file included from a.c:1:",
        "cc1: error: bad option '-ffoo'",
        "make: *** [Makefile:10: all] Error 1",
        "compiling a.c",
        "",
        "a.c:1:",
        "a.c:1:5: whatever: not a severity",
        "a.c:(.text+0x12): undefined reference to `no line before it'",
    };
    TEST_CASE("compiler_diag: lines that carry no diagnostic are refused untouched") {
        for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
            struct compiler_diag d;
            memcpy(&d, untouched(), sizeof d); /* every byte, padding too */
            ASSERT(!compiler_diag_line(lines[i], strlen(lines[i]), &d));
            ASSERT(memcmp(&d, untouched(), sizeof d) == 0);
        }
    } TEST_END
    return failures;
}

struct cd_sink {
    struct compiler_diag seen[4];
    size_t calls;
    size_t stop_after; /* the sink refuses once it holds this many */
};

static bool cd_take(void *ctx, const struct compiler_diag *d)
{
    struct cd_sink *s = ctx;
    s->calls++;
    if (s->stop_after && s->calls > s->stop_after)
        return false;
    s->seen[s->calls - 1] = *d;
    return true;
}

static const char cd_text[] =
    "cc1: note: something\n"
    "a.c:1:1: error: one\n"
    "In file included from a.c:2:\n"
    "/work/x/y.c:2:9: warning: two\n"
    "a.c:3:(.text+0x1): undefined reference to `three'\n"
    "last line without a newline: b.c:4: error: four\n";

static int cd_scan_order(void)
{
    int failures = 0;
    TEST_CASE("compiler_diag: scan offers a text's diagnostics in order, without its other lines") {
        struct cd_sink s = {0};
        size_t n = compiler_diag_scan(cd_text, cd_take, &s);
        ASSERT(n == 4);
        ASSERT(s.calls == 4);
        ASSERT(strcmp(s.seen[0].file, "a.c") == 0);
        ASSERT(strcmp(s.seen[0].message, "one") == 0);
        ASSERT(strcmp(s.seen[1].file, "/work/x/y.c") == 0);
        ASSERT(strcmp(s.seen[1].severity, "warning") == 0);
        ASSERT(strcmp(s.seen[2].message, "undefined reference to `three'") == 0);
        ASSERT(strcmp(s.seen[3].file, "last line without a newline: b.c") == 0);
        ASSERT(s.seen[3].line == 4);
    } TEST_END
    return failures;
}

static int cd_scan_stops(void)
{
    int failures = 0;
    TEST_CASE("compiler_diag: scan stops at the first diagnostic the sink refuses, counting it offered") {
        struct cd_sink s = {.stop_after = 2};
        size_t n = compiler_diag_scan(cd_text, cd_take, &s);
        ASSERT(n == 3);
        ASSERT(s.calls == 3);
        ASSERT(strcmp(s.seen[1].file, "/work/x/y.c") == 0);
    } TEST_END
    return failures;
}

static int cd_scan_empty(void)
{
    int failures = 0;
    TEST_CASE("compiler_diag: scan of an empty text offers nothing") {
        struct cd_sink s = {0};
        ASSERT(compiler_diag_scan("", cd_take, &s) == 0);
        ASSERT(s.calls == 0);
    } TEST_END
    return failures;
}

static int cd_bounds(void)
{
    int failures = 0;
    struct compiler_diag d;
    TEST_CASE("compiler_diag: a long line is read to the line bound and a long message to its own") {
        static char words[1001], line[1200];
        memset(words, 'x', sizeof words - 1);
        int n = snprintf(line, sizeof line, "a.c:2:3: error: %s", words);
        ASSERT(n > COMPILER_DIAG_LINE);
        ASSERT(compiler_diag_line(line, (size_t)n, &d));
        ASSERT(d.line == 2 && d.col == 3);
        ASSERT(strcmp(d.file, "a.c") == 0);
        ASSERT(strlen(d.message) == COMPILER_DIAG_MESSAGE);
        ASSERT(strcmp(d.severity, "error") == 0);
    } TEST_END
    return failures;
}

static int cd_long_file(void)
{
    int failures = 0;
    struct compiler_diag d;
    TEST_CASE("compiler_diag: a file as long as the line is kept whole") {
        static char line[COMPILER_DIAG_LINE + 40];
        static const char tail[] = ":7: error: x";
        memset(line, 'p', sizeof line - 1);
        line[sizeof line - 1] = '\0';
        size_t file_len = COMPILER_DIAG_LINE - 1 - strlen(tail);
        memcpy(line + file_len, tail, strlen(tail) + 1);
        ASSERT(strlen(line) == COMPILER_DIAG_LINE - 1);
        ASSERT(compiler_diag_line(line, strlen(line), &d));
        ASSERT(d.line == 7);
        ASSERT(strlen(d.file) == file_len);
        ASSERT(d.file[0] == 'p' && d.file[file_len - 1] == 'p');
        ASSERT(strcmp(d.message, "x") == 0);
    } TEST_END
    return failures;
}

static int cd_rename(void)
{
    int failures = 0;
    static const char copy[] = "build/hotswap-fast/0123/x.c";
    char out[512];
    TEST_CASE("compiler_diag: a copy's path is renamed from its token's start, however the compiler spelled it") {
        static const char before[] =
            "In file included from /lane/build/hotswap-fast/0123/x.island.c:4:\n"
            "/lane/build/hotswap-fast/0123/x.c:239:1: error: a\n"
            "./build/hotswap-fast/0123/x.c:3:1: error: b\n"
            "build/hotswap-fast/0123/x.c:5:1: error: c\n"
            "open('/lane/build/hotswap-fast/0123/x.c'): e\n";
        static const char after[] =
            "In file included from /lane/build/hotswap-fast/0123/x.island.c:4:\n"
            "src/x.c:239:1: error: a\n"
            "src/x.c:3:1: error: b\n"
            "src/x.c:5:1: error: c\n"
            "open('src/x.c'): e\n";
        ASSERT(snprintf(out, sizeof out, "%s", before) > 0);
        compiler_diag_rename(out, copy, "src/x.c");
        ASSERT(strcmp(out, after) == 0);
    } TEST_END
    return failures;
}

static int cd_rename_refused(void)
{
    int failures = 0;
    static const char copy[] = "build/hotswap-fast/0123/x.c";
    char out[512];
    TEST_CASE("compiler_diag: a look-alike name and a lengthening name are left alone") {
        static const char same[] =
            "xbuild/hotswap-fast/0123/x.c:7:1: error: d\n"
            "build/hotswap-fast/0123/x.c:9:1: error: e\n";
        ASSERT(snprintf(out, sizeof out, "%s", same) > 0);
        compiler_diag_rename(out, copy, "a/much/longer/name/than/the/copy/x.c");
        ASSERT(strcmp(out, same) == 0);
        compiler_diag_rename(out, copy, "y.c");
        ASSERT(strcmp(out,
                      "xbuild/hotswap-fast/0123/x.c:7:1: error: d\n"
                      "y.c:9:1: error: e\n") == 0);
    } TEST_END
    return failures;
}

static int cd_line_text(void)
{
    int failures = 0;
    char line[COMPILER_DIAG_LINE];
    static const char text[] = "int a;\nint bb;\nint ccc;";
    static char long_text[COMPILER_DIAG_LINE + 4];
    TEST_CASE("compiler_diag: the text of the line a diagnostic names, given whole or not at all") {
        ASSERT_EQ(compiler_diag_line_text(text, strlen(text), 1, line), 6);
        ASSERT(strcmp(line, "int a;") == 0);
        ASSERT_EQ(compiler_diag_line_text(text, strlen(text), 2, line), 7);
        ASSERT(strcmp(line, "int bb;") == 0);
        /* The last line, which has no newline of its own. */
        ASSERT_EQ(compiler_diag_line_text(text, strlen(text), 3, line), 8);
        ASSERT(strcmp(line, "int ccc;") == 0);
        /* Past the end, the zeroth line, an empty line, nothing to read. */
        ASSERT_EQ(compiler_diag_line_text(text, strlen(text), 4, line), 0);
        ASSERT_EQ(compiler_diag_line_text(text, strlen(text), 0, line), 0);
        ASSERT_EQ(compiler_diag_line_text("a\n\nb", 4, 2, line), 0);
        ASSERT_EQ(compiler_diag_line_text(NULL, 0, 1, line), 0);
        /* One byte under the bound is given; at the bound it is not, since
         * a cut line would mislead as text to find again. */
        memset(long_text, 'x', COMPILER_DIAG_LINE - 1);
        memcpy(long_text + COMPILER_DIAG_LINE - 1, "\nok", 4);
        ASSERT_EQ(compiler_diag_line_text(long_text, COMPILER_DIAG_LINE + 1, 1,
                                          line),
                  COMPILER_DIAG_LINE - 1);
        /* A line at the bound is not given; the text is CL bytes, a newline,
         * and "ok": CL + 3 bytes in all. */
        long_text[COMPILER_DIAG_LINE - 1] = 'x';
        memcpy(long_text + COMPILER_DIAG_LINE, "\nok", 4);
        ASSERT_EQ(compiler_diag_line_text(long_text, COMPILER_DIAG_LINE + 3, 1,
                                          line),
                  0);
        ASSERT_EQ(compiler_diag_line_text(long_text, COMPILER_DIAG_LINE + 3, 2,
                                          line),
                  2);
        ASSERT(strcmp(line, "ok") == 0);
        /* A NUL inside the line, or bytes that are not UTF-8, are not given. */
        ASSERT_EQ(compiler_diag_line_text("a\0b\n", 4, 1, line), 0);
        ASSERT_EQ(compiler_diag_line_text("a\xff" "b\n", 4, 1, line), 0);
    } TEST_END
    return failures;
}

static int cd_invalid_bounds(void)
{
    int failures = 0;
    TEST_CASE("compiler_diag: invalid pointers and out-of-range locations are refused untouched") {
        struct compiler_diag d;
        memcpy(&d, untouched(), sizeof d);
        ASSERT(!compiler_diag_line(NULL, 1, &d));
        ASSERT(!compiler_diag_line("a.c:1: error: x", 15, NULL));
        ASSERT(!compiler_diag_line("", 0, &d));
        ASSERT(compiler_diag_scan(NULL, cd_take, NULL) == 0);
        ASSERT(compiler_diag_scan(cd_text, NULL, NULL) == 0);
        static const char *const bad[] = {
            "a.c:-1: error: x",
            "a.c:2147483648: error: x",
            "a.c:9999999999999999999999999999999999999: error: x",
            "a.c:1:2147483648: error: x",
            "a.c:1:9999999999999999999999999999999999999: error: x",
            "a.c:2147483648:(.text+0x1): undefined reference to `x'",
        };
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            ASSERT(!compiler_diag_line(bad[i], strlen(bad[i]), &d));
            ASSERT(memcmp(&d, untouched(), sizeof d) == 0);
        }
        char edge[100];
        int n = snprintf(edge, sizeof edge, "a.c:%d:%d: error: x", INT_MAX, INT_MAX);
        ASSERT(n > 0 && (size_t)n < sizeof edge);
        ASSERT(compiler_diag_line(edge, (size_t)n, &d));
        ASSERT(d.line == INT_MAX && d.col == INT_MAX);
        errno = ERANGE;
        ASSERT(compiler_diag_line("a.c:0:0: error: x", 18, &d));
        ASSERT(d.line == 0 && d.col == 0);
    } TEST_END
    return failures;
}

int test_compiler_diag(void)
{
    return cd_error() + cd_severities() + cd_colon_path() + cd_linker() +
           cd_other_lines() + cd_scan_order() + cd_scan_stops() +
           cd_scan_empty() + cd_bounds() + cd_long_file() + cd_rename() +
           cd_rename_refused() + cd_line_text() + cd_invalid_bounds();
}
