/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse lines of compiler output into diagnostics, for the lab and
 * the hotswap probe, and give the text of the line a diagnostic names. The
 * lab compiles one source, so it keeps the location and the words; the
 * probe compiles a copy whose path it writes back, so it keeps the file and
 * the line too. */

#include "command/compiler_diag.h"

#include "zutf8/zutf8.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool severity(const char *p, char *sev, const char **rest)
{
    static const struct { const char *text; const char *name; } k[] = {
        { " fatal error: ", "error" }, { " error: ", "error" },
        { " warning: ", "warning" },   { " note: ", "note" },
    };
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        size_t n = strlen(k[i].text);
        if (strncmp(p, k[i].text, n) == 0) {
            snprintf(sev, 8, "%s", k[i].name);
            *rest = p + n;
            return true;
        }
    }
    return false;
}

/* GNU ld source locations carry a section offset instead of a column. */
static bool linker_severity(const char *p, char *sev, const char **rest)
{
    static const char prefix[] = "(.text+0x";
    static const char marker[] = "): undefined reference to ";
    if (strncmp(p, prefix, sizeof(prefix) - 1) != 0)
        return false;
    p += sizeof(prefix) - 1;
    if (!isxdigit((unsigned char)*p))
        return false;
    while (isxdigit((unsigned char)*p))
        p++;
    if (strncmp(p, marker, sizeof(marker) - 1) != 0 || !p[sizeof(marker) - 1])
        return false;
    snprintf(sev, 8, "error");
    *rest = p + 3;
    return true;
}

/* Parse "file:line:col: severity: message" (column optional). */
static bool location_number(const char *p, char **end, long *value)
{
    errno = 0;
    *value = strtol(p, end, 10);
    return *end != p && errno != ERANGE && *value >= 0 && *value <= INT_MAX;
}

static int location(const char *p, struct compiler_diag *got,
                     const char **msg)
{
    char *end;
    long ln, col = 0;
    bool line_valid = location_number(p + 1, &end, &ln);
    if (end == p + 1)
        return 0;
    bool has_col = *end == ':' && isdigit((unsigned char)end[1]);
    bool col_valid = true;
    if (has_col)
        col_valid = location_number(end + 1, &end, &col);
    if (*end != ':')
        return 0;
    if (!(severity(end + 1, got->severity, msg) ||
          linker_severity(end + 1, got->severity, msg)))
        return 0;
    if (has_col && strncmp(end + 1, "(.text+0x", 9) == 0)
        return -1;
    if (!line_valid || !col_valid)
        return -1;
    got->line = (int)ln;
    got->col = (int)col;
    return 1;
}

bool compiler_diag_line(const char *line, size_t len,
                        struct compiler_diag *d)
{
    if (!line || !d || len == 0)
        return false;
    struct compiler_diag got; /* written whole, and only on success */
    char buf[COMPILER_DIAG_LINE];
    snprintf(buf, sizeof(buf), "%.*s",
             (int)(len < sizeof(buf) - 1 ? len : sizeof(buf) - 1), line);
    const char *p = strchr(buf, ':');
    while (p) {
        const char *msg;
        int match = location(p, &got, &msg);
        if (match < 0)
            return false;
        if (match > 0) {
            /* The file is everything before the colon that opens the
             * location, which is as long as the line lets it be. */
            size_t file_len = (size_t)(p - buf);
            memcpy(got.file, buf, file_len);
            got.file[file_len] = '\0';
            snprintf(got.message, sizeof(got.message), "%s", msg);
            *d = got;
            return true;
        }
        p = strchr(p + 1, ':');
    }
    return false;
}

size_t compiler_diag_scan(const char *text,
                          bool (*sink)(void *ctx,
                                       const struct compiler_diag *diagnostic),
                          void *ctx)
{
    if (!text || !sink)
        return 0;
    size_t n = 0;
    const char *line = text;
    while (*line) {
        const char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        struct compiler_diag d;
        if (compiler_diag_line(line, len, &d)) {
            n++;
            if (!sink(ctx, &d))
                break;
        }
        line = nl ? nl + 1 : line + len;
    }
    return n;
}

size_t compiler_diag_line_text(const char *text, size_t len, size_t line,
                               char out[COMPILER_DIAG_LINE])
{
    if (!text || !out || line == 0)
        return 0;
    size_t start = 0;
    for (size_t l = 1; l < line; l++) {
        const char *nl = memchr(text + start, '\n', len - start);
        if (!nl)
            return 0;
        start = (size_t)(nl - text) + 1;
    }
    size_t end = start;
    while (end < len && text[end] != '\n')
        end++;
    size_t n = end - start;
    if (n == 0 || n >= COMPILER_DIAG_LINE || memchr(text + start, '\0', n))
        return 0;
    memcpy(out, text + start, n);
    out[n] = '\0';
    if (!zutf8_validate_n(out, n)) {
        out[0] = '\0';
        return 0;
    }
    return n;
}

void compiler_diag_rename(char *out, const char *copy, const char *name)
{
    if (!out || !copy || !copy[0] || !name)
        return;
    size_t copy_len = strlen(copy), name_len = strlen(name);
    for (char *p = strstr(out, copy); p; p = strstr(p, copy)) {
        char *start = p;
        while (start > out && !strchr("\n \"'", start[-1]))
            start--;
        size_t old_len = (size_t)(p - start) + copy_len;
        if ((p > start && p[-1] != '/') || name_len > old_len) {
            p += copy_len;
            continue;
        }
        size_t rest = strlen(p + copy_len) + 1;
        memmove(start + name_len, p + copy_len, rest);
        memcpy(start, name, name_len);
        p = start + name_len;
    }
}
