/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: The one rule for what counts as a change to persistent-schema code
 *          between two commits; see ship_schema_rule.h. */
#include "command/ship_schema_rule.h"

#include <string.h>

/* The bytes at [s, end): a line of a diff or header, without its newline. */
struct span {
    const char *s;
    const char *end;
};

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' ||
           c == '\r';
}

static size_t span_len(struct span x)
{
    return (size_t)(x.end - x.s);
}

static struct span past_spaces(struct span x)
{
    while (x.s < x.end && is_space(*x.s))
        x.s++;
    return x;
}

static bool starts_with(struct span x, const char *literal)
{
    size_t n = strlen(literal);
    return span_len(x) >= n && memcmp(x.s, literal, n) == 0;
}

/* A whole block-comment line: an opener whose remainder is comment body up
 * to the line's end, closed or not, then spaces. A run of stars ends the
 * body only at a slash, and is body only when a byte that is neither star
 * nor slash follows it. */
static bool whole_block_comment(struct span line)
{
    struct span x = past_spaces(line);
    if (!starts_with(x, "/*"))
        return false;
    x.s += 2;
    for (;;) {
        if (x.s == x.end)
            return true; /* an unclosed opener */
        if (*x.s != '*') {
            x.s++;
            continue;
        }
        while (x.s < x.end && *x.s == '*')
            x.s++;
        if (x.s < x.end && *x.s == '/') {
            x = past_spaces((struct span){ x.s + 1, x.end });
            return x.s == x.end;
        }
        if (x.s == x.end)
            return false; /* stars with nothing after: neither body nor closer */
        x.s++;
    }
}

/* A block-comment body line (a star that does not close) or a slash-slash
 * line. */
static bool comment_body_line(struct span line)
{
    struct span x = past_spaces(line);
    bool star = span_len(x) >= 1 && x.s[0] == '*' &&
                !(span_len(x) >= 2 && x.s[1] == '/');
    return star || starts_with(x, "//");
}

/* Does `needle` occur in the span, ASCII letters case-insensitively? */
static bool contains_ci(struct span x, const char *needle)
{
    size_t n = strlen(needle);
    for (size_t at = 0; at + n <= span_len(x); at++) {
        size_t i = 0;
        while (i < n) {
            char a = x.s[at + i], b = needle[i];
            if (a >= 'A' && a <= 'Z')
                a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z')
                b = (char)(b - 'A' + 'a');
            if (a != b)
                break;
            i++;
        }
        if (i == n)
            return true;
    }
    return false;
}

/* Every line the DDL filter matches, spelled out: its alternations and
 * optional groups, with single spaces, expanded. */
static const char *const ddl_needles[] = {
    "create table",              "create unique table",
    "create index",              "create unique index",
    "create view",               "create temp view",
    "create temporary view",     "create trigger",
    "create temp trigger",       "create temporary trigger",
    "create materialized view",  "create or replace view",
    "create or replace trigger", "create or replace materialized view",
    "create virtual table",      "alter table",
    "drop table",                "drop index",
    "drop view",                 "drop trigger",
    "user_version",
};

static bool line_is_ddl(struct span line)
{
    if (whole_block_comment(line) || comment_body_line(line))
        return false;
    for (size_t i = 0; i < sizeof(ddl_needles) / sizeof(ddl_needles[0]); i++)
        if (contains_ci(line, ddl_needles[i]))
            return true;
    return false;
}

bool zcl_ship_schema_line_is_ddl(const char *line)
{
    if (!line)
        return false;
    return line_is_ddl((struct span){ line, line + strlen(line) });
}

/* `# define NODE_DB_SCHEMA_LATEST <digits>` with whitespace where the
 * filter allows it: the digits into out, or NULL. */
static const char *version_on_line(struct span line, char out[24])
{
    static const char key[] = "NODE_DB_SCHEMA_LATEST";
    struct span x = past_spaces(line);
    if (x.s == x.end || *x.s++ != '#')
        return NULL;
    x = past_spaces(x);
    if (!starts_with(x, "define"))
        return NULL;
    x.s += 6;
    struct span gap = past_spaces(x);
    if (gap.s == x.s || !starts_with(gap, key))
        return NULL;
    struct span after = { gap.s + sizeof(key) - 1, gap.end };
    x = past_spaces(after);
    size_t digits = 0;
    while (x.s + digits < x.end && x.s[digits] >= '0' && x.s[digits] <= '9')
        digits++;
    if (x.s == after.s || digits == 0 || digits >= 24)
        return NULL;
    memcpy(out, x.s, digits);
    out[digits] = '\0';
    return out;
}

bool zcl_ship_schema_version(const char *header_text, char out[24])
{
    if (!header_text)
        return false;
    struct span text = { header_text, header_text + strlen(header_text) };
    while (text.s < text.end) {
        const char *nl = memchr(text.s, '\n', span_len(text));
        struct span line = { text.s, nl ? nl : text.end };
        if (version_on_line(line, out))
            return true;
        text.s = nl ? nl + 1 : text.end;
    }
    return false;
}

bool zcl_ship_schema_version_moved(const char *before_header,
                                   const char *after_header)
{
    char before[24], after[24];
    return !zcl_ship_schema_version(before_header, before) ||
           !zcl_ship_schema_version(after_header, after) ||
           strcmp(before, after) != 0;
}

void zcl_ship_schema_list_add(char *files, size_t cap, const char *name)
{
    size_t nlen = strlen(name), used = strlen(files);
    char *at = files;
    while (*at) {
        size_t len = strcspn(at, "\n");
        int cmp = strncmp(at, name, len < nlen ? len : nlen);
        if (cmp == 0)
            cmp = len == nlen ? 0 : (len < nlen ? -1 : 1);
        if (cmp == 0)
            return;
        if (cmp > 0)
            break;
        at += len + (at[len] == '\n');
    }
    if (used + nlen + 2 > cap)
        return;
    memmove(at + nlen + 1, at, strlen(at) + 1);
    memcpy(at, name, nlen);
    at[nlen] = '\n';
}

void zcl_ship_schema_scan_diff(const char *diff, char *files, size_t cap)
{
    char file[1024] = "";
    struct span text = { diff, diff + strlen(diff) };
    while (text.s < text.end) {
        const char *nl = memchr(text.s, '\n', span_len(text));
        struct span line = { text.s, nl ? nl : text.end };
        if (starts_with(line, "+++ ")) {
            /* "+++ b/<path>": the path, to its first space or tab. */
            const char *tok = line.s + 4, *tok_end = tok;
            while (tok_end < line.end && *tok_end != ' ' && *tok_end != '\t')
                tok_end++;
            size_t len = span_len((struct span){ tok, tok_end });
            if (len > 2) {
                len -= 2;
                if (len >= sizeof(file))
                    len = sizeof(file) - 1;
                memcpy(file, tok + 2, len);
                file[len] = '\0';
            } else {
                file[0] = '\0';
            }
        } else if (line.s < line.end && line.s[0] == '+' && file[0]) {
            if (line_is_ddl((struct span){ line.s + 1, line.end }))
                zcl_ship_schema_list_add(files, cap, file);
        }
        text.s = nl ? nl + 1 : text.end;
    }
}

enum zcl_ship_schema_verdict zcl_ship_schema_decide(size_t changed,
                                                    bool accept)
{
    if (changed == 0)
        return ZCL_SHIP_SCHEMA_NONE;
    return accept ? ZCL_SHIP_SCHEMA_ACCEPT : ZCL_SHIP_SCHEMA_REFUSE;
}
