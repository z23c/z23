/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_wiki - terminal presentation of `z23 wiki [topic]`
 * (zcl.wiki_node.v1), `z23 discover read <page>` (zcl.wiki_page.v1),
 * and documentation search (zcl.docs_search.v1).
 *
 * Same contract as cli_render.c: the canonical JSON is computed first and
 * is untouched; this only runs when a human is watching. Any shape it does
 * not recognize, or output that would not fit, returns 0 and the caller
 * prints the canonical JSON. Allocates nothing. */

#include "command/cli_render.h"
#include "json/json.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

struct wbuf {
    char *p;
    size_t cap;
    size_t len;
    bool overflow;
};

/* Formatted append straight into the output; anything that does not fit
 * marks overflow so the caller falls back to the canonical JSON. */
static void w_printf(struct wbuf *b, const char *fmt, ...)
{
    if (b->overflow)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->len) {
        b->overflow = true;
        b->p[b->len] = '\0';
        return;
    }
    b->len += (size_t)n;
}

static void w_puts(struct wbuf *b, const char *s)
{
    if (s)
        w_printf(b, "%s", s);
}

/* Longest prefix of s that fits `room` bytes without splitting UTF-8. */
static size_t w_fit(const char *s, size_t room)
{
    size_t n = strlen(s);
    if (n <= room)
        return n;
    while (room > 0 && ((unsigned char)s[room] & 0xC0) == 0x80)
        room--;
    return room;
}

static void w_header(struct wbuf *b, const struct zcl_cli_render_env *e,
                     const struct json_value *data)
{
    const char *title = json_get_str(json_get(data, "title"));
    const char *path = json_get_str(json_get(data, "path"));
    if (e->ansi)
        w_puts(b, "\033[1m");
    w_puts(b, title && title[0] ? title : "Z23 documentation");
    if (e->ansi)
        w_puts(b, "\033[0m");
    if (path && path[0]) {
        w_puts(b, "  (");
        w_puts(b, path);
        w_puts(b, ")");
    }
    w_puts(b, "\n");
}

static size_t w_slug_width(const struct json_value *kids, size_t rows,
                           size_t width)
{
    size_t w = 4;
    for (size_t i = 0; i < rows; i++) {
        const char *p = json_get_str(json_get(json_at(kids, i), "path"));
        size_t n = p ? strlen(p) : 0;
        if (n > w)
            w = n;
    }
    return w > width / 2 ? width / 2 : w;
}

static void w_row(struct wbuf *b, const char *slug, const char *title,
                  size_t sw, size_t width)
{
    size_t sn = w_fit(slug, sw);
    size_t used = 2 + sw + 2;
    size_t room = width > used ? width - used : 1;
    w_printf(b, "  %.*s%*s  %.*s\n", (int)sn, slug, (int)(sw - sn), "",
             (int)w_fit(title, room), title);
}

/* Continuation for the next window of children (the producer's real
 * `next_after` field), plus the first suggested follow-up. */
static void w_node_hints(struct wbuf *b, const struct json_value *data)
{
    const struct json_value *after = json_get(data, "next_after");
    const struct json_value *next = json_get(data, "next");
    const char *first = next && next->type == JSON_ARR && next->num_children
                            ? json_get_str(json_at(next, 0))
                            : NULL;
    /* The renderer never sees the flags the command was typed with
     * (--docsdir, --codedir, ...), so the hint names only what to add. */
    if (after && after->type == JSON_INT)
        w_printf(b, "\nThere are more topics to browse.\nmore: run the same command with --after=%lld\n",
                 (long long)json_get_int(after));
    if (first && first[0])
        w_printf(b, "%snext: %s\n", after ? "" : "\n", first);
}

static void w_node(struct wbuf *b, const struct zcl_cli_render_env *e,
                   const struct json_value *data)
{
    const struct json_value *kids = json_get(data, "children");
    size_t n = kids && kids->type == JSON_ARR ? kids->num_children : 0;
    size_t rows = n > e->max_rows ? e->max_rows : n;
    size_t width = (size_t)e->width;
    w_header(b, e, data);
    w_puts(b, "\n");
    size_t sw = w_slug_width(kids, rows, width);
    for (size_t i = 0; i < rows; i++) {
        const struct json_value *k = json_at(kids, i);
        const char *slug = json_get_str(json_get(k, "path"));
        const char *title = json_get_str(json_get(k, "title"));
        w_row(b, slug ? slug : "?", title ? title : "", sw, width);
    }
    if (n > rows)
        w_printf(b, "... (%zu more in this window; add --json to see them)\n",
                 n - rows);
    w_node_hints(b, data);
}

/* A page is shown whole or not at all: text that does not fit the human
 * buffer returns 0 so the caller prints the canonical JSON (which carries
 * the text and next_offset exactly). Never a silent cut. */
static void w_page(struct wbuf *b, const struct zcl_cli_render_env *e,
                   const struct json_value *data)
{
    const char *text = json_get_str(json_get(data, "text"));
    const struct json_value *noff = json_get(data, "next_offset");
    w_header(b, e, data);
    w_puts(b, "\n");
    if (text)
        w_printf(b, "%s\n", text);
    if (noff && noff->type == JSON_INT)
        w_printf(b, "\nThis page continues. To keep reading:\nmore: run the same command with --offset=%lld\n",
                 (long long)json_get_int(noff));
}

/* Search paths are displayed as data, never interpolated into a shell
 * command. Refuse control characters so an untrusted page cannot inject
 * terminal escapes; the caller can fall back to the canonical JSON. */
static bool w_safe_text(const char *s)
{
    if (!s)
        return false;
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || (unsigned char)*s == 0x7f)
            return false;
    return true;
}

static bool w_search_valid(const struct json_value *matches,
                           const struct json_value *partial)
{
    if (!matches || matches->type != JSON_ARR || !partial ||
        partial->type != JSON_BOOL || matches->num_children > 3)
        return false;
    for (size_t i = 0; i < matches->num_children; i++) {
        const struct json_value *match = json_at(matches, i);
        const char *page = json_get_str(json_get(match, "page"));
        const char *title = json_get_str(json_get(match, "title"));
        if (!w_safe_text(page) || !page[0] || !w_safe_text(title))
            return false;
        const struct json_value *input = json_get(json_get(match, "read"), "input");
        const struct json_value *offset = json_get(input, "offset");
        if (offset && (offset->type != JSON_INT || json_get_int(offset) < 0))
            return false;
    }
    return true;
}

static bool w_search(struct wbuf *b, const struct zcl_cli_render_env *e,
                     const struct json_value *data)
{
    const struct json_value *matches = json_get(data, "matches");
    const struct json_value *partial = json_get(data, "partial");
    if (!w_search_valid(matches, partial))
        return false;
    w_puts(b, "Documentation search\n\n");
    size_t rows = matches->num_children > e->max_rows
                      ? e->max_rows : matches->num_children;
    for (size_t i = 0; i < rows; i++) {
        const struct json_value *match = json_at(matches, i);
        const char *page = json_get_str(json_get(match, "page"));
        const char *title = json_get_str(json_get(match, "title"));
        w_row(b, page, title, (size_t)e->width / 2, (size_t)e->width);
        const struct json_value *input = json_get(json_get(match, "read"), "input");
        const struct json_value *offset = json_get(input, "offset");
        if (offset && json_get_int(offset) > 0)
            w_printf(b, "    offset: %lld\n", (long long)json_get_int(offset));
    }
    if (matches->num_children > rows)
        w_puts(b, "More results are available in JSON.\n");
    if (json_get_bool(partial))
        w_puts(b, "Partial search: results may be incomplete.\n");
    if (matches->num_children == 0)
        w_puts(b, json_get_bool(partial) ? "No matches in the scanned pages.\n"
                                        : "No matching pages.\n");
    else {
        const struct json_value *first = json_at(matches, 0);
        const struct json_value *input = json_get(json_get(first, "read"), "input");
        const struct json_value *docsdir = json_get(input, "docsdir");
        w_printf(b, "\nRead: z23 discover read PAGE%s%s\n",
                 json_get_int(json_get(input, "offset")) > 0 ? " --offset=OFFSET" : "",
                 docsdir && docsdir->type == JSON_STR ? " --docsdir=ROOT" : "");
    }
    return true;
}

size_t zcl_cli_render_wiki(const struct json_value *root,
                           const struct zcl_cli_render_env *env, char *out,
                           size_t cap)
{
    if (!root || !env || !env->human || !out || cap == 0)
        return 0;
    const struct json_value *data = json_get(root, "data");
    const char *ds = json_get_str(json_get(root, "data_schema"));
    if (!data || data->type != JSON_OBJ || !ds)
        return 0;
    struct wbuf b = { .p = out, .cap = cap, .len = 0, .overflow = false };
    out[0] = '\0';
    if (strcmp(ds, "zcl.wiki_node.v1") == 0)
        w_node(&b, env, data);
    else if (strcmp(ds, "zcl.wiki_page.v1") == 0)
        w_page(&b, env, data);
    else if (strcmp(ds, "zcl.docs_search.v1") == 0) {
        if (!w_search(&b, env, data))
            return 0;
    }
    else
        return 0;
    return b.overflow ? 0 : b.len;
}
