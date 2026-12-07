/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Human terminal card for `z23 fleet board` replies.
 * Canonical JSON stays byte-identical: only the fleet board success
 * shapes render. Any other shape, or a short buffer, returns 0 so the
 * caller prints canonical JSON. Untrusted strings are sanitized to
 * 0x20..0x7e. This file allocates nothing.
 */

#include "command/cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Sanitized copy into dst, at most room columns, with no ellipsis. */
static size_t board_copy(char *dst, size_t cap, const char *src, size_t src_n,
                         size_t room)
{
    size_t n = 0;
    size_t i = 0;
    if (room + 1u < cap)
        cap = room + 1u;
    while (src && i < src_n && n + 1u < cap) {
        unsigned char c = (unsigned char)src[i++];
        dst[n++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
    }
    dst[n] = '\0';
    return i;
}

/* Sanitized copy that ends a cut value with ... */
static void board_clip(char *dst, size_t cap, const char *src, size_t src_n,
                       size_t room)
{
    size_t i = board_copy(dst, cap, src, src_n, room);
    size_t n = strlen(dst);

    if (src && i < src_n && n >= 3u)
        memcpy(dst + n - 3u, "...", 4u);
}

/* Identity field: empty source becomes fallback, hard-cut, no ellipsis. */
static void board_field(char *dst, size_t cap, const char *src, size_t n,
                        const char *fallback, size_t room)
{
    if (!src || n == 0)
        board_copy(dst, cap, fallback, fallback ? strlen(fallback) : 0, room);
    else
        board_copy(dst, cap, src, n, room);
}

/* One ANSI-wrapped token. A NULL code, or ansi off, stays plain. */
static void board_tag(struct buf *b, const struct zcl_cli_render_env *e,
                      const char *code, const char *s)
{
    if (!e->ansi || !code)
        buf_printf(b, "%s", s);
    else
        buf_printf(b, "\033[%sm%s\033[0m", code, s);
}

static int board_columns(const struct zcl_cli_render_env *e)
{
    return e->width > 0 ? e->width : 40;
}

static bool board_known(const char *schema)
{
    return strcmp(schema, "zcl.fleet_board_list.v1") == 0 ||
           strcmp(schema, "zcl.fleet_board_post.v1") == 0 ||
           strcmp(schema, "zcl.fleet_board_post_id.v1") == 0;
}

/* Prefer data.count, then data.returned. Missing both means no count. */
static bool board_count(const struct json_value *data, int64_t *n)
{
    const struct json_value *cv = json_get(data, "count");

    if (!cv || cv->type != JSON_INT)
        cv = json_get(data, "returned");
    if (!cv || cv->type != JSON_INT)
        return false;
    *n = json_get_int(cv);
    return true;
}

/* A ref of only '0' digits (the 64-zero sentinel included) is absent. */
static bool board_ref_shown(const char *ref)
{
    if (!ref || !ref[0])
        return false;
    while (*ref == '0')
        ref++;
    return *ref != '\0';
}

static size_t board_line_n(const char *src, size_t src_n)
{
    size_t i = 0;

    while (i < src_n && src[i] != '\n' && src[i] != '\r')
        i++;
    return i;
}

/* Take the span before mark. Rejects a missing or empty span. */
static bool board_take(const char *s, const char *mark, const char **out,
                       size_t *n, const char **rest)
{
    const char *end = s ? strstr(s, mark) : NULL;

    if (!end || end == s)
        return false;
    *out = s;
    *n = (size_t)(end - s);
    *rest = end + strlen(mark);
    return true;
}

/* Grep line: "<ts> <host12> [kind] <agent>: <text>  (id <hex>)". */
struct board_fields {
    const char *kind;
    size_t kind_n;
    const char *agent;
    size_t agent_n;
    const char *body;
    size_t body_n;
    const char *id;
    size_t id_n;
};

static bool board_line_fields(const char *line, struct board_fields *f)
{
    const char *p;
    const char *rest = NULL;
    const char *bracket;

    memset(f, 0, sizeof(*f));
    bracket = line ? strstr(line, " [") : NULL;
    if (!bracket)
        return false;
    if (!board_take(bracket + 2, "] ", &f->kind, &f->kind_n, &rest))
        return false;
    if (!board_take(rest, ": ", &f->agent, &f->agent_n, &rest))
        return false;
    p = strstr(rest, "  (id ");
    if (!p)
        return false;
    f->body = rest;
    f->body_n = (size_t)(p - rest);
    if (!board_take(p + 6, ")", &f->id, &f->id_n, &rest))
        return false;
    return f->id_n > 0;
}

static const char *board_body_src(const struct json_value *post, size_t *n)
{
    const char *text = json_get_str(json_get(post, "text"));
    const char *summary = json_get_str(json_get(post, "summary"));

    if (text[0]) {
        *n = strlen(text);
        return text;
    }
    *n = strlen(summary);
    return summary;
}

static void board_dim_piece(struct buf *b, const struct zcl_cli_render_env *e,
                            const char *label, const char *val)
{
    if (!val[0])
        return;
    buf_printf(b, "  ");
    if (e->ansi)
        buf_printf(b, "\033[2m%s %s\033[0m", label, val);
    else
        buf_printf(b, "%s %s", label, val);
}

static void board_list_header(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *data)
{
    int64_t n = 0;
    char scope_s[64];
    char room_s[64];
    const char *scope = json_get_str(json_get(data, "scope"));
    const char *room = json_get_str(json_get(data, "room"));
    bool have = board_count(data, &n);

    board_copy(scope_s, sizeof(scope_s), scope, strlen(scope), 32u);
    board_copy(room_s, sizeof(room_s), room, strlen(room), 32u);
    board_tag(b, e, "1", "fleet board");
    if (have)
        buf_printf(b, "  %" PRId64 " post%s", n, n == 1 ? "" : "s");
    board_dim_piece(b, e, "scope", scope_s);
    board_dim_piece(b, e, "room", room_s);
    buf_printf(b, "\n");
}

static void board_emit_row(struct buf *b, const struct zcl_cli_render_env *e,
                           const char *kind_s, const char *agent_s,
                           const char *id_s, const char *preview)
{
    buf_printf(b, "[");
    board_tag(b, e, "1", kind_s);
    buf_printf(b, "] %s  ", agent_s);
    board_tag(b, e, "2", id_s);
    buf_printf(b, "  %s\n", preview);
}

/* [kind] agent  id12  preview, with the preview cut so the row fits. */
static void board_fit_row(struct buf *b, const struct zcl_cli_render_env *e,
                          const char *kind, size_t kind_n, const char *agent,
                          size_t agent_n, const char *id, size_t id_n,
                          const char *body, size_t body_n)
{
    char kind_s[32];
    char agent_s[48];
    char id_s[16];
    char preview[240];
    int width = board_columns(e);
    int room;
    size_t prefix;

    board_field(kind_s, sizeof(kind_s), kind, kind_n, "?", 24u);
    board_field(agent_s, sizeof(agent_s), agent, agent_n, "-", 32u);
    board_field(id_s, sizeof(id_s), id, id_n, "-", 12u);
    prefix = 1u + strlen(kind_s) + 2u + strlen(agent_s) + 2u +
             strlen(id_s) + 2u;
    room = width - (int)prefix;
    if (room < 0)
        room = 0;
    if ((size_t)room >= sizeof(preview))
        room = (int)sizeof(preview) - 1;
    if (!body) {
        body = "";
        body_n = 0;
    }
    body_n = board_line_n(body, body_n);
    board_clip(preview, sizeof(preview), body, body_n, (size_t)room);
    board_emit_row(b, e, kind_s, agent_s, id_s, preview);
}

static void board_object_row(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *post)
{
    const char *kind = json_get_str(json_get(post, "kind"));
    const char *agent = json_get_str(json_get(post, "agent"));
    const char *id = json_get_str(json_get(post, "id"));
    size_t body_n = 0;
    const char *body = board_body_src(post, &body_n);

    board_fit_row(b, e, kind, strlen(kind), agent, strlen(agent), id,
                  strlen(id), body, body_n);
}

static void board_string_row(struct buf *b, const struct zcl_cli_render_env *e,
                             const char *line)
{
    struct board_fields f;
    char raw[240];
    int width;

    if (line && board_line_fields(line, &f)) {
        board_fit_row(b, e, f.kind, f.kind_n, f.agent, f.agent_n, f.id,
                      f.id_n, f.body, f.body_n);
        return;
    }
    width = board_columns(e);
    board_clip(raw, sizeof(raw), line ? line : "", line ? strlen(line) : 0,
               (size_t)width);
    buf_printf(b, "%s\n", raw);
}

static void board_list_rows(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *rows, bool objects)
{
    size_t n = rows ? json_size(rows) : 0;
    size_t shown = n < e->max_rows ? n : e->max_rows;
    size_t i;

    for (i = 0; i < shown; i++) {
        const struct json_value *item = json_at(rows, i);
        if (objects && item && item->type == JSON_OBJ)
            board_object_row(b, e, item);
        else
            board_string_row(b, e, item ? json_get_str(item) : "");
    }
    if (shown < n)
        buf_printf(b, "... (%zu more)\n", n - shown);
}

static void board_list(struct buf *b, const struct zcl_cli_render_env *e,
                       const struct json_value *data)
{
    const struct json_value *posts = json_get(data, "posts");
    const struct json_value *lines = json_get(data, "lines");

    board_list_header(b, e, data);
    if (posts && posts->type == JSON_ARR)
        board_list_rows(b, e, posts, true);
    else if (lines && lines->type == JSON_ARR)
        board_list_rows(b, e, lines, false);
}

static void board_kv(struct buf *b, const struct zcl_cli_render_env *e,
                     const char *key, const char *val)
{
    char label[8];
    char shown[240];
    int room;

    if (!val || !val[0])
        return;
    room = board_columns(e) - 7;
    if (room < 0)
        room = 0;
    if ((size_t)room >= sizeof(shown))
        room = (int)sizeof(shown) - 1;
    snprintf(label, sizeof(label), "%-5s", key);
    board_clip(shown, sizeof(shown), val, strlen(val), (size_t)room);
    if (e->ansi)
        buf_printf(b, "\033[2m%s\033[0m  %s\n", label, shown);
    else
        buf_printf(b, "%s  %s\n", label, shown);
}

static void board_ref_line(struct buf *b, const struct zcl_cli_render_env *e,
                           const char *ref)
{
    if (!board_ref_shown(ref))
        return;
    board_kv(b, e, "ref", ref);
}

static void board_body_line(struct buf *b, const char *src, size_t n, int room)
{
    char line[240];

    if (room < 0)
        room = 0;
    if ((size_t)room >= sizeof(line))
        room = (int)sizeof(line) - 1;
    board_clip(line, sizeof(line), src, n, (size_t)room);
    buf_printf(b, "  %s\n", line);
}

static void board_body(struct buf *b, const struct zcl_cli_render_env *e,
                       const char *text)
{
    int room = board_columns(e) - 2;
    const char *p = text && text[0] ? text : NULL;

    buf_printf(b, "\n");
    while (p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (n && p[n - 1] == '\r')
            n--;
        board_body_line(b, p, n, room);
        p = nl ? nl + 1 : NULL;
    }
}

static void board_post_card(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *data)
{
    char id_s[16];
    char kind_s[32];
    char scope_s[32];
    char room_s[32];
    char agent_s[48];
    const char *id = json_get_str(json_get(data, "id"));
    const char *kind = json_get_str(json_get(data, "kind"));
    const char *scope = json_get_str(json_get(data, "scope"));
    const char *room = json_get_str(json_get(data, "room"));
    const char *agent = json_get_str(json_get(data, "agent"));
    const char *ref = json_get_str(json_get(data, "ref"));
    const char *text = json_get_str(json_get(data, "text"));

    board_field(id_s, sizeof(id_s), id, strlen(id), "-", 12u);
    board_field(kind_s, sizeof(kind_s), kind, strlen(kind), "", 24u);
    board_field(scope_s, sizeof(scope_s), scope, strlen(scope), "", 24u);
    board_field(room_s, sizeof(room_s), room, strlen(room), "", 24u);
    board_field(agent_s, sizeof(agent_s), agent, strlen(agent), "", 32u);
    board_tag(b, e, "1", "board post");
    buf_printf(b, " ");
    board_tag(b, e, "2", id_s);
    buf_printf(b, "\n");
    board_kv(b, e, "kind", kind_s);
    board_kv(b, e, "scope", scope_s);
    board_kv(b, e, "room", room_s);
    board_kv(b, e, "agent", agent_s);
    board_ref_line(b, e, ref);
    board_body(b, e, text);
}

static void board_posted(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *data)
{
    char id_s[16];
    char kind_s[32];
    const char *id = json_get_str(json_get(data, "id"));
    const char *kind = json_get_str(json_get(data, "kind"));

    board_field(id_s, sizeof(id_s), id, strlen(id), "-", 12u);
    board_field(kind_s, sizeof(kind_s), kind, strlen(kind), "?", 24u);
    board_tag(b, e, "1", "posted");
    buf_printf(b, " [");
    board_tag(b, e, "1", kind_s);
    buf_printf(b, "] ");
    board_tag(b, e, "2", id_s);
    buf_printf(b, "\n");
}

size_t zcl_cli_render_board(const struct json_value *root,
                            const char *command_path,
                            const struct zcl_cli_render_env *env, char *out,
                            size_t cap)
{
    struct buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    const char *schema;
    const struct json_value *data;

    (void)command_path;
    if (!root || !env || !env->human || !out || cap == 0)
        return 0;
    schema = json_get_str(json_get(root, "data_schema"));
    if (!board_known(schema))
        return 0;
    data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return 0;

    out[0] = '\0';
    if (strcmp(schema, "zcl.fleet_board_list.v1") == 0)
        board_list(&b, env, data);
    else if (strcmp(schema, "zcl.fleet_board_post.v1") == 0)
        board_post_card(&b, env, data);
    else
        board_posted(&b, env, data);
    if (b.overflow) {
        out[0] = '\0';
        return 0;
    }
    return b.len;
}
