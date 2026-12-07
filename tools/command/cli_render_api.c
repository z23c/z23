/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Human terminal card for `z23 api` (ops.api) replies.
 * Canonical JSON is unchanged: only the zcl.ops_api.v1 success shape
 * renders, and every unrecognized shape or short buffer returns 0 so
 * the caller prints the canonical JSON. Untrusted remote strings are
 * sanitized to 0x20..0x7e, so no API response can carry an ANSI escape
 * sequence to the terminal.
 */

#include "command/cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Body objects nest at most this deep; deeper ones print as {...}. */
#define API_MAX_DEPTH 4

struct api_ctx {
    struct buf *b;
    const struct zcl_cli_render_env *e;
    size_t budget; /* row cap, from env->max_rows */
    size_t rows;   /* rows emitted so far */
};

/* Copy src sanitized to `room` columns; a cut value ends with ... */
static void api_value_copy(char *dst, size_t cap, const char *src,
                           size_t room)
{
    size_t n = 0;
    for (; src && *src && n < room && n + 1u < cap; src++) {
        unsigned char c = (unsigned char)*src;
        dst[n++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
    }
    dst[n] = '\0';
    if (src && *src && n >= 3u)
        memcpy(dst + n - 3u, "...", 4u);
}

/* Sanitized scalar text: strings through the sanitizer, numbers with
 * PRId64 / %g, bools and null as their JSON words. */
static void api_scalar_text(const struct json_value *v, char *out, size_t cap)
{
    switch (v ? v->type : JSON_NULL) {
    case JSON_STR:
        api_value_copy(out, cap, json_get_str(v), cap);
        break;
    case JSON_INT:
        snprintf(out, cap, "%" PRId64, json_get_int(v));
        break;
    case JSON_REAL:
        snprintf(out, cap, "%g", json_get_real(v));
        break;
    case JSON_BOOL:
        snprintf(out, cap, "%s", json_get_bool(v) ? "true" : "false");
        break;
    default:
        snprintf(out, cap, "null");
        break;
    }
}

/* One ANSI-wrapped token: escape pair only when ansi; NULL code is plain. */
static void api_tag(struct buf *b, const struct zcl_cli_render_env *e,
                    const char *code, const char *s)
{
    if (!e->ansi || !code) {
        buf_printf(b, "%s", s);
        return;
    }
    buf_printf(b, "\033[%sm%s\033[0m", code, s);
}

/* Header: <METHOD> <PATH>  [HTTP <status> via <transport>]: bold method,
 * dim bracket, the status green only while it is a 2xx. */
static void api_header(struct buf *b, const struct zcl_cli_render_env *e,
                       const struct json_value *data)
{
    char method[16], path[192], transport[48], status[24];
    int64_t code = json_get_int(json_get(data, "http_status"));
    bool ok_status = code >= 200 && code < 300;

    api_value_copy(method, sizeof(method),
                   json_get_str(json_get(data, "method")), sizeof(method));
    api_value_copy(path, sizeof(path), json_get_str(json_get(data, "path")),
                   sizeof(path));
    api_value_copy(transport, sizeof(transport),
                   json_get_str(json_get(data, "transport")),
                   sizeof(transport));
    if (!method[0])
        snprintf(method, sizeof(method), "-");
    if (!transport[0])
        snprintf(transport, sizeof(transport), "-");
    snprintf(status, sizeof(status), "%" PRId64, code);

    api_tag(b, e, "1", method);
    buf_printf(b, " %s  ", path);
    if (e->ansi)
        buf_printf(b, "\033[2m[HTTP ");
    else
        buf_printf(b, "[HTTP ");
    api_tag(b, e, ok_status ? "32" : NULL, status);
    if (e->ansi)
        buf_printf(b, "\033[2m via %s]\033[0m", transport);
    else
        buf_printf(b, " via %s]", transport);
    buf_printf(b, "\n");
}

/* Widest key among an object's direct children, capped, for alignment. */
static size_t api_key_width(const struct json_value *obj)
{
    size_t kw = 0;
    for (size_t i = 0; i < obj->num_children; i++) {
        const char *key = obj->keys[i] ? obj->keys[i] : "";
        if (strlen(key) > kw)
            kw = strlen(key);
    }
    return kw > 24u ? 24u : kw;
}

/* One "key  value" row: 2*depth spaces, dim key padded to kw, value cut. */
static void api_kv_row(struct api_ctx *c, const char *key, size_t kw,
                       const char *value, int depth)
{
    char key_clean[96], val[512];
    size_t klen, used, room;

    c->rows++;
    api_value_copy(key_clean, sizeof(key_clean), key, sizeof(key_clean));
    klen = strlen(key_clean);
    used = 2u * (size_t)depth + (klen < kw ? kw : klen) + 2u;
    room = (size_t)c->e->width > used ? (size_t)c->e->width - used : 1u;
    buf_printf(c->b, "%*s", depth * 2, "");
    api_tag(c->b, c->e, "2", key_clean);
    for (size_t i = klen; i < kw; i++)
        buf_printf(c->b, " ");
    buf_printf(c->b, "  ");
    api_value_copy(val, sizeof(val), value, room);
    buf_printf(c->b, "%s\n", val);
}

/* Render one body node: objects open a section (the root does not),
 * arrays label items [i], scalars take one row. */
static void api_node(struct api_ctx *c, const char *label,
                     const struct json_value *v, size_t kw, int depth)
{
    char idx[24], val[512];

    if (c->rows >= c->budget)
        return;
    if (v->type == JSON_OBJ) {
        if (v->num_children == 0u || depth >= API_MAX_DEPTH) {
            api_kv_row(c, label, kw, v->num_children ? "{...}" : "{}",
                       depth);
            return;
        }
        if (depth > 0) {
            c->rows++;
            api_value_copy(val, sizeof(val), label, sizeof(val));
            buf_printf(c->b, "%*s", depth * 2, "");
            api_tag(c->b, c->e, "2", val);
            buf_printf(c->b, ":\n");
        }
        kw = api_key_width(v);
        for (size_t i = 0; i < v->num_children && c->rows < c->budget; i++)
            api_node(c, v->keys[i], &v->children[i], kw, depth + 1);
        return;
    }
    if (v->type == JSON_ARR) {
        if (v->num_children == 0u) {
            api_kv_row(c, label, kw, "[]", depth);
            return;
        }
        for (size_t i = 0; i < v->num_children && c->rows < c->budget; i++) {
            snprintf(idx, sizeof(idx), "[%zu]", i);
            api_node(c, idx, &v->children[i], 0u, depth + 1);
        }
        return;
    }
    api_scalar_text(v, val, sizeof(val));
    api_kv_row(c, label, kw, val, depth);
}

/* Rows api_node would emit for v: same shape, so the footer can name
 * exactly what was held back. */
static size_t api_count_node(const struct json_value *v, int depth)
{
    size_t rows = 0;

    if (v->type == JSON_OBJ) {
        if (v->num_children == 0u || depth >= API_MAX_DEPTH)
            return 1u;
        for (size_t i = 0; i < v->num_children; i++)
            rows += api_count_node(&v->children[i], depth + 1);
        return rows + (depth > 0 ? 1u : 0u); /* the section line */
    }
    if (v->type == JSON_ARR) {
        for (size_t i = 0; i < v->num_children; i++)
            rows += api_count_node(&v->children[i], depth + 1);
        return rows ? rows : 1u;
    }
    return 1u;
}

/* One source line wrapped at spaces to room, sanitized, indented. */
static void api_wrap_line(struct buf *b, const char *line, size_t len,
                          size_t room)
{
    while (len > 0u) {
        size_t take = len > room ? room : len;
        size_t at = take;
        while (at > 0u && line[at] != ' ')
            at--;
        if (take < len && at > 0u)
            take = at;
        buf_printf(b, "  ");
        for (size_t i = 0; i < take; i++) {
            unsigned char ch = (unsigned char)line[i];
            buf_printf(b, "%c", (ch >= 0x20 && ch <= 0x7e) ? (char)ch : '?');
        }
        buf_printf(b, "\n");
        line += take;
        len -= take;
        while (len > 0u && *line == ' ') {
            line++;
            len--;
        }
    }
}

/* Plain-text body: each source line sanitized and wrapped to the width;
 * newlines and blank lines are preserved. */
static void api_body_text(struct buf *b, const struct zcl_cli_render_env *e,
                          const char *s)
{
    size_t room = (size_t)e->width > 2u ? (size_t)e->width - 2u : 1u;
    for (; s && *s;) {
        const char *nl = strchr(s, '\n');
        size_t len = nl ? (size_t)(nl - s) : strlen(s);
        api_wrap_line(b, s, len, room);
        if (!nl)
            break;
        if (len == 0u) /* keep a blank line visible */
            buf_printf(b, "\n");
        s = nl + 1;
    }
}

/* Scalar body: strings keep their wrapped lines, others one line. */
static void api_body_scalar(struct buf *b,
                            const struct zcl_cli_render_env *e,
                            const struct json_value *body)
{
    char val[512];

    if (body && body->type == JSON_STR) {
        api_body_text(b, e, json_get_str(body));
        return;
    }
    api_scalar_text(body, val, sizeof(val));
    buf_printf(b, "  %s\n", val);
}

/* Shape match: only the ok zcl.ops_api.v1 envelope of ops.api / api. */
static bool api_shape_ok(const struct json_value *root,
                         const char *command_path,
                         const struct json_value **data_out)
{
    const struct json_value *data;

    if (strcmp(command_path, "ops.api") != 0 &&
        strcmp(command_path, "api") != 0)
        return false;
    if (!json_get_bool(json_get(root, "ok")))
        return false;
    data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return false;
    if (strcmp(json_get_str(json_get(data, "schema")), "zcl.ops_api.v1") != 0)
        return false;
    *data_out = data;
    return true;
}

size_t zcl_cli_render_api(const struct json_value *root,
                          const char *command_path,
                          const struct zcl_cli_render_env *env,
                          char *out, size_t cap)
{
    struct buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    const struct json_value *data, *body;

    if (!root || !command_path || !env || !env->human || !out || !cap)
        return 0;
    if (!api_shape_ok(root, command_path, &data))
        return 0;

    out[0] = '\0';
    api_header(&b, env, data);
    body = json_get(data, "body");
    if (body && (body->type == JSON_OBJ || body->type == JSON_ARR)) {
        struct api_ctx c = {&b, env, env->max_rows, 0};
        size_t total = api_count_node(body, 0);
        api_node(&c, "", body, 0u, 0);
        if (c.rows < total)
            buf_printf(&b, "  ... (%zu more, --json for full)\n",
                       total - c.rows);
    } else {
        api_body_scalar(&b, env, body);
    }
    if (b.overflow) {
        if (b.len < cap)
            out[b.len] = '\0';
        return 0;
    }
    return b.len;
}
