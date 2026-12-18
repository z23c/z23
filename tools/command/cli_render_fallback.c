/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Format otherwise unclaimed successful results for a terminal. */

#include "cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>

void buf_printf(struct buf *b, const char *fmt, ...)
{
    if (b->overflow)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->len) {
        b->overflow = true;
        return;
    }
    b->len += (size_t)n;
}

struct fallback_buf {
    struct buf text;
    size_t max_rows;
    int width;
};

static void fallback_bytes(struct fallback_buf *b, const char *s, size_t len)
{
    if (b->text.overflow || len >= b->text.cap - b->text.len) {
        b->text.overflow = true;
        return;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        b->text.p[b->text.len++] = c >= ' ' && c <= '~' ? (char)c : '?';
    }
    b->text.p[b->text.len] = 0;
}

static size_t fallback_line_length(const char *s, size_t length, int room)
{
    if (room <= 0 || length <= (size_t)room)
        return length;
    size_t split = (size_t)room;
    while (split > 0 && s[split] != ' ')
        split--;
    if (split)
        return split;
    const char *space = memchr(s, ' ', length);
    return space && space != s ? (size_t)(space - s) : length;
}

static void fallback_string(struct fallback_buf *b, const char *s, int indent)
{
    while (*s && !b->text.overflow) {
        const char *end = strchr(s, '\n');
        size_t length = end ? (size_t)(end - s) : strlen(s);
        size_t shown = fallback_line_length(s, length, b->width - indent);
        fallback_bytes(b, s, shown);
        s += shown;
        if (*s)
            s++;
        if (*s)
            buf_printf(&b->text, "\n%*s", indent, "");
    }
}

static bool fallback_container(const struct json_value *v)
{
    return v->type == JSON_ARR || v->type == JSON_OBJ;
}

static void fallback_scalar(struct fallback_buf *b, const struct json_value *v,
                            int indent)
{
    switch (v->type) {
    case JSON_STR: fallback_string(b, v->val.s, indent); break;
    case JSON_INT: buf_printf(&b->text, "%" PRId64, v->val.i); break;
    case JSON_REAL: buf_printf(&b->text, "%.17g", v->val.d); break;
    case JSON_BOOL: buf_printf(&b->text, "%s", v->val.b ? "true" : "false"); break;
    case JSON_NULL: buf_printf(&b->text, "null"); break;
    default: break;
    }
}

static void fallback_value(struct fallback_buf *b, const struct json_value *v,
                           int indent);

static void fallback_array_item(struct fallback_buf *b,
                                const struct json_value *v, size_t index,
                                int indent)
{
    if (fallback_container(v)) {
        buf_printf(&b->text, "%*s[%zu]\n", indent, "", index);
        fallback_value(b, v, indent + 2);
    } else {
        buf_printf(&b->text, "%*s- ", indent, "");
        fallback_scalar(b, v, indent + 2);
        buf_printf(&b->text, "\n");
    }
}

static bool fallback_inline_array(struct fallback_buf *b,
                                  const struct json_value *v, int indent)
{
    char line[241];
    struct fallback_buf probe = {.text = {.p = line, .cap = sizeof(line)}};
    if (v->num_children == 0 || v->num_children > b->max_rows)
        return false;
    for (size_t i = 0; i < v->num_children && !probe.text.overflow; i++) {
        const struct json_value *item = &v->children[i];
        if (fallback_container(item))
            return false;
        if (i)
            buf_printf(&probe.text, ", ");
        if (item->type == JSON_STR) {
            if (strchr(item->val.s, '\n') || strchr(item->val.s, ','))
                return false;
            fallback_bytes(&probe, item->val.s, strlen(item->val.s));
        } else {
            fallback_scalar(&probe, item, 0);
        }
    }
    if (probe.text.overflow || (int)probe.text.len > b->width - indent)
        return false;
    buf_printf(&b->text, "%*s%s\n", indent, "", line);
    return true;
}

static void fallback_array(struct fallback_buf *b, const struct json_value *v,
                           int indent)
{
    if (fallback_inline_array(b, v, indent))
        return;
    size_t shown = v->num_children < b->max_rows ? v->num_children : b->max_rows;
    for (size_t i = 0; i < shown && !b->text.overflow; i++)
        fallback_array_item(b, &v->children[i], i, indent);
    if (shown < v->num_children)
        buf_printf(&b->text, "%*s... (%zu more, --json for full)\n", indent, "",
                       v->num_children - shown);
}

static int fallback_key_width(const struct json_value *v)
{
    size_t width = 0;
    for (size_t i = 0; i < v->num_children; i++) {
        if (fallback_container(&v->children[i]))
            continue;
        size_t length = strlen(v->keys[i]);
        if (length > width)
            width = length;
    }
    return width > 28 ? 28 : (int)width;
}

static void fallback_field(struct fallback_buf *b, const char *key,
                           const struct json_value *v, int indent, int width)
{
    size_t length = strlen(key);
    buf_printf(&b->text, "%*s", indent, "");
    fallback_bytes(b, key, length > 28 ? 28 : length);
    if (fallback_container(v)) {
        buf_printf(&b->text, ":\n");
        fallback_value(b, v, indent + 2);
    } else {
        int pad = length < (size_t)width ? width - (int)length : 0;
        buf_printf(&b->text, "%*s", pad + 2, "");
        fallback_scalar(b, v, indent + width + 2);
        buf_printf(&b->text, "\n");
    }
}

static void fallback_object(struct fallback_buf *b, const struct json_value *v,
                            int indent)
{
    int width = fallback_key_width(v);
    for (int nested = 0; nested < 2; nested++)
        for (size_t i = 0; i < v->num_children && !b->text.overflow; i++)
            if (fallback_container(&v->children[i]) == (nested != 0))
                fallback_field(b, v->keys[i], &v->children[i], indent, width);
}

static void fallback_value(struct fallback_buf *b, const struct json_value *v,
                           int indent)
{
    if (indent > 32) {
        b->text.overflow = true;
    } else if (v->type == JSON_OBJ) {
        fallback_object(b, v, indent);
    } else if (v->type == JSON_ARR) {
        fallback_array(b, v, indent);
    } else {
        buf_printf(&b->text, "%*s", indent, "");
        fallback_scalar(b, v, indent);
        buf_printf(&b->text, "\n");
    }
}

/* PCN owns the presentation contract for these leaves, including refusals. */
static bool fallback_pcn_leaf(const char *command_path)
{
    return strcmp(command_path, "dev.fleet.job") == 0 ||
           strcmp(command_path, "fleet.doctor") == 0 ||
           strcmp(command_path, "fleet.vitals.read") == 0;
}

static bool fallback_eligible(const struct json_value *root)
{
    const char *schema = json_get_str(json_get(root, "schema"));
    const char *data_schema = json_get_str(json_get(root, "data_schema"));
    const struct json_value *ok = json_get(root, "ok");
    return schema && strcmp(schema, "zcl.result.v1") == 0 &&
           ok && ok->type == JSON_BOOL && json_get_bool(ok) &&
           (!data_schema || strcmp(data_schema, "zcl.dev_fleet_landing.v1") != 0);
}

static void fallback_next(struct fallback_buf *b, const struct json_value *root)
{
    const struct json_value *next = json_get(root, "next");
    if (!next || next->type != JSON_ARR)
        return;
    const char *command = json_get_str(json_get(json_at(next, 0), "command"));
    if (!command || !*command)
        return;
    buf_printf(&b->text, "next: z23 ");
    for (; *command && !b->text.overflow; command++) {
        char c = *command == '.' ? ' ' : *command;
        fallback_bytes(b, &c, 1);
    }
    buf_printf(&b->text, "\n");
}

static void fallback_summary(struct fallback_buf *b, const struct json_value *root)
{
    const char *message = json_get_str(json_get(root, "message"));
    const struct json_value *data = json_get(root, "data");
    if (message && *message) {
        buf_printf(&b->text, "  ");
        fallback_string(b, message, 2);
        buf_printf(&b->text, "\n");
    }
    if (data && (fallback_container(data) ? !json_empty(data) : !json_is_null(data)))
        fallback_value(b, data, 2);
    else if (!message || !*message)
        buf_printf(&b->text, "  ok\n");
}

size_t zcl_cli_render_fallback(const struct json_value *root,
                               const char *command_path,
                               const struct zcl_cli_render_env *env,
                               char *out, size_t cap)
{
    if (!root || !env || !env->human || !out || !cap ||
        !command_path || !*command_path || fallback_pcn_leaf(command_path) ||
        !fallback_eligible(root))
        return 0;
    struct fallback_buf b = {
        .text = {.p = out, .cap = cap}, .max_rows = env->max_rows, .width = env->width,
    };
    fallback_bytes(&b, command_path, strlen(command_path));
    buf_printf(&b.text, "\n");
    fallback_summary(&b, root);
    fallback_next(&b, root);
    return b.text.overflow ? 0 : b.text.len;
}
