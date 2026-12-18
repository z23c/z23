/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Human card for work.list and work.show. Other shapes, the local starter
 * catalog, and a short buffer return 0. Untrusted text becomes printable
 * ASCII. This file allocates nothing.
 */
#include "command/cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
/* At most `room` columns. Tab, CR and LF become a space. ESC, other C0
 * controls and DEL become '?'. */
static size_t work_copy(char *dst, size_t cap, const char *src, size_t src_n,
                        size_t room)
{
    size_t n = 0;
    size_t i = 0;
    if (!dst || cap == 0)
        return 0;
    if (room + 1u < cap)
        cap = room + 1u;
    while (src && i < src_n && n + 1u < cap) {
        unsigned char c = (unsigned char)src[i++];
        if (c == '\t' || c == '\n' || c == '\r')
            c = ' ';
        else if (c < 0x20u || c > 0x7eu)
            c = '?';
        dst[n++] = (char)c;
    }
    dst[n] = '\0';
    return i;
}
static void work_mark(char *s, size_t n)
{ if (n >= 3u) { s[n - 3u] = '.'; s[n - 2u] = '.'; s[n - 1u] = '.'; } }
static void work_clip(char *dst, size_t cap, const char *src, size_t src_n,
                      size_t room)
{
    size_t i = work_copy(dst, cap, src, src_n, room);
    size_t n = dst ? strlen(dst) : 0;
    if (src && i < src_n && n >= 3u)
        work_mark(dst, n);
}
static void work_put(char *dst, size_t cap, const char *src, size_t room,
                     const char *fallback)
{
    if (!src || !src[0])
        src = fallback ? fallback : "";
    work_copy(dst, cap, src, strlen(src), room);
}
static int work_columns(const struct zcl_cli_render_env *e)
{ int w = e->width; return w > 0 ? w : 40; }
static void work_tag(struct buf *b, const struct zcl_cli_render_env *e,
                     const char *code, const char *s)
{
    if (e->ansi && code)
        buf_printf(b, "\033[%sm%s\033[0m", code, s);
    else
        buf_printf(b, "%s", s);
}
static const char *work_state_ansi(const char *state)
{
    if (strcmp(state, "done") == 0)
        return "32";
    if (strcmp(state, "claimed") == 0 || strcmp(state, "submitted") == 0)
        return "33";
    return NULL;
}
static int work_which(const char *s)
{
    if (!s || !s[0])
        return 0;
    if (strcmp(s, "work.list") == 0 || strcmp(s, "zcl.work_list.v1") == 0)
        return 1;
    if (strcmp(s, "work.show") == 0 || strcmp(s, "zcl.work_show.v1") == 0)
        return 2;
    return 0;
}
static int work_kind(const struct json_value *root, const char *command_path)
{
    int kind = work_which(command_path);
    if (kind)
        return kind;
    kind = work_which(json_get_str(json_get(root, "data_schema")));
    if (kind)
        return kind;
    return work_which(json_get_str(json_get(root, "command")));
}
static bool work_ready(const struct json_value *root,
                       const struct zcl_cli_render_env *env, const char *out,
                       size_t cap)
{
    const struct json_value *okv = json_get(root, "ok");
    return root && env && env->human && out && cap != 0 && okv &&
           okv->type == JSON_BOOL && json_get_bool(okv);
}
static const char *work_alt(const struct json_value *obj, const char *a,
                            const char *b)
{
    const char *s = json_get_str(json_get(obj, a));
    return s[0] ? s : json_get_str(json_get(obj, b));
}
static void work_meta(struct buf *b, const struct zcl_cli_render_env *e,
                      const char *label, const char *val)
{
    if (!val || !val[0])
        return;
    buf_printf(b, "  ");
    if (e->ansi)
        buf_printf(b, "\033[2m%s %s\033[0m", label, val);
    else
        buf_printf(b, "%s %s", label, val);
}
static int64_t work_count(const struct json_value *data,
                          const struct json_value *cards)
{
    const struct json_value *n = json_get(data, "returned");
    if (!n || n->type != JSON_INT)
        n = json_get(data, "count");
    if (n && n->type == JSON_INT)
        return json_get_int(n);
    return (int64_t)json_size(cards);
}
static void work_header(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *data, int64_t n)
{
    char room[40], level[16], owner[16], num[32];
    const char *room_s = json_get_str(json_get(data, "room"));
    const char *level_s = json_get_str(json_get(data, "level"));
    const char *owner_s = json_get_str(json_get(data, "owner"));
    const struct json_value *rej = json_get(data, "rejected_count");
    work_copy(room, sizeof(room), room_s, strlen(room_s), 24u);
    work_copy(level, sizeof(level), level_s, strlen(level_s), 8u);
    work_copy(owner, sizeof(owner), owner_s, strlen(owner_s), 12u);
    work_tag(b, e, "1", "work cards");
    buf_printf(b, " (%" PRId64 ")", n);
    work_meta(b, e, "room", room);
    work_meta(b, e, "level", level);
    work_meta(b, e, "owner", owner);
    if (rej && rej->type == JSON_INT && json_get_int(rej) > 0) {
        snprintf(num, sizeof(num), "%" PRId64, json_get_int(rej));
        work_meta(b, e, "rejected", num);
    }
    buf_printf(b, "\n");
}
static size_t work_span(const char *id, const char *state, const char *level,
                        const char *name, const char *outcome)
{
    size_t n = strlen(id) + 2u + strlen(state) + 2u + strlen(level) + 2u +
               strlen(name);
    if (outcome[0])
        n += 2u + strlen(outcome);
    return n;
}
static void work_shrink(char *s, size_t over)
{
    size_t have = strlen(s);
    size_t room = have > over ? have - over : 0;
    if (have > room)
        work_mark(s, room >= 3u ? room : 0);
    if (have > room)
        s[room] = '\0';
}
static void work_fit(int width, char *name, char *outcome, const char *id,
                     const char *state, const char *level)
{
    char *part[2];
    int i;
    part[0] = outcome;
    part[1] = name;
    for (i = 0; i < 2; i++) {
        size_t n = work_span(id, state, level, name, outcome);
        if ((size_t)width >= n)
            return;
        if (part[i][0])
            work_shrink(part[i], n - (size_t)width);
    }
}
static void work_object_row(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *row)
{
    char id[16], state[16], level[16], name[64], outcome[200];
    const char *out_s = json_get_str(json_get(row, "outcome"));
    const char *name_s;
    if (!out_s[0])
        out_s = json_get_str(json_get(row, "summary"));
    name_s = work_alt(row, "name", "title");
    work_put(id, sizeof(id), json_get_str(json_get(row, "id")), 12u, "-");
    work_put(state, sizeof(state), work_alt(row, "state", "status"), 12u, "-");
    work_put(level, sizeof(level), work_alt(row, "level", "kind"), 8u, "-");
    work_clip(name, sizeof(name), name_s, strlen(name_s), 48u);
    if (!name[0])
        work_put(name, sizeof(name), "-", 1u, "-");
    work_clip(outcome, sizeof(outcome), out_s, strlen(out_s), 160u);
    work_fit(work_columns(e), name, outcome, id, state, level);
    work_tag(b, e, "2", id);
    buf_printf(b, "  ");
    work_tag(b, e, work_state_ansi(state), state);
    buf_printf(b, "  %s  %s", level, name);
    if (outcome[0])
        buf_printf(b, "  %s", outcome);
    buf_printf(b, "\n");
}
static void work_list(struct buf *b, const struct zcl_cli_render_env *e,
                      const struct json_value *data)
{
    const struct json_value *cards = json_get(data, "cards");
    size_t n = cards && cards->type == JSON_ARR ? json_size(cards) : 0;
    size_t shown = n < e->max_rows ? n : e->max_rows;
    size_t i;
    work_header(b, e, data, work_count(data, cards));
    if (n == 0) {
        buf_printf(b, "no work cards\n");
        return;
    }
    for (i = 0; i < shown; i++) {
        const struct json_value *row = json_at(cards, i);
        if (row && row->type == JSON_OBJ)
            work_object_row(b, e, row);
    }
    if (shown < n)
        buf_printf(b, "... (%zu more)\n", n - shown);
}
static void work_kv(struct buf *b, const struct zcl_cli_render_env *e,
                    const char *key, const char *val)
{
    char label[12], shown[240];
    int room;
    if (!val || !val[0])
        return;
    room = work_columns(e) - 10;
    if (room < 0)
        room = 0;
    if ((size_t)room >= sizeof(shown))
        room = (int)sizeof(shown) - 1;
    snprintf(label, sizeof(label), "%-8s", key);
    work_clip(shown, sizeof(shown), val, strlen(val), (size_t)room);
    if (e->ansi)
        buf_printf(b, "\033[2m%s\033[0m  %s\n", label, shown);
    else
        buf_printf(b, "%s  %s\n", label, shown);
}
static void work_line(struct buf *b, const struct zcl_cli_render_env *e,
                      const char *prefix, const char *src, size_t n)
{
    char line[240];
    int room = work_columns(e) - (int)strlen(prefix);
    if (room < 0)
        room = 0;
    if ((size_t)room >= sizeof(line))
        room = (int)sizeof(line) - 1;
    work_clip(line, sizeof(line), src ? src : "", n, (size_t)room);
    buf_printf(b, "%s%s\n", prefix, line);
}
static void work_lines(struct buf *b, const struct zcl_cli_render_env *e,
                       const char *text, const char *prefix)
{
    const char *p = text;
    int lines = 0;
    while (p && *p && lines < 12) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (n && p[n - 1] == '\r')
            n--;
        work_line(b, e, prefix, p, n);
        lines++;
        p = nl ? nl + 1 : NULL;
    }
}
static void work_text(struct buf *b, const struct zcl_cli_render_env *e,
                      const char *title, const char *text)
{
    if (!text || !text[0])
        return;
    buf_printf(b, "\n%s\n", title);
    work_lines(b, e, text, "  ");
}
static void work_items(struct buf *b, const struct zcl_cli_render_env *e,
                       const char *title, const struct json_value *arr,
                       const char *prefix)
{
    size_t n, i, shown;
    if (!arr || arr->type != JSON_ARR || json_size(arr) == 0)
        return;
    n = json_size(arr);
    shown = n < 16u ? n : 16u;
    buf_printf(b, "\n%s\n", title);
    for (i = 0; i < shown; i++) {
        const char *s = json_get_str(json_at(arr, i));
        work_line(b, e, prefix, s, strlen(s));
    }
    if (shown < n)
        buf_printf(b, "... (%zu more)\n", n - shown);
}
static const char *work_author(const struct json_value *data,
                               const struct json_value *card)
{
    const char *s = work_alt(data, "author", "agent");
    if (s[0])
        return s;
    s = work_alt(card, "author", "agent");
    if (s[0])
        return s;
    s = json_get_str(json_get(card, "credit"));
    if (s[0])
        return s;
    return json_get_str(json_get(json_at(json_get(data, "claims"), 0), "agent"));
}
static void work_show_title(struct buf *b, const struct zcl_cli_render_env *e,
                            const char *name, const char *id)
{
    char name_s[64], id_s[16];
    int width = work_columns(e);
    size_t name_room = 48u;
    if (width > 14 && (size_t)width - 14u < name_room)
        name_room = (size_t)width - 14u;
    work_clip(name_s, sizeof(name_s), name ? name : "", name ? strlen(name) : 0,
              name_room);
    work_copy(id_s, sizeof(id_s), id ? id : "", id ? strlen(id) : 0, 12u);
    if (!name_s[0])
        work_put(name_s, sizeof(name_s), "-", 1u, "-");
    if (!id_s[0])
        work_put(id_s, sizeof(id_s), "-", 1u, "-");
    work_tag(b, e, "1", name_s);
    buf_printf(b, "  ");
    work_tag(b, e, "2", id_s);
    buf_printf(b, "\n");
}
static void work_sections(struct buf *b, const struct zcl_cli_render_env *e,
                          const struct json_value *card)
{
    work_text(b, e, "outcome", json_get_str(json_get(card, "outcome")));
    work_items(b, e, "owned", json_get(card, "owned"), "  ");
    work_items(b, e, "forbidden", json_get(card, "forbidden"), "  ");
    work_items(b, e, "contract", json_get(card, "contract"), "  - ");
    work_text(b, e, "acceptance", json_get_str(json_get(card, "acceptance")));
    work_items(b, e, "stop_if", json_get(card, "stop_if"), "  - ");
}
static bool work_next_on(const struct json_value *v)
{
    if (!v)
        return false;
    if (v->type == JSON_ARR)
        return json_size(v) > 0;
    if (v->type == JSON_STR)
        return json_get_str(v)[0] != '\0';
    return false;
}
static void work_next_item(struct buf *b, const struct zcl_cli_render_env *e,
                           const struct json_value *item)
{
    char row[240], cmd[64], why[160];
    const char *command, *reason;
    if (!item)
        return;
    if (item->type == JSON_STR) {
        work_line(b, e, "  ", json_get_str(item), strlen(json_get_str(item)));
        return;
    }
    command = json_get_str(json_get(item, "command"));
    reason = json_get_str(json_get(item, "reason"));
    work_copy(cmd, sizeof(cmd), command, strlen(command), 48u);
    work_copy(why, sizeof(why), reason, strlen(reason), 120u);
    if (!cmd[0])
        return;
    snprintf(row, sizeof(row), "%s%s%s", cmd, why[0] ? "  " : "", why);
    work_line(b, e, "  ", row, strlen(row));
}
static void work_next(struct buf *b, const struct zcl_cli_render_env *e,
                      const struct json_value *root,
                      const struct json_value *data,
                      const struct json_value *card)
{
    const struct json_value *next = json_get(root, "next");
    size_t n, i;
    if (!work_next_on(next))
        next = json_get(data, "next");
    if (!work_next_on(next))
        next = json_get(card, "next");
    if (!work_next_on(next))
        return;
    buf_printf(b, "\nnext\n");
    if (next->type == JSON_STR) {
        work_line(b, e, "  ", json_get_str(next), strlen(json_get_str(next)));
        return;
    }
    n = json_size(next);
    if (n > 8u)
        n = 8u;
    for (i = 0; i < n; i++)
        work_next_item(b, e, json_at(next, i));
}
static void work_show(struct buf *b, const struct zcl_cli_render_env *e,
                      const struct json_value *root,
                      const struct json_value *data)
{
    const struct json_value *card = json_get(data, "card");
    const char *id, *base, *status;
    if (!card || card->type != JSON_OBJ)
        card = data;
    id = json_get_str(json_get(data, "id"));
    if (!id[0])
        id = json_get_str(json_get(card, "id"));
    base = json_get_str(json_get(data, "base"));
    if (!base[0])
        base = json_get_str(json_get(card, "base"));
    status = work_alt(data, "state", "status");
    if (!status[0])
        status = work_alt(card, "state", "status");
    work_show_title(b, e, work_alt(card, "name", "title"), id);
    work_kv(b, e, "id", id);
    work_kv(b, e, "level", work_alt(card, "level", "kind"));
    work_kv(b, e, "status", status);
    work_kv(b, e, "author", work_author(data, card));
    work_kv(b, e, "base", base);
    work_sections(b, e, card);
    work_next(b, e, root, data, card);
}
size_t zcl_cli_render_work(const struct json_value *root,
                           const char *command_path,
                           const struct zcl_cli_render_env *env, char *out,
                           size_t cap)
{
    struct buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    const struct json_value *data;
    int kind;
    if (!work_ready(root, env, out, cap))
        return 0;
    kind = work_kind(root, command_path);
    if (!kind)
        return 0;
    data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return 0;
    /* Starter cards keep the existing catalog screen. */
    if (kind == 1 &&
        strcmp(json_get_str(json_get(data, "source")), "local_catalog") == 0)
        return 0;
    out[0] = '\0';
    if (kind == 1)
        work_list(&b, env, data);
    else
        work_show(&b, env, root, data);
    if (b.overflow || b.len == 0) {
        out[0] = '\0';
        return 0;
    }
    return b.len;
}
