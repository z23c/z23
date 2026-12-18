/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Human cards for fleet.objectives and fleet.goals. Other shapes, including
 * fleet.objectives.brief, and a short buffer return 0. Untrusted text
 * becomes printable ASCII. This file allocates nothing.
 */
#include "command/cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const char *const k_state_tag[] = {"OK", "GAP", "UNMEASURED"};
static const char *const k_state_ansi[] = {"32", "33", "31"};
static const char *const k_grade_tag[] = {"PASS", "PARTIAL", "FAIL", "UNMEASURED"};
static const char *const k_grade_ansi[] = {"32", "33", "31", "2"};
/* Tab, CR and LF become a space. ESC, other C0, DEL and non-ASCII become '?'. */
static size_t fleet_copy(char *dst, size_t cap, const char *src, size_t src_n,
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
static void fleet_mark(char *s, size_t n)
{ if (n >= 3u) { s[n - 3u] = '.'; s[n - 2u] = '.'; s[n - 1u] = '.'; } }
static void fleet_clip(char *dst, size_t cap, const char *src, size_t src_n,
                       size_t room)
{
    size_t i = fleet_copy(dst, cap, src, src_n, room);
    size_t n = dst ? strlen(dst) : 0;
    if (src && i < src_n && n >= 3u)
        fleet_mark(dst, n);
}
static void fleet_put(char *dst, size_t cap, const char *src, size_t room,
                      const char *fallback)
{
    if (!src || !src[0]) src = fallback ? fallback : "";
    fleet_copy(dst, cap, src, strlen(src), room);
}
static int fleet_columns(const struct zcl_cli_render_env *e)
{ int w = e->width; return w > 0 ? w : 40; }
static void fleet_tag(struct buf *b, const struct zcl_cli_render_env *e,
                      const char *code, const char *s)
{
    if (e->ansi && code && code[0])
        buf_printf(b, "\033[%sm%s\033[0m", code, s);
    else
        buf_printf(b, "%s", s);
}
static void fleet_pad(struct buf *b, size_t have, size_t width)
{ while (have < width) { buf_printf(b, " "); have++; } }
static void fleet_badge(struct buf *b, const struct zcl_cli_render_env *e,
                        const char *tag, const char *code, size_t width)
{ fleet_tag(b, e, code, tag); fleet_pad(b, strlen(tag), width); }
static int fleet_which(const char *s)
{
    if (!s || !s[0])
        return 0;
    if (!strcmp(s, "fleet.objectives") || !strcmp(s, "zcl.fleet_objectives.v1"))
        return 1;
    if (!strcmp(s, "fleet.goals") || !strcmp(s, "zcl.fleet_goals.v1"))
        return 2;
    return 0;
}
static int fleet_kind(const struct json_value *root, const char *command_path)
{
    int kind;
    if (command_path && !strcmp(command_path, "fleet.objectives.brief"))
        return 0;
    kind = fleet_which(command_path);
    if (kind)
        return kind;
    kind = fleet_which(json_get_str(json_get(root, "data_schema")));
    if (kind)
        return kind;
    return fleet_which(json_get_str(json_get(root, "command")));
}
static bool fleet_ready(const struct json_value *root,
                        const struct zcl_cli_render_env *env, const char *out,
                        size_t cap)
{
    const struct json_value *okv = json_get(root, "ok");
    return root && env && env->human && out && cap != 0 && okv &&
           okv->type == JSON_BOOL && json_get_bool(okv);
}
static int fleet_state(const char *status)
{ return !strcmp(status, "met") ? 0 : strncmp(status, "unmet", 5) ? 2 : 1; }
static int fleet_grade(const char *grade)
{
    if (!strcmp(grade, "pass")) return 0;
    if (!strcmp(grade, "partial")) return 1;
    if (!strcmp(grade, "fail")) return 2;
    return 3;
}
static bool fleet_real(const struct json_value *obj, const char *key,
                       double *out)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || (v->type != JSON_INT && v->type != JSON_REAL))
        return false;
    *out = json_get_real(v);
    return true;
}
static bool fleet_num(const struct json_value *obj, const char *key,
                      int64_t *out)
{
    double v = 0;
    if (!fleet_real(obj, key, &v))
        return false;
    *out = (int64_t)v;
    return true;
}
static void fleet_whole(char *dst, size_t cap, bool on, int64_t v)
{
    if (on)
        snprintf(dst, cap, "%" PRId64, v);
    else
        snprintf(dst, cap, "-");
}
static void fleet_gap_text(char *dst, size_t cap, bool on, double gap)
{
    int neg = 0;
    int64_t milli;
    if (!on) {
        snprintf(dst, cap, "-");
        return;
    }
    if (gap > 1e9)
        gap = 1e9;
    if (gap < -1e9)
        gap = -1e9;
    if (gap < 0.0) {
        neg = 1;
        gap = -gap;
    }
    milli = (int64_t)(gap * 1000.0 + 0.5);
    if (milli <= 0)
        neg = 0;
    if (milli < 0)
        milli = 0;
    snprintf(dst, cap, "%s%" PRId64 ".%03" PRId64, neg ? "-" : "",
             milli / 1000, milli % 1000);
}
static void fleet_row_gap(const struct json_value *row, bool measured,
                          char *dst, size_t cap)
{
    int64_t value = 0, target = 0;
    double den, gap;
    if (!measured || !fleet_num(row, "value", &value) ||
        !fleet_num(row, "target", &target)) {
        fleet_gap_text(dst, cap, false, 0);
        return;
    }
    den = target < 0 ? (double)(-target) : (double)target;
    if (den < 1.0)
        den = 1.0;
    gap = !strcmp(json_get_str(json_get(row, "direction")), "max")
              ? ((double)target - (double)value) / den
              : ((double)value - (double)target) / den;
    fleet_gap_text(dst, cap, true, gap);
}
static void fleet_head(struct buf *b, const struct zcl_cli_render_env *e,
                       const char *title, const char *suffix)
{
    char shown[160];
    int width = fleet_columns(e);
    size_t tlen = strlen(title);
    if (width <= (int)tlen) {
        fleet_clip(shown, sizeof(shown), title, tlen,
                   width > 0 ? (size_t)width : 0);
        fleet_tag(b, e, "1", shown);
        buf_printf(b, "\n");
        return;
    }
    fleet_clip(shown, sizeof(shown), suffix, strlen(suffix),
               (size_t)width - tlen - 1u);
    fleet_tag(b, e, "1", title);
    buf_printf(b, " %s\n", shown);
}
static void fleet_tail_line(struct buf *b, const struct zcl_cli_render_env *e,
                            size_t used, const char *tail)
{
    char shown[240];
    int room = fleet_columns(e) - (int)used;
    if (room < 0)
        room = 0;
    if ((size_t)room >= sizeof(shown))
        room = (int)sizeof(shown) - 1;
    fleet_clip(shown, sizeof(shown), tail ? tail : "", tail ? strlen(tail) : 0,
               (size_t)room);
    buf_printf(b, "%s\n", shown);
}
static bool fleet_measured(const struct json_value *row)
{
    const struct json_value *m = json_get(row, "measured");
    return m && m->type == JSON_BOOL && json_get_bool(m);
}
static size_t fleet_rows(const struct json_value *rows)
{ return rows && rows->type == JSON_ARR ? json_size(rows) : 0; }
static void fleet_counts(const struct json_value *rows, int64_t *met,
                         int64_t *open, int64_t *unmeasured)
{
    size_t i, n = fleet_rows(rows);
    *met = *open = *unmeasured = 0;
    for (i = 0; i < n; i++) {
        const struct json_value *row = json_at(rows, i);
        int kind;
        if (!row || row->type != JSON_OBJ)
            continue;
        kind = fleet_state(json_get_str(json_get(row, "status")));
        if (kind == 0)
            (*met)++;
        else if (kind == 1)
            (*open)++;
        else
            (*unmeasured)++;
    }
}
static void fleet_obj_tail(char *tail, size_t cap, const struct json_value *row)
{
    char id[40], value[24], target[24], unit[16], gap[24];
    bool measured = fleet_measured(row);
    int64_t target_n = 0;
    bool has_target = fleet_num(row, "target", &target_n);
    const char *usp;
    fleet_put(id, sizeof(id), json_get_str(json_get(row, "id")), 32u, "-");
    fleet_whole(value, sizeof(value), measured, json_get_int(json_get(row, "value")));
    fleet_whole(target, sizeof(target), has_target, target_n);
    fleet_put(unit, sizeof(unit), json_get_str(json_get(row, "unit")), 12u, "");
    fleet_row_gap(row, measured, gap, sizeof(gap));
    usp = unit[0] ? " " : "";
    snprintf(tail, cap, "%s  %s%s%s  target %s%s%s  gap %s", id, value, usp,
             unit, target, usp, unit, gap);
}
static void fleet_obj_row(struct buf *b, const struct zcl_cli_render_env *e,
                          const struct json_value *row)
{
    char tail[200];
    int kind = fleet_state(json_get_str(json_get(row, "status")));
    fleet_obj_tail(tail, sizeof(tail), row);
    if (fleet_columns(e) <= 13) {
        char shown[16];
        fleet_clip(shown, sizeof(shown), k_state_tag[kind],
                   strlen(k_state_tag[kind]), (size_t)fleet_columns(e));
        fleet_tag(b, e, k_state_ansi[kind], shown);
        buf_printf(b, "\n");
        return;
    }
    fleet_badge(b, e, k_state_tag[kind], k_state_ansi[kind], 11u);
    buf_printf(b, "  ");
    fleet_tail_line(b, e, 13u, tail);
}
static void fleet_next_line(char *dst, size_t cap, const struct json_value *next)
{
    char id[40], value[24], target[24], unit[16], gap[24], why[80];
    int64_t value_n = 0, target_n = 0;
    double gap_n = 0;
    bool has_value, has_target, has_gap;
    const char *usp;
    has_value = fleet_num(next, "value", &value_n);
    has_target = fleet_num(next, "target", &target_n);
    has_gap = fleet_real(next, "gap", &gap_n);
    fleet_put(id, sizeof(id), json_get_str(json_get(next, "id")), 32u, "-");
    fleet_whole(value, sizeof(value), has_value, value_n);
    fleet_whole(target, sizeof(target), has_target, target_n);
    fleet_put(unit, sizeof(unit), json_get_str(json_get(next, "unit")), 12u, "");
    fleet_put(why, sizeof(why), json_get_str(json_get(next, "why")), 60u, "");
    fleet_gap_text(gap, sizeof(gap), has_gap, gap_n);
    usp = unit[0] ? " " : "";
    snprintf(dst, cap, "next: %s  %s%s%s vs %s%s%s  gap %s%s%s", id, value, usp,
             unit, target, usp, unit, gap, why[0] ? "  " : "", why);
}
static void fleet_next(struct buf *b, const struct zcl_cli_render_env *e,
                       const struct json_value *next)
{
    char line[240];
    if (!next || next->type != JSON_OBJ || !json_get_str(json_get(next, "id"))[0])
        return;
    fleet_next_line(line, sizeof(line), next);
    fleet_tail_line(b, e, 0, line);
}
static void fleet_obj_suffix(char *dst, size_t cap, int64_t met, int64_t open,
                             int64_t unmeasured)
{
    if (unmeasured > 0)
        snprintf(dst, cap,
                 "(%" PRId64 " met, %" PRId64 " open, %" PRId64 " unmeasured)",
                 met, open, unmeasured);
    else
        snprintf(dst, cap, "(%" PRId64 " met, %" PRId64 " open)", met, open);
}
typedef void (*fleet_row_fn)(struct buf *, const struct zcl_cli_render_env *,
                             const struct json_value *);
static void fleet_table(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *rows, const char *empty,
                        fleet_row_fn row_fn)
{
    size_t n = fleet_rows(rows), shown, i;
    if (n == 0) {
        buf_printf(b, "%s\n", empty);
        return;
    }
    shown = n < e->max_rows ? n : e->max_rows;
    for (i = 0; i < shown; i++) {
        const struct json_value *row = json_at(rows, i);
        if (row && row->type == JSON_OBJ)
            row_fn(b, e, row);
    }
    if (shown < n)
        buf_printf(b, "... (%zu more)\n", n - shown);
}
static void fleet_objectives(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *data)
{
    const struct json_value *rows = json_get(data, "objectives");
    int64_t met = 0, open = 0, unmeasured = 0;
    char suffix[80];
    fleet_counts(rows, &met, &open, &unmeasured);
    fleet_obj_suffix(suffix, sizeof(suffix), met, open, unmeasured);
    fleet_head(b, e, "fleet objectives", suffix);
    fleet_table(b, e, rows, "no objectives", fleet_obj_row);
    if (fleet_rows(rows) > 0)
        fleet_next(b, e, json_get(data, "next"));
}
static bool fleet_summary(const struct json_value *data, int64_t out[4])
{
    static const char *keys[4] = {"pass", "partial", "fail", "unmeasured"};
    const struct json_value *s = json_get(data, "summary");
    int i;
    if (!s || s->type != JSON_OBJ)
        return false;
    for (i = 0; i < 4; i++) {
        const struct json_value *v = json_get(s, keys[i]);
        if (!v || v->type != JSON_INT)
            return false;
        out[i] = json_get_int(v);
    }
    return true;
}
static void fleet_tally(const struct json_value *rows, int64_t out[4])
{
    size_t i, n = fleet_rows(rows);
    out[0] = out[1] = out[2] = out[3] = 0;
    for (i = 0; i < n; i++) {
        const struct json_value *row = json_at(rows, i);
        if (!row || row->type != JSON_OBJ)
            continue;
        out[fleet_grade(json_get_str(json_get(row, "grade")))]++;
    }
}
static void fleet_goal_tail(char *tail, size_t cap, const struct json_value *row)
{
    char title[80], detail[120];
    const char *ev = json_get_str(json_get(row, "evidence"));
    const char *nx = json_get_str(json_get(row, "next"));
    const char *detail_s = ev[0] ? ev : nx;
    fleet_put(title, sizeof(title), json_get_str(json_get(row, "title")), 64u, "-");
    fleet_copy(detail, sizeof(detail), detail_s, strlen(detail_s), 100u);
    if (detail[0])
        snprintf(tail, cap, "%s  %s", title, detail);
    else
        snprintf(tail, cap, "%s", title);
}
static size_t fleet_goal_used(const char *id)
{
    size_t n = strlen(id);
    return (n < 4u ? 4u : n) + 15u;
}
static void fleet_goal_row(struct buf *b, const struct zcl_cli_render_env *e,
                           const struct json_value *row)
{
    char id[16], tail[220];
    int kind = fleet_grade(json_get_str(json_get(row, "grade")));
    size_t used;
    fleet_put(id, sizeof(id), json_get_str(json_get(row, "id")), 8u, "-");
    fleet_goal_tail(tail, sizeof(tail), row);
    used = fleet_goal_used(id);
    if (fleet_columns(e) <= (int)used) {
        char shown[32];
        fleet_clip(shown, sizeof(shown), id, strlen(id),
                   (size_t)fleet_columns(e));
        buf_printf(b, "%s\n", shown);
        return;
    }
    buf_printf(b, "%s", id);
    fleet_pad(b, strlen(id), 4u);
    buf_printf(b, "  ");
    fleet_badge(b, e, k_grade_tag[kind], k_grade_ansi[kind], 11u);
    buf_printf(b, "  ");
    fleet_tail_line(b, e, used, tail);
}
static void fleet_goals(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *data)
{
    const struct json_value *rows = json_get(data, "goals");
    int64_t counts[4];
    char suffix[96];
    if (!fleet_summary(data, counts))
        fleet_tally(rows, counts);
    snprintf(suffix, sizeof(suffix),
             "(%" PRId64 " pass, %" PRId64 " partial, %" PRId64
             " fail, %" PRId64 " unmeasured)",
             counts[0], counts[1], counts[2], counts[3]);
    fleet_head(b, e, "fleet goals", suffix);
    fleet_table(b, e, rows, "no goals", fleet_goal_row);
}
size_t zcl_cli_render_fleet(const struct json_value *root,
                            const char *command_path,
                            const struct zcl_cli_render_env *env, char *out,
                            size_t cap)
{
    struct buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    const struct json_value *data;
    int kind;
    if (!fleet_ready(root, env, out, cap))
        return 0;
    kind = fleet_kind(root, command_path);
    if (!kind)
        return 0;
    data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return 0;
    out[0] = '\0';
    if (kind == 1)
        fleet_objectives(&b, env, data);
    else
        fleet_goals(&b, env, data);
    if (b.overflow || b.len == 0) {
        out[0] = '\0';
        return 0;
    }
    return b.len;
}
