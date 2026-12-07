/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Build a pure-ASCII weekly volunteer digest from a stats ledger. */
#include "native_dev_contrib_digest.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
struct cd_person {
    char key[65];
    char name[48];
    int window;
    int total;
};
struct cd_w {
    char *out;
    size_t cap;
    size_t n;
    int ok;
};
static int cd_days(int window_days, int *days)
{
    int d = window_days == 0 ? 7 : window_days;
    if (d < 1 || d > 90) return 0;
    *days = d;
    return 1;
}
static int cd_cutoff(int64_t now, int days, int64_t *cut)
{
    uint64_t span, now_u, c;
    if (now <= 0 || days < 1) return 0;
    span = (uint64_t)days * 86400ull;
    now_u = (uint64_t)now;
    c = now_u > span ? now_u - span : 0ull;
    if (c > (uint64_t)INT64_MAX) return 0;
    *cut = (int64_t)c;
    return 1;
}
static int cd_bounds(const struct zcl_contrib_stats_ledger *ledger,
                     const struct zcl_contrib_open_area *areas, size_t n)
{
    if (!ledger) return 0;
    if (ledger->event_count < 0 || ledger->event_count > ZCL_CS_MAX_EVENTS)
        return 0;
    if (ledger->row_count < 0 || ledger->row_count > ZCL_CS_MAX_ROWS)
        return 0;
    if (n > 0 && !areas) return 0;
    return 1;
}
static void cd_sanitize(char *dst, size_t cap, const char *src, size_t src_max)
{
    size_t i = 0, n = 0;
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!src) return;
    while (i < src_max && src[i] != '\0' && n + 1 < cap) {
        unsigned char c = (unsigned char)src[i++];
        if (c < 0x20u || c >= 0x7fu) continue;
        dst[n++] = (char)c;
    }
    dst[n] = '\0';
}
static void cd_copy(char *dst, size_t cap, const char *src)
{
    size_t n = 0;
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (src[n] != '\0' && n + 1 < cap) {
        dst[n] = src[n];
        n++;
    }
    dst[n] = '\0';
}
static int cd_key_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || cap < 2) return 0;
    dst[0] = '\0';
    if (!src) return 0;
    n = 0;
    while (n < cap && src[n] != '\0') n++;
    if (n == 0 || n >= cap) return 0;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return 1;
}
static const char *cd_row_name(const struct zcl_contrib_stats_ledger *lg,
                               const char *key)
{
    int i, n;
    if (!lg || lg->row_count <= 0) return NULL;
    n = lg->row_count;
    if (n > ZCL_CS_MAX_ROWS) n = ZCL_CS_MAX_ROWS;
    for (i = 0; i < n; i++) {
        if (strncmp(lg->rows[i].contributor_key, key,
                    sizeof lg->rows[i].contributor_key) == 0)
            return lg->rows[i].display_name;
    }
    return NULL;
}
static void cd_name(char *dst, size_t cap,
                    const struct zcl_contrib_stats_ledger *lg,
                    const struct zcl_contrib_stat_event *ev)
{
    char tmp[48];
    cd_sanitize(tmp, sizeof tmp, cd_row_name(lg, ev->contributor_key), 48);
    if (tmp[0] != '\0') {
        cd_copy(dst, cap, tmp);
        return;
    }
    cd_sanitize(tmp, sizeof tmp, ev->handle, sizeof ev->handle);
    if (tmp[0] != '\0') {
        cd_copy(dst, cap, tmp);
        return;
    }
    cd_sanitize(dst, cap, ev->contributor_key, sizeof ev->contributor_key);
}
static int cd_find(const struct cd_person *p, int n, const char *key)
{
    int i;
    for (i = 0; i < n; i++) {
        if (strcmp(p[i].key, key) == 0) return i;
    }
    return -1;
}
static int cd_inside(int64_t at, int64_t cut, int64_t now)
{
    return at >= cut && at <= now;
}
static int64_t cd_iadd(int64_t a, int64_t b)
{
    if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
    if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
    return a + b;
}
static int cd_before(const struct cd_person *a, const struct cd_person *b)
{
    int name;
    if (a->window != b->window) return a->window > b->window;
    if (a->total != b->total) return a->total > b->total;
    name = strcmp(a->name, b->name);
    if (name != 0) return name < 0;
    return strcmp(a->key, b->key) < 0;
}
static void cd_sort(const struct cd_person *p, int *idx, int n)
{
    int a;
    for (a = 1; a < n; a++) {
        int key = idx[a];
        int b = a;
        while (b > 0 && cd_before(&p[key], &p[idx[b - 1]])) {
            idx[b] = idx[b - 1];
            b--;
        }
        idx[b] = key;
    }
}
static void cd_rank(struct cd_person *p, int n,
                    struct zcl_contrib_digest_summary *out)
{
    int idx[ZCL_CS_MAX_EVENTS];
    int active = 0;
    int i;
    for (i = 0; i < n; i++) {
        if (p[i].window <= 0) continue;
        idx[active++] = i;
        out->active_contributors += 1;
        if (p[i].window == p[i].total) out->first_timers += 1;
    }
    cd_sort(p, idx, active);
    if (active > 5) active = 5;
    for (i = 0; i < active; i++) {
        struct zcl_contrib_digest_who *w = &out->top_who[i];
        const struct cd_person *one = &p[idx[i]];
        cd_copy(w->display_name, sizeof w->display_name, one->name);
        w->landed_window = one->window;
        w->total_landed = one->total;
        w->first_timer = one->window > 0 && one->window == one->total;
    }
    out->top_who_count = (size_t)active;
}
static void cd_note(struct zcl_contrib_digest_summary *out,
                    struct cd_person *one,
                    const struct zcl_contrib_stat_event *ev)
{
    one->window += 1;
    out->landed_window += 1;
    out->assertions_window = cd_iadd(out->assertions_window, ev->assertions_added);
    out->defects_window = cd_iadd(out->defects_window, ev->defects_resolved);
    out->repros_window = cd_iadd(out->repros_window, ev->commons_repros);
}
static int cd_take(const struct zcl_contrib_stats_ledger *lg,
                   const struct zcl_contrib_stat_event *ev,
                   int64_t cut, int64_t now, struct cd_person *people, int *n,
                   struct zcl_contrib_digest_summary *out)
{
    char key[65];
    int slot;
    if (!cd_key_copy(key, sizeof key, ev->contributor_key)) return 0;
    slot = cd_find(people, *n, key);
    if (slot < 0) {
        if (*n >= ZCL_CS_MAX_EVENTS) return 0;
        slot = *n;
        memset(&people[slot], 0, sizeof people[slot]);
        memcpy(people[slot].key, key, sizeof people[slot].key);
        cd_name(people[slot].name, sizeof people[slot].name, lg, ev);
        *n += 1;
    }
    people[slot].total += 1;
    if (cd_inside(ev->landed_at, cut, now))
        cd_note(out, &people[slot], ev);
    return 1;
}
static void cd_fold(const struct zcl_contrib_stats_ledger *lg,
                    int64_t cut, int64_t now,
                    struct zcl_contrib_digest_summary *out)
{
    struct cd_person people[ZCL_CS_MAX_EVENTS];
    int n = 0;
    int i;
    for (i = 0; i < lg->event_count; i++)
        (void)cd_take(lg, &lg->events[i], cut, now, people, &n, out);
    cd_rank(people, n, out);
}
static int cd_area_before(const struct zcl_contrib_open_area *a,
                          const struct zcl_contrib_open_area *b)
{
    if (a->open_count != b->open_count) return a->open_count > b->open_count;
    return strcmp(a->area, b->area) < 0;
}
static void cd_area_put(struct zcl_contrib_digest_summary *out,
                        const struct zcl_contrib_open_area *item)
{
    size_t i = out->needed_count;
    if (i > 3) i = 3;
    while (i > 0 && cd_area_before(item, &out->needed[i - 1])) {
        if (i < 3) out->needed[i] = out->needed[i - 1];
        i--;
    }
    if (i >= 3) return;
    out->needed[i] = *item;
    if (out->needed_count < 3) out->needed_count++;
}
static int cd_area_ok(const struct zcl_contrib_open_area *a,
                      struct zcl_contrib_open_area *dst)
{
    if (!a || a->open_count <= 0) return 0;
    cd_sanitize(dst->area, sizeof dst->area, a->area, sizeof a->area);
    if (dst->area[0] == '\0') return 0;
    dst->open_count = a->open_count;
    return 1;
}
static void cd_areas(const struct zcl_contrib_open_area *areas, size_t count,
                     struct zcl_contrib_digest_summary *out)
{
    size_t i;
    if (!areas || count == 0) return;
    for (i = 0; i < count; i++) {
        struct zcl_contrib_open_area item;
        memset(&item, 0, sizeof item);
        if (!cd_area_ok(&areas[i], &item)) continue;
        cd_area_put(out, &item);
    }
}
bool zcl_dev_contrib_digest_compute(const struct zcl_contrib_stats_ledger *ledger,
                                    const struct zcl_contrib_open_area *open_areas,
                                    size_t open_count, int64_t now_unix,
                                    int window_days,
                                    struct zcl_contrib_digest_summary *out)
{
    int days = 0;
    int64_t cut = 0;
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!cd_days(window_days, &days)) return false;
    if (!cd_cutoff(now_unix, days, &cut)) return false;
    if (!cd_bounds(ledger, open_areas, open_count)) return false;
    out->window_days = days;
    cd_fold(ledger, cut, now_unix, out);
    cd_areas(open_areas, open_count, out);
    return true;
}
static void cd_add(struct cd_w *w, const char *s)
{
    size_t k;
    if (!w->ok || !s) return;
    k = strlen(s);
    if (w->cap < 2 || w->n >= w->cap || k > w->cap - w->n - 1) {
        w->ok = 0;
        return;
    }
    memcpy(w->out + w->n, s, k);
    w->n += k;
    w->out[w->n] = '\0';
}
static void cd_use(struct cd_w *w, int wrote, const char *line, size_t cap)
{
    if (wrote <= 0 || (size_t)wrote >= cap) {
        w->ok = 0;
        return;
    }
    cd_add(w, line);
}
static void cd_fmt_who(struct cd_w *w, const struct zcl_contrib_digest_summary *sum)
{
    size_t i;
    if (sum->top_who_count == 0) return;
    cd_add(w, "Top contributors:\n");
    for (i = 0; i < sum->top_who_count; i++) {
        char line[192];
        char name[48];
        const struct zcl_contrib_digest_who *who = &sum->top_who[i];
        const char *tag = who->first_timer ? " [NEW]" : "";
        int wrote;
        cd_sanitize(name, sizeof name, who->display_name, sizeof who->display_name);
        wrote = snprintf(line, sizeof line,
                         "  %s%s  landed %d (total %d)\n",
                         name, tag, who->landed_window, who->total_landed);
        cd_use(w, wrote, line, sizeof line);
    }
}
static void cd_fmt_need(struct cd_w *w, const struct zcl_contrib_digest_summary *sum)
{
    size_t i;
    if (sum->needed_count == 0) return;
    cd_add(w, "Most Needed Next:\n");
    for (i = 0; i < sum->needed_count; i++) {
        char line[160];
        char area[24];
        const struct zcl_contrib_open_area *a = &sum->needed[i];
        int wrote;
        cd_sanitize(area, sizeof area, a->area, sizeof a->area);
        wrote = snprintf(line, sizeof line,
                         "  %s (%d open): z23 contrib init --areas=%s\n",
                         area, a->open_count, area);
        cd_use(w, wrote, line, sizeof line);
    }
}
static int cd_fmt_head(struct cd_w *w, const struct zcl_contrib_digest_summary *sum)
{
    char line[192];
    int wrote = snprintf(line, sizeof line,
                         "Z23 Volunteer Weekly Digest (%dd)\n",
                         sum->window_days);
    cd_use(w, wrote, line, sizeof line);
    wrote = snprintf(line, sizeof line,
                     "Landed: %d slices | +%lld assertions | %lld defects | "
                     "%lld repros | %d contributors (%d new)\n",
                     sum->landed_window,
                     (long long)sum->assertions_window,
                     (long long)sum->defects_window,
                     (long long)sum->repros_window,
                     sum->active_contributors, sum->first_timers);
    cd_use(w, wrote, line, sizeof line);
    return w->ok;
}
size_t zcl_dev_contrib_digest_format(const struct zcl_contrib_digest_summary *sum,
                                     char *out, size_t cap)
{
    struct cd_w w;
    if (!sum || !out || cap == 0 || sum->top_who_count > 5 || sum->needed_count > 3) {
        if (out && cap > 0) out[0] = '\0';
        return 0;
    }
    out[0] = '\0';
    w.out = out;
    w.cap = cap;
    w.n = 0;
    w.ok = 1;
    (void)cd_fmt_head(&w, sum);
    cd_fmt_who(&w, sum);
    cd_fmt_need(&w, sum);
    cd_add(&w, "Live board: https://z23.sh/explorer/contrib\n");
    if (!w.ok) {
        out[0] = '\0';
        return 0;
    }
    return w.n;
}
