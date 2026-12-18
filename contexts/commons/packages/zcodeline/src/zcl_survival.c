/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcl_internal.h"

static int km_observe(const struct zcl_line_rec *r, uint64_t now, int filter,
                      uint64_t *time, int *event)
{
    int state;
    if (filter >= 0 && r->author_class != (uint8_t)filter)
        return 0;
    state = zcl_at_now(r, now);
    if (state < 0)
        return state == -2 ? 0 : -1;
    if (state == 0) {
        *time = r->death_tick - r->birth_tick;
        *event = 1;
        return 1;
    }
    *time = now - r->birth_tick;
    *event = 0;
    return 1;
}

/* 0 = next death age, 1 = no further death, -1 = corrupt ledger. */
static int km_next_death(const struct zcl_ledger *l, uint64_t now, int filter,
                         int have, uint64_t prev, uint64_t *age)
{
    int found = 0;
    uint64_t best = 0;
    for (uint32_t i = 0; i < l->count; ++i) {
        uint64_t t = 0;
        int event = 0;
        int st = km_observe(&l->recs[i], now, filter, &t, &event);
        if (st < 0)
            return -1;
        if (st != 1 || !event)
            continue;
        if (have && t <= prev)
            continue;
        if (!found || t < best) {
            best = t;
            found = 1;
        }
    }
    if (!found)
        return 1;
    *age = best;
    return 0;
}

static int km_count_deaths(const struct zcl_ledger *l, uint64_t now, int filter,
                           uint32_t *unique)
{
    uint32_t n = 0;
    int have = 0;
    uint64_t prev = 0;
    for (;;) {
        uint64_t age = 0;
        int rc = km_next_death(l, now, filter, have, prev, &age);
        if (rc < 0)
            return -1;
        if (rc > 0)
            break;
        prev = age;
        have = 1;
        n++;
    }
    *unique = n;
    return 0;
}

static int km_nth(const struct zcl_ledger *l, uint64_t now, int filter,
                  uint32_t index, uint64_t *age)
{
    int have = 0;
    uint64_t prev = 0;
    uint32_t left = index;
    for (;;) {
        int rc = km_next_death(l, now, filter, have, prev, age);
        if (rc != 0)
            return -1;
        if (left == 0)
            return 0;
        prev = *age;
        have = 1;
        left--;
    }
}

static int km_risk(const struct zcl_ledger *l, uint64_t now, int filter,
                   uint64_t age, uint32_t *n_out, uint32_t *d_out)
{
    uint32_t n = 0;
    uint32_t d = 0;
    for (uint32_t i = 0; i < l->count; ++i) {
        uint64_t t = 0;
        int event = 0;
        int st = km_observe(&l->recs[i], now, filter, &t, &event);
        if (st < 0)
            return -1;
        if (st != 1)
            continue;
        if (t >= age)
            n++;
        if (event && t == age)
            d++;
    }
    *n_out = n;
    *d_out = d;
    return 0;
}

static int km_point_ok(const struct zcl_ledger *l, uint64_t now, int filter,
                       uint32_t index)
{
    uint64_t age = 0;
    uint32_t n = 0;
    uint32_t d = 0;
    if (km_nth(l, now, filter, index, &age) != 0)
        return 0;
    if (km_risk(l, now, filter, age, &n, &d) != 0)
        return 0;
    if (n == 0 || d == 0 || d > n)
        return 0;
    return 1;
}

static int km_prepare(const struct zcl_ledger *l, uint64_t now, int filter,
                      uint32_t unique)
{
    for (uint32_t k = 0; k < unique; ++k)
        if (!km_point_ok(l, now, filter, k))
            return 0;
    return 1;
}

static void km_emit(const struct zcl_ledger *l, uint64_t now, int filter,
                    struct zcl_km_point *out, uint32_t unique)
{
    double survival = 1.0;
    for (uint32_t k = 0; k < unique; ++k) {
        uint64_t age = 0;
        uint32_t n = 0;
        uint32_t d = 0;
        km_nth(l, now, filter, k, &age);
        km_risk(l, now, filter, age, &n, &d);
        survival *= (double)(n - d) / (double)n;
        out[k].age = age;
        out[k].at_risk = n;
        out[k].deaths = d;
        out[k].survival = survival;
    }
}

static int km_args(const struct zcl_ledger *l, int author_filter,
                   const struct zcl_km_point *out_pts, uint32_t cap,
                   const uint32_t *out_count)
{
    size_t bytes = 0;
    if (!l || !out_pts || !out_count)
        return 0;
    if (author_filter > ZCL_AUTHOR_UNKNOWN)
        return 0;
    if (l->count && !l->recs)
        return 0;
    if (cap && !zcl_mul_size(cap, sizeof *out_pts, &bytes))
        return 0;
    if (zcl_alias_ledger(l, out_pts, bytes))
        return 0;
    if (zcl_alias_ledger(l, out_count, sizeof *out_count))
        return 0;
    if (zcl_span_overlap(out_pts, bytes, out_count, sizeof *out_count))
        return 0;
    return 1;
}

bool zcl_kaplan_meier(const struct zcl_ledger *l, uint64_t now_tick,
                      int author_filter, struct zcl_km_point *out_pts,
                      uint32_t cap, uint32_t *out_count)
{
    uint32_t unique = 0;
    if (!km_args(l, author_filter, out_pts, cap, out_count))
        return false;
    if (km_count_deaths(l, now_tick, author_filter, &unique) != 0)
        return false;
    if (unique > cap)
        return false;
    if (!km_prepare(l, now_tick, author_filter, unique))
        return false;
    km_emit(l, now_tick, author_filter, out_pts, unique);
    *out_count = unique;
    return true;
}

static int cs_tally(const struct zcl_ledger *l, uint64_t commit, uint64_t now,
                    uint32_t *alive, uint32_t *total)
{
    uint32_t a = 0;
    uint32_t t = 0;
    if (l->count && !l->recs)
        return -1;
    for (uint32_t i = 0; i < l->count; ++i) {
        const struct zcl_line_rec *r = &l->recs[i];
        int st;
        if (r->birth_commit != commit)
            continue;
        st = zcl_at_now(r, now);
        if (st == -1)
            return -1;
        if (st < 0)
            continue;
        t++;
        if (st == 1)
            a++;
    }
    *alive = a;
    *total = t;
    return 0;
}

static int cs_alias(const struct zcl_ledger *l, const uint32_t *alive,
                    const uint32_t *total, const double *ratio)
{
    if (zcl_alias_ledger(l, alive, sizeof *alive))
        return 1;
    if (zcl_alias_ledger(l, total, sizeof *total))
        return 1;
    if (zcl_alias_ledger(l, ratio, sizeof *ratio))
        return 1;
    if (zcl_span_overlap(alive, sizeof *alive, total, sizeof *total))
        return 1;
    if (zcl_span_overlap(alive, sizeof *alive, ratio, sizeof *ratio))
        return 1;
    if (zcl_span_overlap(total, sizeof *total, ratio, sizeof *ratio))
        return 1;
    return 0;
}

bool zcl_commit_survival(const struct zcl_ledger *l, uint64_t birth_commit,
                         uint64_t now_tick, uint32_t *out_alive,
                         uint32_t *out_total, double *out_ratio)
{
    uint32_t alive = 0;
    uint32_t total = 0;
    if (!l || !out_alive || !out_total || !out_ratio)
        return false;
    if (cs_alias(l, out_alive, out_total, out_ratio))
        return false;
    if (cs_tally(l, birth_commit, now_tick, &alive, &total) != 0)
        return false;
    *out_alive = alive;
    *out_total = total;
    *out_ratio = total ? (double)alive / (double)total : 0.0;
    return true;
}
