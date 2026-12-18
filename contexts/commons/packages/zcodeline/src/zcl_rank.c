/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcl_internal.h"

#include <string.h>

struct zcl_file_acc {
    uint32_t alive;
    uint32_t dead;
    uint32_t total;
    double churn;
    double fixup;
    double frag;
};

static int file_tally(const struct zcl_ledger *l, uint32_t file_id, uint64_t now,
                      struct zcl_file_acc *acc)
{
    memset(acc, 0, sizeof *acc);
    if (l->count && !l->recs)
        return -1;
    for (uint32_t i = 0; i < l->count; ++i) {
        const struct zcl_line_rec *r = &l->recs[i];
        int st;
        if (r->file_id != file_id)
            continue;
        st = zcl_at_now(r, now);
        if (st == -1)
            return -1;
        if (st < 0)
            continue;
        acc->total++;
        acc->churn += (double)r->churn_count;
        acc->fixup += (double)r->fixup_count;
        acc->frag += zcl_fragility(r);
        if (st == 1)
            acc->alive++;
        else
            acc->dead++;
    }
    return 0;
}

static void file_ratios(const struct zcl_file_acc *acc, double *density, double *frag)
{
    *density = 0.0;
    *frag = 0.0;
    if (acc->churn > 0.0) {
        *density = acc->fixup / acc->churn;
        if (*density > 1.0)
            *density = 1.0;
        if (*density < 0.0)
            *density = 0.0;
    }
    if (acc->total) {
        *frag = acc->frag / (double)acc->total;
        if (*frag > 1.0)
            *frag = 1.0;
        if (*frag < 0.0)
            *frag = 0.0;
    }
}

static void file_finish(const struct zcl_file_acc *acc, struct zcl_scorecard *out)
{
    double density = 0.0;
    double frag = 0.0;
    file_ratios(acc, &density, &frag);
    out->alive = acc->alive;
    out->dead = acc->dead;
    out->total = acc->total;
    out->survival_ratio = acc->total ? (double)acc->alive / (double)acc->total : 0.0;
    out->mean_churn = acc->total ? acc->churn / (double)acc->total : 0.0;
    out->fixup_density = density;
    out->fragility_score = frag;
}

bool zcl_file_scorecard(const struct zcl_ledger *l, uint32_t file_id,
                        uint64_t now_tick, struct zcl_scorecard *out)
{
    struct zcl_file_acc acc;
    if (!l || !out)
        return false;
    if (zcl_alias_ledger(l, out, sizeof *out))
        return false;
    if (file_tally(l, file_id, now_tick, &acc) != 0)
        return false;
    file_finish(&acc, out);
    return true;
}

static int hot_born_ok(const struct zcl_ledger *l, uint64_t now)
{
    if (l->count && !l->recs)
        return 0;
    for (uint32_t i = 0; i < l->count; ++i)
        if (zcl_at_now(&l->recs[i], now) == -1)
            return 0;
    return 1;
}

static int hot_after(double f, uint64_t id, int have, double pf, uint64_t pid)
{
    if (!have)
        return 1;
    if (f < pf)
        return 1;
    if (f > pf)
        return 0;
    return id > pid;
}

static int hot_better(double fa, uint64_t ida, double fb, uint64_t idb)
{
    if (fa > fb)
        return 1;
    if (fa < fb)
        return 0;
    return ida < idb;
}

static int hot_pick(const struct zcl_ledger *l, uint64_t now, int have, double pf,
                    uint64_t pid, uint32_t *index)
{
    int found = 0;
    uint32_t best_i = 0;
    double best_f = 0.0;
    uint64_t best_id = 0;
    for (uint32_t i = 0; i < l->count; ++i) {
        const struct zcl_line_rec *r = &l->recs[i];
        double f;
        if (zcl_at_now(r, now) != 1)
            continue;
        f = zcl_fragility(r);
        if (!hot_after(f, r->line_id, have, pf, pid))
            continue;
        if (!found || hot_better(f, r->line_id, best_f, best_id)) {
            best_i = i;
            best_f = f;
            best_id = r->line_id;
            found = 1;
        }
    }
    if (!found)
        return 0;
    *index = best_i;
    return 1;
}

static void hot_write(const struct zcl_line_rec *r, struct zcl_hotspot *out)
{
    out->line_id = r->line_id;
    out->file_id = r->file_id;
    out->chapter_id = r->chapter_id;
    out->churn_count = r->churn_count;
    out->fixup_count = r->fixup_count;
    out->test_hits = r->test_hits;
    out->complexity_weight = r->complexity_weight;
    out->fragility = zcl_fragility(r);
}

static int hot_args(const struct zcl_ledger *l, const struct zcl_hotspot *out,
                    uint32_t max_k, const uint32_t *out_count)
{
    size_t bytes = 0;
    if (!l || !out || !out_count)
        return 0;
    if (max_k && !zcl_mul_size(max_k, sizeof *out, &bytes))
        return 0;
    if (zcl_alias_ledger(l, out, bytes))
        return 0;
    if (zcl_alias_ledger(l, out_count, sizeof *out_count))
        return 0;
    if (zcl_span_overlap(out, bytes, out_count, sizeof *out_count))
        return 0;
    return 1;
}

bool zcl_top_hotspots(const struct zcl_ledger *l, uint64_t now_tick,
                      struct zcl_hotspot *out, uint32_t max_k,
                      uint32_t *out_count)
{
    uint32_t written = 0;
    int have = 0;
    double pf = 0.0;
    uint64_t pid = 0;
    if (!hot_args(l, out, max_k, out_count))
        return false;
    if (!hot_born_ok(l, now_tick))
        return false;
    while (written < max_k) {
        uint32_t index = 0;
        if (!hot_pick(l, now_tick, have, pf, pid, &index))
            break;
        hot_write(&l->recs[index], &out[written]);
        pf = out[written].fragility;
        pid = l->recs[index].line_id;
        have = 1;
        written++;
    }
    *out_count = written;
    return true;
}
