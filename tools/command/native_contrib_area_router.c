/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pick one volunteer card with 7-day deficit round-robin and
 * SHA3-256 anti-herd jitter. No allocation and no I/O. */
#include "command/native_contrib_area_router.h"
#include "command/native_contrib_schema_priv.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

enum {
    DROP_NONE = 0,
    DROP_DENIED = 1,
    DROP_NOT_ALLOWED = 2,
    DROP_DIFFICULTY = 3,
    DROP_FORBIDDEN = 4,
    DROP_RESERVED = 5,
    ROUTER_WINDOW_S = 7 * 86400
};

static int path_forbidden(const char *path)
{
    static const char *const prefs[] = {
        "core/", "engine/reducer/", "contexts/wallet/", ".github/", ".claude/"
    };
    size_t i;
    if (!path || !path[0]) return 1;
    for (i = 0; i < sizeof prefs / sizeof prefs[0]; i++) {
        size_t n = strlen(prefs[i]);
        if (strncmp(path, prefs[i], n) == 0) return 1;
        if (n > 0 && strlen(path) + 1 == n &&
            strncmp(path, prefs[i], n - 1) == 0)
            return 1;
    }
    return 0;
}

static int job_forbidden(const struct zcl_contrib_job *job)
{
    size_t i;
    if (!job) return 1;
    if (job->owned_path_count == 0 || job->owned_path_count > ZCL_CONTRIB_PATHS_MAX)
        return 1;
    for (i = 0; i < job->owned_path_count; i++)
        if (path_forbidden(job->owned_paths[i])) return 1;
    return 0;
}

static int area_listed(const enum zcl_contrib_area *list, size_t n, int area)
{
    size_t i;
    for (i = 0; i < n && i < ZCL_CONTRIB_AREAS_MAX; i++)
        if ((int)list[i] == area) return 1;
    return 0;
}

static int diff_ok(int mask, int diff)
{
    if (diff < 0 || diff >= ZCL_CONTRIB_DIFF_COUNT) return 0;
    return (mask & (1 << diff)) != 0;
}

static int reserved_foreign(const struct zcl_contrib_job *job, const char *worker)
{
    if (!job->reserved_for[0]) return 0;
    if (!worker || strcmp(job->reserved_for, worker) != 0) return 1;
    return 0;
}

static int classify(const struct zcl_contrib_worker_policy *p, const char *worker,
                    const struct zcl_contrib_job *job)
{
    int area;
    if (job_forbidden(job)) return DROP_FORBIDDEN;
    area = (int)job->area;
    if (area < 0 || area >= ZCL_CONTRIB_AREA_COUNT) return DROP_NOT_ALLOWED;
    if (area_listed(p->denied_areas, p->denied_area_count, area)) return DROP_DENIED;
    if (!area_listed(p->allowed_areas, p->allowed_area_count, area))
        return DROP_NOT_ALLOWED;
    if (!diff_ok(p->allowed_difficulties, (int)job->difficulty))
        return DROP_DIFFICULTY;
    if (reserved_foreign(job, worker)) return DROP_RESERVED;
    return DROP_NONE;
}

static void note_drop(struct zcl_contrib_router_drop_counts *d, int kind)
{
    if (kind == DROP_DENIED) d->denied_area++;
    else if (kind == DROP_NOT_ALLOWED) d->not_allowed_area++;
    else if (kind == DROP_DIFFICULTY) d->difficulty++;
    else if (kind == DROP_FORBIDDEN) d->forbidden_path++;
    else if (kind == DROP_RESERVED) d->reserved_other++;
}

static void scan_jobs(const struct zcl_contrib_worker_policy *p, const char *worker,
                      const struct zcl_contrib_job *jobs, size_t n,
                      int *eligible, struct zcl_contrib_router_drop_counts *drops)
{
    size_t i;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) eligible[i] = 0;
    for (i = 0; i < n; i++) {
        int kind = classify(p, worker, &jobs[i]);
        if (kind != DROP_NONE) note_drop(drops, kind);
        else eligible[(int)jobs[i].area] = 1;
    }
}

static int weight_of(const struct zcl_contrib_worker_policy *p, int area)
{
    const char *name;
    size_t i;
    if (p->area_weight_count == 0) return 1;
    if (area < 0 || area >= ZCL_CONTRIB_AREA_COUNT) return 0;
    name = k_areas[area];
    for (i = 0; i < p->area_weight_count && i < ZCL_CONTRIB_AREAS_MAX; i++)
        if (strcmp(p->area_weights[i].area, name) == 0)
            return p->area_weights[i].weight_bps;
    return 0;
}

static void targets_equal(const int *eligible, int *out)
{
    int n = 0;
    int i;
    int base;
    int rem;
    int seen = 0;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        if (eligible[i]) n++;
    if (n == 0) return;
    base = 10000 / n;
    rem = 10000 % n;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        if (!eligible[i]) continue;
        out[i] = base + (seen < rem ? 1 : 0);
        seen++;
    }
}

static void targets_weighted(const int *weight, const int *eligible, int *out)
{
    int64_t sum = 0;
    int assigned = 0;
    int last = -1;
    int i;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        if (eligible[i] && weight[i] > 0) sum += weight[i];
    if (sum <= 0) {
        targets_equal(eligible, out);
        return;
    }
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        if (!eligible[i] || weight[i] <= 0) continue;
        out[i] = (int)((int64_t)weight[i] * 10000 / sum);
        assigned += out[i];
        last = i;
    }
    if (last >= 0) out[last] += 10000 - assigned;
}

static void fill_targets(const struct zcl_contrib_worker_policy *p,
                         const int *eligible, int *out)
{
    int weight[ZCL_CONTRIB_AREA_COUNT];
    int i;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        out[i] = 0;
        weight[i] = eligible[i] ? weight_of(p, i) : 0;
    }
    targets_weighted(weight, eligible, out);
}

static int in_window(int64_t ts, int64_t now)
{
    int64_t start = 0;
    if (ts > now) return 0;
    if (now >= (int64_t)ROUTER_WINDOW_S) start = now - (int64_t)ROUTER_WINDOW_S;
    return ts >= start;
}

static void count_claims(const struct zcl_contrib_telemetry_event *ev, size_t n,
                         int64_t now, const int *eligible, int64_t *counts)
{
    size_t i;
    for (i = 0; i < (size_t)ZCL_CONTRIB_AREA_COUNT; i++) counts[i] = 0;
    if (!ev) return;
    for (i = 0; i < n; i++) {
        int area;
        if (!in_window(ev[i].ts_unix, now)) continue;
        area = cs_area_index(ev[i].area, strlen(ev[i].area));
        if (area < 0 || !eligible[area]) continue;
        if (counts[area] < INT64_MAX) counts[area]++;
    }
}

static void actual_bps(const int64_t *counts, const int *eligible, int *out)
{
    int64_t total = 0;
    int i;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        out[i] = 0;
        if (eligible[i]) total += counts[i];
    }
    if (total <= 0) return;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        if (!eligible[i]) continue;
        out[i] = (int)(counts[i] * 10000 / total);
    }
}

static int clamp_bps(int v)
{
    if (v > 10000) return 10000;
    if (v < -10000) return -10000;
    return v;
}

static uint32_t herd_jitter(const char *pub, const char *card)
{
    unsigned char buf[256];
    unsigned char dig[32];
    size_t np;
    size_t nc;
    uint32_t v;
    if (!pub) pub = "";
    if (!card) card = "";
    np = strlen(pub);
    nc = strlen(card);
    if (np + nc + 1 > sizeof buf) {
        if (np > 128) np = 128;
        if (nc > 64) nc = 64;
    }
    memcpy(buf, pub, np);
    buf[np] = ':';
    memcpy(buf + np + 1, card, nc);
    zcl_sha3_256(buf, np + 1 + nc, dig);
    v = zcl_read_u32_le(dig);
    return v % 97u;
}

static int rank_bonus(const struct zcl_contrib_job *job, const char *worker)
{
    int bonus = 0;
    if (job->difficulty == ZCL_CONTRIB_DIFF_S) bonus = 2;
    else if (job->difficulty == ZCL_CONTRIB_DIFF_M) bonus = 1;
    if (worker && job->reserved_for[0] && strcmp(job->reserved_for, worker) == 0)
        bonus += 3;
    return bonus;
}

static void reason_text(char *dst, size_t cap, const char *area, int target,
                        int actual, int deficit,
                        const struct zcl_contrib_router_drop_counts *d)
{
    int n;
    if (!area) area = "none";
    n = snprintf(dst, cap,
                 "area=%s target=%d%% actual=%d%% deficit=%+d%% "
                 "filtered: denied=%d not_allowed=%d diff=%d forbidden=%d reserved=%d",
                 area, target / 100, actual / 100, deficit / 100,
                 d->denied_area, d->not_allowed_area, d->difficulty,
                 d->forbidden_path, d->reserved_other);
    if (n < 0) dst[0] = '\0';
}

static void reason_none(struct zcl_contrib_router_choice *out)
{
    int n = snprintf(out->selection_reason, sizeof out->selection_reason,
                     "none filtered: denied=%d not_allowed=%d diff=%d "
                     "forbidden=%d reserved=%d",
                     out->drops.denied_area, out->drops.not_allowed_area,
                     out->drops.difficulty, out->drops.forbidden_path,
                     out->drops.reserved_other);
    if (n < 0) out->selection_reason[0] = '\0';
}

static int consider(const struct zcl_contrib_job *job, const char *worker,
                    int target, int actual, int *best, int64_t *best_rank,
                    struct zcl_contrib_router_choice *out)
{
    int deficit = clamp_bps(target - actual);
    uint32_t jitter = herd_jitter(worker, job->card_id);
    int64_t rank = (int64_t)deficit * 100 + (int64_t)jitter + rank_bonus(job, worker);
    if (*best >= 0 && rank <= *best_rank) return 0;
    *best_rank = rank;
    out->best_rank = rank;
    out->target_bps = target;
    out->actual_bps = actual;
    out->deficit_bps = deficit;
    out->herd_jitter = jitter;
    return 1;
}

static int pick_best(const struct zcl_contrib_worker_policy *p, const char *worker,
                     const struct zcl_contrib_job *jobs, size_t n,
                     const int *target, const int *actual,
                     struct zcl_contrib_router_choice *out)
{
    int best = -1;
    int64_t best_rank = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        int area;
        if (classify(p, worker, &jobs[i]) != DROP_NONE) continue;
        area = (int)jobs[i].area;
        if (!consider(&jobs[i], worker, target[area], actual[area], &best,
                      &best_rank, out))
            continue;
        best = (int)i;
    }
    if (best < 0) return 0;
    out->best_index = best;
    reason_text(out->selection_reason, sizeof out->selection_reason,
                k_areas[jobs[best].area], out->target_bps, out->actual_bps,
                out->deficit_bps, &out->drops);
    return 1;
}

int zcl_contrib_router_pick(const struct zcl_contrib_worker_policy *policy,
                            const char *worker_pubkey_hex,
                            const struct zcl_contrib_job *jobs, size_t job_count,
                            const struct zcl_contrib_telemetry_event *recent_ev,
                            size_t ev_count, int64_t now_unix,
                            struct zcl_contrib_router_choice *out)
{
    int eligible[ZCL_CONTRIB_AREA_COUNT];
    int target[ZCL_CONTRIB_AREA_COUNT];
    int actual[ZCL_CONTRIB_AREA_COUNT];
    int64_t claims[ZCL_CONTRIB_AREA_COUNT];
    if (!out) return 0;
    memset(out, 0, sizeof *out);
    out->best_index = -1;
    if (!policy || (job_count > 0 && !jobs) || (ev_count > 0 && !recent_ev)) {
        reason_none(out);
        return 0;
    }
    scan_jobs(policy, worker_pubkey_hex, jobs, job_count, eligible, &out->drops);
    fill_targets(policy, eligible, target);
    count_claims(recent_ev, ev_count, now_unix, eligible, claims);
    actual_bps(claims, eligible, actual);
    if (!pick_best(policy, worker_pubkey_hex, jobs, job_count, target, actual, out)) {
        reason_none(out);
        return 0;
    }
    return 1;
}
