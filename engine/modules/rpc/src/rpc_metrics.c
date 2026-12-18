/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: allocation-free bounded RPC histograms and integer snapshots.
 */
#include "rpc/rpc_metrics.h"
#include <string.h>

static uint64_t metrics_add(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

unsigned rpc_metrics_bucket(uint64_t elapsed_us)
{
    unsigned bucket = 0;
    while (elapsed_us && bucket < RPC_METRICS_BUCKETS - 1) {
        ++bucket;
        elapsed_us >>= 1;
    }
    return bucket;
}

static void metrics_name(char out[RPC_METRICS_METHOD_LEN], const char *name)
{
    size_t i = 0;
    if (name) {
        while (i < RPC_METRICS_METHOD_LEN - 1 && name[i]) {
            out[i] = name[i];
            ++i;
        }
    }
    out[i] = '\0';
}

void rpc_metrics_init(struct rpc_metrics *metrics, uint64_t slow_us)
{
    if (!metrics) return;
    memset(metrics, 0, sizeof(*metrics));
    metrics->slow_us = slow_us;
}

void rpc_metrics_reset(struct rpc_metrics *metrics)
{
    if (metrics) rpc_metrics_init(metrics, metrics->slow_us);
}

static void metrics_update(struct rpc_metrics_stats *s, uint64_t us,
                           bool error, bool slow)
{
    if (!s->calls || us < s->min_us) s->min_us = us;
    if (us > s->max_us) s->max_us = us;
    s->calls = metrics_add(s->calls, 1);
    s->errors = metrics_add(s->errors, error);
    s->slow_calls = metrics_add(s->slow_calls, slow);
    s->total_us = metrics_add(s->total_us, us);
    unsigned b = rpc_metrics_bucket(us);
    s->buckets[b] = metrics_add(s->buckets[b], 1);
}

static size_t metrics_find(const struct rpc_metrics *metrics, const char *name)
{
    for (size_t i = 0; i < metrics->used; ++i)
        if (strcmp(metrics->methods[i].name, name) == 0) return i;
    return metrics->used;
}

void rpc_metrics_record(struct rpc_metrics *metrics, const char *method,
                        uint64_t elapsed_us, bool error)
{
    if (!metrics) return;
    char name[RPC_METRICS_METHOD_LEN];
    metrics_name(name, method);
    size_t i = metrics_find(metrics, name);
    struct rpc_metrics_stats *s = &metrics->other;
    if (i < RPC_METRICS_CAPACITY) {
        if (i == metrics->used) {
            metrics_name(metrics->methods[i].name, name);
            ++metrics->used;
        }
        s = &metrics->methods[i].stats;
    } else {
        metrics->overflow = metrics_add(metrics->overflow, 1);
    }
    bool slow = elapsed_us >= metrics->slow_us;
    metrics_update(s, elapsed_us, error, slow);
    metrics_update(&metrics->total, elapsed_us, error, slow);
}

static uint64_t metrics_quantile(const struct rpc_metrics_stats *s, unsigned pct)
{
    uint64_t rank = (s->calls / 100) * pct;
    rank += ((s->calls % 100) * pct + 99) / 100;
    if (!rank) return 0;
    uint64_t seen = 0;
    for (unsigned i = 0; i < RPC_METRICS_BUCKETS; ++i) {
        seen = metrics_add(seen, s->buckets[i]);
        if (seen >= rank)
            return i == RPC_METRICS_BUCKETS - 1 ? UINT64_MAX :
                   (UINT64_C(1) << i) - 1;
    }
    return UINT64_MAX;
}

static void metrics_snapshot(const struct rpc_metrics_stats *s,
                             struct rpc_metrics_snapshot *out)
{
    out->stats = *s;
    out->avg_us = s->calls ? s->total_us / s->calls : 0;
    out->p50_us = metrics_quantile(s, 50);
    out->p95_us = metrics_quantile(s, 95);
    out->p99_us = metrics_quantile(s, 99);
}

bool rpc_metrics_snapshot(const struct rpc_metrics *metrics, const char *method,
                          struct rpc_metrics_snapshot *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!metrics) return false;
    char name[RPC_METRICS_METHOD_LEN];
    metrics_name(name, method);
    size_t i = metrics_find(metrics, name);
    if (i == metrics->used) return false;
    metrics_snapshot(&metrics->methods[i].stats, out);
    return true;
}

void rpc_metrics_totals(const struct rpc_metrics *metrics,
                        struct rpc_metrics_snapshot *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!metrics) return;
    metrics_snapshot(&metrics->total, out);
    out->overflow = metrics->overflow;
}
