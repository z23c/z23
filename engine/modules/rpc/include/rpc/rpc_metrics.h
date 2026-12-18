/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: bounded caller-synchronized RPC latency and error telemetry.
 */
#ifndef ZCL_RPC_METRICS_H
#define ZCL_RPC_METRICS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RPC_METRICS_CAPACITY 64
#define RPC_METRICS_METHOD_LEN 64
#define RPC_METRICS_BUCKETS 25

struct rpc_metrics_stats {
    uint64_t calls, errors, slow_calls, total_us, min_us, max_us;
    uint64_t buckets[RPC_METRICS_BUCKETS];
};
struct rpc_metrics_method {
    char name[RPC_METRICS_METHOD_LEN];
    struct rpc_metrics_stats stats;
};
struct rpc_metrics {
    struct rpc_metrics_method methods[RPC_METRICS_CAPACITY];
    size_t used;
    uint64_t slow_us, overflow;
    struct rpc_metrics_stats other, total;
};
struct rpc_metrics_snapshot {
    struct rpc_metrics_stats stats;
    uint64_t avg_us, p50_us, p95_us, p99_us, overflow;
};
/* No heap, clock, I/O or internal locks. Caller synchronizes all access.
 * Names are truncated to 63 bytes; null and empty share the empty key.
 * Overflow counts CALLS whose truncated key is absent when capacity is full,
 * not distinct rejected names (which cannot be remembered in bounded space).
 * Such calls update other and total. All counters and sums saturate.
 * Slow means latency >= slow_us, including zero when slow_us is zero. */
void rpc_metrics_init(struct rpc_metrics *metrics, uint64_t slow_us);
void rpc_metrics_reset(struct rpc_metrics *metrics);
void rpc_metrics_record(struct rpc_metrics *metrics, const char *method,
                        uint64_t elapsed_us, bool error);
/* Bucket 0: 0us; bucket i: [2^(i-1), 2^i-1]us; final bucket:
 * [2^23, UINT64_MAX]us. Estimates use inclusive upper bounds, final UINT64_MAX.
 * Nearest-rank integer quantiles; empty snapshots are zero. After saturation,
 * avg is the saturated sum/count and quantiles describe saturated counters. */
unsigned rpc_metrics_bucket(uint64_t elapsed_us);
/* False for absent method/null metrics; always zeroes a nonnull output first. */
bool rpc_metrics_snapshot(const struct rpc_metrics *metrics, const char *method,
                          struct rpc_metrics_snapshot *out);
void rpc_metrics_totals(const struct rpc_metrics *metrics,
                        struct rpc_metrics_snapshot *out);
#endif
