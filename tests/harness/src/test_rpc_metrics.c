/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: prove bounded RPC metric names, histograms and saturation.
 */
#include "test/test_core.h"
#include "rpc/rpc_metrics.h"
#include <stdio.h>
#include <string.h>

static int metrics_names(void)
{
    int failures = 0;
    TEST("rpc_metrics: safe names and null inputs") {
        struct rpc_metrics m;
        struct rpc_metrics_snapshot s;
        rpc_metrics_init(&m, 10);
        rpc_metrics_init(NULL, 0);
        rpc_metrics_reset(NULL);
        rpc_metrics_record(NULL, NULL, 0, false);
        rpc_metrics_record(&m, NULL, 0, false);
        rpc_metrics_record(&m, "", 1, true);
        ASSERT(rpc_metrics_snapshot(&m, NULL, &s));
        ASSERT(s.stats.calls == 2);
        char name[128];
        memset(name, 'x', sizeof(name));
        name[127] = 0;
        rpc_metrics_record(&m, name, 2, false);
        ASSERT(strlen(m.methods[1].name) == 63);
        ASSERT(rpc_metrics_snapshot(&m, name, &s));
        ASSERT(s.stats.calls == 1);
        ASSERT(!rpc_metrics_snapshot(&m, "absent", &s));
        ASSERT(s.stats.calls == 0);
        ASSERT(!rpc_metrics_snapshot(NULL, NULL, &s));
        ASSERT(!rpc_metrics_snapshot(&m, NULL, NULL));
        rpc_metrics_totals(NULL, &s);
        ASSERT(s.avg_us == 0);
        rpc_metrics_totals(&m, NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int metrics_distribution(void)
{
    int failures = 0;
    TEST("rpc_metrics: exact bucket boundaries and skewed quantiles") {
        ASSERT(rpc_metrics_bucket(0) == 0);
        ASSERT(rpc_metrics_bucket(1) == 1);
        ASSERT(rpc_metrics_bucket(2) == 2);
        ASSERT(rpc_metrics_bucket(1000) == 10);
        ASSERT(rpc_metrics_bucket(UINT64_MAX) == 24);
        for (unsigned i = 1; i < 24; ++i) {
            ASSERT(rpc_metrics_bucket(UINT64_C(1) << (i - 1)) == i);
            ASSERT(rpc_metrics_bucket((UINT64_C(1) << i) - 1) == i);
        }
        struct rpc_metrics m;
        struct rpc_metrics_snapshot s;
        rpc_metrics_init(&m, 1000);
        for (unsigned i = 0; i < 100; ++i)
            rpc_metrics_record(&m, "skew", i < 90 ? 1 : 1000, i >= 90);
        ASSERT(rpc_metrics_snapshot(&m, "skew", &s));
        ASSERT(s.p50_us == 1);
        ASSERT(s.p95_us == 1023);
        ASSERT(s.p99_us == 1023);
        ASSERT(s.avg_us == 100);
        ASSERT(s.stats.min_us == 1 && s.stats.max_us == 1000);
        ASSERT(s.stats.errors == 10 && s.stats.slow_calls == 10);
        rpc_metrics_record(&m, "single", 2, false);
        ASSERT(rpc_metrics_snapshot(&m, "single", &s));
        ASSERT(s.p50_us == 3 && s.p95_us == 3 && s.p99_us == 3);
        PASS();
    } _test_next:;
    return failures;
}

static int metrics_capacity(void)
{
    int failures = 0;
    TEST("rpc_metrics: full capacity preserves tracked keys and overflow totals") {
        struct { struct rpc_metrics m; uint64_t guard; } box;
        struct rpc_metrics_snapshot s;
        box.guard = UINT64_C(0x123456789abcdef0);
        rpc_metrics_init(&box.m, 2);
        for (unsigned i = 0; i < RPC_METRICS_CAPACITY + 3; ++i) {
            char name[32];
            snprintf(name, sizeof(name), "method%u", i);
            rpc_metrics_record(&box.m, name, 2, true);
        }
        rpc_metrics_record(&box.m, "method0", 0, false);
        rpc_metrics_record(&box.m, "method64", 4, false);
        ASSERT(box.guard == UINT64_C(0x123456789abcdef0));
        ASSERT(box.m.used == RPC_METRICS_CAPACITY);
        ASSERT(box.m.other.calls == 4 && box.m.other.errors == 3);
        ASSERT(rpc_metrics_snapshot(&box.m, "method0", &s));
        ASSERT(s.stats.calls == 2 && s.stats.min_us == 0);
        rpc_metrics_totals(&box.m, &s);
        ASSERT(s.overflow == 4 && s.stats.calls == 69);
        ASSERT(s.stats.errors == 67 && s.stats.slow_calls == 68);
        ASSERT(s.stats.total_us == 138 && s.avg_us == 2);
        rpc_metrics_reset(&box.m);
        rpc_metrics_totals(&box.m, &s);
        ASSERT(box.m.used == 0 && box.m.slow_us == 2);
        ASSERT(box.m.other.calls == 0 && s.overflow == 0);
        ASSERT(s.stats.calls == 0 && s.p99_us == 0 && s.avg_us == 0);
        ASSERT(!rpc_metrics_snapshot(&box.m, "method0", &s));
        PASS();
    } _test_next:;
    return failures;
}

static int metrics_saturation(void)
{
    int failures = 0;
    TEST("rpc_metrics: every counter saturates without wrapping") {
        struct rpc_metrics m;
        struct rpc_metrics_snapshot s;
        rpc_metrics_init(&m, 0);
        rpc_metrics_record(&m, "max", UINT64_MAX, true);
        struct rpc_metrics_stats *v = &m.methods[0].stats;
        v->calls = UINT64_MAX;
        v->errors = UINT64_MAX;
        v->slow_calls = UINT64_MAX;
        v->buckets[24] = UINT64_MAX;
        m.total = *v;
        rpc_metrics_record(&m, "max", UINT64_MAX, true);
        ASSERT(rpc_metrics_snapshot(&m, "max", &s));
        ASSERT(s.stats.calls == UINT64_MAX && s.stats.errors == UINT64_MAX);
        ASSERT(s.stats.slow_calls == UINT64_MAX);
        ASSERT(s.stats.total_us == UINT64_MAX && s.stats.buckets[24] == UINT64_MAX);
        ASSERT(s.stats.min_us == UINT64_MAX && s.stats.max_us == UINT64_MAX);
        ASSERT(s.p50_us == UINT64_MAX && s.p95_us == UINT64_MAX);
        ASSERT(s.p99_us == UINT64_MAX && s.avg_us == 1);
        m.used = RPC_METRICS_CAPACITY;
        m.overflow = UINT64_MAX;
        m.other = *v;
        rpc_metrics_record(&m, "overflow", UINT64_MAX, true);
        rpc_metrics_totals(&m, &s);
        ASSERT(s.overflow == UINT64_MAX && s.stats.calls == UINT64_MAX);
        ASSERT(m.other.calls == UINT64_MAX && m.other.total_us == UINT64_MAX);
        PASS();
    } _test_next:;
    return failures;
}

int test_rpc_metrics(void)
{
    return metrics_names() + metrics_distribution() + metrics_capacity() +
           metrics_saturation();
}
