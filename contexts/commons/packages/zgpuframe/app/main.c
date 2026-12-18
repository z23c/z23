/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpuframe/zgpuframe.h"
#include <inttypes.h>
#include <stdio.h>

static zgpuframe ctx;
static zgpuframe_storage storage;
static alignas(64) unsigned char arena[256];

static int submit_frame(unsigned i, zgpuframe_handle *handle)
{
    if (!zgpuframe_begin(&ctx, handle)) return 0;
    if (!zgpuframe_stage(&ctx, *handle, 24, 16)) return 0;
    if (!zgpuframe_defer(&ctx, *handle, i + 1)) return 0;
    return zgpuframe_submit(&ctx, *handle);
}

static int finish_frame(uint64_t timeline, zgpuframe_handle handle, uint64_t duration)
{
    uint64_t resource;
    size_t count;
    if (!zgpuframe_poll(&ctx, timeline, &resource, 1, &count)) return 0;
    if (count != 1 || resource != timeline) return 0;
    return zgpuframe_timestamps(&ctx, handle, 1000, 1000 + duration);
}

static int run(void)
{
    zgpuframe_handle handles[12];
    zgpuframe_stats stats;
    if (!zgpuframe_init(&ctx, &storage, 3, 16, 16, arena, sizeof arena)) return 1;
    for (unsigned i = 0; i < 12; ++i) {
        if (!submit_frame(i, &handles[i])) return 1;
        if (i && !finish_frame(i, handles[i - 1], (i * 17) % 90 + 10)) return 1;
    }
    if (!finish_frame(12, handles[11], 50)) return 1;
    if (!zgpuframe_profile(&ctx, &stats)) return 1;
    printf("{\"digest\":\"%016" PRIx64 "\",\"p50_ns\":%" PRIu64
           ",\"p95_ns\":%" PRIu64 ",\"p99_ns\":%" PRIu64
           ",\"samples\":%u}\n", zgpuframe_digest(&ctx), stats.p50_ns,
           stats.p95_ns, stats.p99_ns, stats.count);
    return fflush(stdout) != 0;
}

int main(void)
{
    return run();
}
