/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zprofile/zprofile.h"

#include <stdio.h>

static int demo(void)
{
    struct zprof_ctx ctx;
    struct zprof_mem_track track;
    struct zprof_frame_stats stats;
    uint64_t scratch[ZPROF_FRAME_CAP];
    char json[1024];
    uint32_t tag;
    uint32_t i;
    size_t n;
    const struct zprof_scope *cpu;
    zprof_init(&ctx);
    zprof_mem_init(&track);
    tag = zprof_mem_tag(&track, "gpu", 4096);
    if (tag == ZPROF_NO_PARENT)
        return 2;
    if (!zprof_mem_alloc(&track, tag, 2048))
        return 2;
    if (zprof_begin_scope(&ctx, "frame", 0) == ZPROF_NO_PARENT)
        return 2;
    if (zprof_begin_scope(&ctx, "cpu", 1000) == ZPROF_NO_PARENT)
        return 2;
    if (!zprof_end_scope(&ctx, 6000))
        return 2;
    if (zprof_begin_scope(&ctx, "gpu", 6000) == ZPROF_NO_PARENT)
        return 2;
    if (!zprof_end_scope(&ctx, 14000))
        return 2;
    if (!zprof_end_scope(&ctx, 16000))
        return 2;
    for (i = 0; i < 20; i++) {
        if (!zprof_frame_push(&ctx, 16000000ull + (uint64_t)i * 1000ull))
            return 2;
    }
    if (!zprof_frame_stats(&ctx, scratch, ZPROF_FRAME_CAP, &stats))
        return 2;
    cpu = zprof_scope_at(&ctx, 1);
    if (!cpu)
        return 2;
    printf("cpu_ns %llu avg %llu p50 %llu p95 %llu p99 %llu low1_fps %u "
           "mem_peak %llu breach %d\n",
           (unsigned long long)cpu->total_ns,
           (unsigned long long)zprof_scope_avg_ns(cpu),
           (unsigned long long)stats.p50_ns,
           (unsigned long long)stats.p95_ns,
           (unsigned long long)stats.p99_ns, stats.low1_fps,
           (unsigned long long)track.peak, track.tags[tag].breach ? 1 : 0);
    n = zprof_export_trace_json(&ctx, json, sizeof json);
    if (n == 0)
        return 2;
    puts(json);
    return 0;
}

int main(int argc, char **argv)
{
    (void)argv;
    if (argc != 1) {
        fputs("usage: zprofile\n", stderr);
        return 2;
    }
    return demo();
}
