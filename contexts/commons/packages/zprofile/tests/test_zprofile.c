/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zprofile/zprofile.h"

#include <stdio.h>
#include <string.h>

static unsigned failures;

static void expect(bool ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "FAIL %s\n", what);
        failures++;
    }
}

static void scopes(void)
{
    struct zprof_ctx ctx;
    const struct zprof_scope *cpu;
    const struct zprof_scope *gpu;
    uint32_t cpu_id;
    uint32_t gpu_id;
    zprof_init(&ctx);
    expect(zprof_begin_scope(0, "cpu", 0) == ZPROF_NO_PARENT, "null ctx");
    expect(zprof_begin_scope(&ctx, "", 0) == ZPROF_NO_PARENT, "empty name");
    expect(zprof_begin_scope(&ctx, "bad name", 0) == ZPROF_NO_PARENT,
           "space name");
    expect(!zprof_end_scope(&ctx, 1), "end empty");
    cpu_id = zprof_begin_scope(&ctx, "cpu", 0);
    gpu_id = zprof_begin_scope(&ctx, "gpu", 100);
    expect(cpu_id == 0 && gpu_id == 1, "ids");
    expect(zprof_end_scope(&ctx, 50) == false, "time travel");
    expect(ctx.depth == 2, "stack held");
    expect(zprof_end_scope(&ctx, 250), "end gpu");
    expect(zprof_end_scope(&ctx, 400), "end cpu");
    expect(zprof_begin_scope(&ctx, "cpu", 1000) == cpu_id, "reuse");
    expect(zprof_end_scope(&ctx, 1050), "end cpu short");
    cpu = zprof_scope_at(&ctx, cpu_id);
    gpu = zprof_scope_at(&ctx, gpu_id);
    expect(cpu && cpu->calls == 2, "cpu calls");
    expect(cpu && cpu->depth == 0 && cpu->parent == ZPROF_NO_PARENT, "cpu root");
    expect(cpu && cpu->min_ns == 50 && cpu->max_ns == 400, "cpu range");
    expect(cpu && cpu->total_ns == 450 && zprof_scope_avg_ns(cpu) == 225,
           "cpu avg");
    expect(gpu && gpu->depth == 1 && gpu->parent == cpu_id, "gpu parent");
    expect(gpu && gpu->total_ns == 150 && gpu->min_ns == 150, "gpu time");
    expect(zprof_scope_count(&ctx) == 2, "scope count");
    expect(zprof_scope_at(&ctx, 9) == 0, "scope oob");
}

static void recursive_scope(void)
{
    struct zprof_ctx ctx;
    const struct zprof_scope *scope;
    uint32_t id = ZPROF_NO_PARENT;
    uint32_t i;
    zprof_init(&ctx);
    for (i = 0; i < ZPROF_STACK_CAP; i++) {
        uint32_t got = zprof_begin_scope(&ctx, "recur", (uint64_t)i * 10u);
        expect(got != ZPROF_NO_PARENT, "recur begin");
        if (i == 0)
            id = got;
        expect(got == id, "recur same id");
    }
    expect(zprof_begin_scope(&ctx, "recur", 1000) == ZPROF_NO_PARENT,
           "stack full");
    scope = zprof_scope_at(&ctx, id);
    expect(scope && scope->parent != id && scope->parent == ZPROF_NO_PARENT,
           "no self parent");
    expect(scope && scope->depth == 0, "first depth kept");
    for (i = 0; i < ZPROF_STACK_CAP; i++)
        expect(zprof_end_scope(&ctx, 1000), "recur end");
    expect(ctx.event_count == ZPROF_STACK_CAP, "recur events");
    for (i = 0; i < ZPROF_STACK_CAP; i++) {
        uint32_t want = (ZPROF_STACK_CAP - 1u) - i;
        expect(ctx.events[i].scope_id == id, "recur event id");
        expect(ctx.events[i].depth == want, "recur event depth");
    }
    scope = zprof_scope_at(&ctx, id);
    expect(scope && scope->parent != id, "parent stable");
    expect(scope && scope->calls == ZPROF_STACK_CAP, "recur calls");
    expect(scope && scope->depth == 0, "aggregate depth stable");
}

static void percentiles(void)
{
    struct zprof_ctx ctx;
    struct zprof_frame_stats stats;
    uint64_t scratch[ZPROF_FRAME_CAP];
    uint32_t i;
    zprof_init(&ctx);
    expect(!zprof_frame_stats(&ctx, scratch, ZPROF_FRAME_CAP, &stats),
           "empty frames");
    for (i = 1; i <= 10; i++)
        expect(zprof_frame_push(&ctx, (uint64_t)i * 10u), "push");
    expect(zprof_frame_stats(&ctx, scratch, 9, &stats) == false, "short scratch");
    expect(zprof_frame_stats(&ctx, scratch, ZPROF_FRAME_CAP, &stats), "stats");
    expect(stats.n == 10 && stats.p50_ns == 50, "p50");
    expect(stats.p95_ns == 100 && stats.p99_ns == 100, "p95 p99");
    expect(stats.max_ns == 100 && stats.low1_fps == 10000000u, "low1");
    zprof_init(&ctx);
    for (i = 0; i < ZPROF_FRAME_CAP + 3u; i++)
        zprof_frame_push(&ctx, 1000u + i);
    expect(zprof_frame_stats(&ctx, scratch, ZPROF_FRAME_CAP, &stats), "wrap");
    expect(stats.n == ZPROF_FRAME_CAP, "window");
    expect(stats.max_ns == 1000u + ZPROF_FRAME_CAP + 2u, "wrap max");
    expect(stats.p50_ns == 1000u + 3u + 31u, "wrap p50");
}

static void memory(void)
{
    struct zprof_mem_track track;
    uint32_t tag;
    zprof_mem_init(&track);
    expect(zprof_mem_tag(&track, "gpu mem", 0) == ZPROF_NO_PARENT, "bad tag");
    tag = zprof_mem_tag(&track, "gpu", 100);
    expect(tag == 0, "tag id");
    expect(zprof_mem_alloc(&track, tag, 80), "alloc 80");
    expect(track.live == 80 && track.peak == 80, "live 80");
    expect(zprof_mem_alloc(&track, tag, 40), "alloc 40");
    expect(track.tags[tag].live == 120 && track.tags[tag].peak == 120, "peak");
    expect(track.peak == 120 && track.tags[tag].breach, "breach");
    expect(track.tags[tag].alloc_count == 2, "alloc count");
    expect(zprof_mem_free(&track, tag, 40), "free");
    expect(track.live == 80 && track.peak == 120, "high water");
    expect(track.tags[tag].breach, "breach sticks");
    expect(track.tags[tag].free_count == 1, "free count");
    expect(!zprof_mem_free(&track, tag, 81), "underflow");
    expect(track.live == 80, "unchanged");
    expect(!zprof_mem_alloc(&track, 3, 1), "bad tag id");
}

static void trace(void)
{
    struct zprof_ctx ctx;
    char buf[512];
    char tiny[4];
    size_t n;
    zprof_init(&ctx);
    n = zprof_export_trace_json(&ctx, buf, sizeof buf);
    expect(n == 2 && strcmp(buf, "[]") == 0, "empty trace");
    expect(zprof_begin_scope(&ctx, "cpu", 1000) == 0, "trace begin");
    expect(zprof_begin_scope(&ctx, "gpu", 2000) == 1, "trace gpu");
    expect(zprof_end_scope(&ctx, 4500), "trace end gpu");
    expect(zprof_end_scope(&ctx, 8000), "trace end cpu");
    n = zprof_export_trace_json(&ctx, buf, sizeof buf);
    expect(n > 2, "trace bytes");
    expect(strstr(buf, "\"name\":\"gpu\"") != 0, "gpu name");
    expect(strstr(buf, "\"name\":\"cpu\"") != 0, "cpu name");
    expect(strstr(buf, "\"ph\":\"X\"") != 0, "complete event");
    expect(strstr(buf, "\"ts\":2") != 0, "gpu ts us");
    expect(strstr(buf, "\"dur\":2") != 0, "gpu dur us");
    expect(buf[0] == '[' && buf[n - 1u] == ']', "brackets");
    expect(zprof_export_trace_json(&ctx, tiny, sizeof tiny) == 0, "overflow");
    expect(tiny[0] == '\0', "cleared");
    expect(zprof_export_trace_json(0, buf, sizeof buf) == 0, "null export");
}

int main(void)
{
    scopes();
    recursive_scope();
    percentiles();
    memory();
    trace();
    if (failures != 0) {
        fprintf(stderr, "%u failure(s)\n", failures);
        return 1;
    }
    puts("ok");
    return 0;
}
