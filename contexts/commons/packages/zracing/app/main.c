/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zracing/zracing.h"

#include <stdio.h>
#include <time.h>

static int drive_one(zracing_world *world, zracing_ghost *ghost, int record)
{
    zracing_input in;
    int c;
    if (zracing_follow_input(world, 0, &in) != 0) return 1;
    if (record && zracing_ghost_push(ghost, in) != 0) return 1;
    if (zracing_set_input(world, 0, in) != 0) return 1;
    for (c = 1; c < world->racer_count; c++) {
        if (zracing_follow_input(world, c, &in) != 0) return 1;
        if (zracing_set_input(world, c, in) != 0) return 1;
    }
    zracing_step(world);
    return 0;
}

static int demo_race(void)
{
    static zracing_world world;
    static zracing_ghost ghost;
    char json[ZRACING_INSPECT_CAP];
    int i, n;
    if (zracing_world_init(&world, 2026, 4) != 0) {
        fprintf(stderr, "zracing: init failed\n");
        return 1;
    }
    if (zracing_ghost_begin(&ghost, &world, 0) != 0) {
        fprintf(stderr, "zracing: ghost begin failed\n");
        return 1;
    }
    for (i = 0; i < 120; i++) {
        if (drive_one(&world, &ghost, 1) != 0) return 1;
    }
    n = zracing_inspect_json(&world, json, sizeof json);
    if (n < 0) {
        fprintf(stderr, "zracing: inspect failed\n");
        return 1;
    }
    printf("%s\n", json);
    printf("digest %llu ghost_frames %u\n",
           (unsigned long long)zracing_digest(&world), ghost.count);
    return 0;
}

static int bench_step_all(zracing_world *world)
{
    zracing_input in;
    int c;
    for (c = 0; c < ZRACING_MAX_RACERS; c++) {
        if (zracing_follow_input(world, c, &in) != 0) return 1;
        if (zracing_set_input(world, c, in) != 0) return 1;
    }
    zracing_step(world);
    return 0;
}

static int bench_race(void)
{
    static zracing_world world;
    struct timespec a, b;
    int i;
    int64_t ns;
    if (zracing_world_init(&world, 2026, ZRACING_MAX_RACERS) != 0) return 1;
    if (timespec_get(&a, TIME_UTC) != TIME_UTC) return 1;
    for (i = 0; i < 600; i++) {
        if (bench_step_all(&world) != 0) return 1;
    }
    if (timespec_get(&b, TIME_UTC) != TIME_UTC) return 1;
    ns = (int64_t)(b.tv_sec - a.tv_sec) * 1000000000ll
        + (int64_t)(b.tv_nsec - a.tv_nsec);
    if (ns < 1) ns = 1;
    printf("race benchmark: 64 racers x 600 ticks in %lld.%03lld ms (%.1fx realtime)\n",
           (long long)(ns / 1000000ll),
           (long long)((ns / 1000ll) % 1000ll),
           (double)(10000.0 * 1000000.0 / (double)ns));
    return 0;
}

int main(void)
{
    if (demo_race() != 0) return 1;
    return bench_race();
}
