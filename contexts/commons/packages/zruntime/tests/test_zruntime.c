/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zruntime/zruntime.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check_at(bool ok, const char *what, int line)
{
    if (ok)
        return;
    failures++;
    fprintf(stderr, "FAIL line %d: %s\n", line, what);
}
#define CHECK(x) check_at((x), #x, __LINE__)

static const zrt_pacer_config cfg60 = {
    .tick_hz = 60, .max_substeps = 4, .max_dt_s = 0.1
};

static void test_pacer(void)
{
    static const double deltas[4] = { 0.008, 0.016, 0.033, 0.250 };
    /* independent integer model of the same sequence */
    static const uint64_t ns[4] = { 8000000, 16000000, 33000000, 100000000 };
    zrt_pacer pacer;
    zrt_step step;
    CHECK(zrt_pacer_init(&pacer, &cfg60) == ZRT_OK);
    uint64_t rest = 0, ticks = 0, dropped = 0;
    for (int i = 0; i < 100; i++) {
        CHECK(zrt_pacer_advance(&pacer, deltas[i % 4], &step) == ZRT_OK);
        rest += ns[i % 4] * 60;
        uint64_t due = rest / 1000000000u;
        rest %= 1000000000u;
        uint64_t want = due > 4 ? 4 : due;
        CHECK(step.substeps == want);
        CHECK(step.dropped_ticks == due - want);
        CHECK(step.first_tick_id == ticks && step.frame_id == (uint64_t)i);
        CHECK(step.alpha >= 0.0 && step.alpha < 1.0);
        CHECK(step.dt_clamped == (i % 4 == 3));
        ticks += want;
        dropped += due - want;
    }
    CHECK(pacer.tick_id == ticks && pacer.frame_id == 100 && dropped > 0);

    zrt_pacer before = pacer;
    const double bad[] = { 0.0, -0.01, NAN, INFINITY, -INFINITY, 1e-12 };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(zrt_pacer_advance(&pacer, bad[i], &step) == ZRT_ERR_DT);
    CHECK(memcmp(&before, &pacer, sizeof pacer) == 0);

    zrt_pacer_config c = cfg60;
    c.tick_hz = 0;
    CHECK(zrt_pacer_init(&pacer, &c) == ZRT_ERR_ARG);
    CHECK(zrt_pacer_advance(&pacer, 0.016, &step) == ZRT_ERR_ARG);
    c = cfg60;
    c.max_substeps = 0;
    CHECK(zrt_pacer_init(&pacer, &c) == ZRT_ERR_ARG);
    c = cfg60;
    c.max_dt_s = NAN;
    CHECK(zrt_pacer_init(&pacer, &c) == ZRT_ERR_ARG);
}

typedef struct {
    uint32_t log[64];
    uint32_t count;
    uint32_t fail_id;
} recorder;

typedef struct {
    recorder *rec;
    uint32_t id;
} probe;

static int probe_fn(void *user, const zrt_tick *tick)
{
    probe *p = user;
    if (p->rec->count < 64)
        p->rec->log[p->rec->count++] = p->id * 100 + tick->substep;
    return p->id == p->rec->fail_id ? 7 : 0;
}

static void test_pipeline(void)
{
    recorder rec = { 0 };
    probe probes[8];
    /* registered backwards; id = phase + 1, plus a second physics system */
    static const uint32_t ids[8] = { 7, 6, 5, 4, 3, 2, 1, 8 };
    zrt_pipeline pipe;
    CHECK(zrt_pipeline_init(&pipe) == ZRT_OK);
    for (int i = 0; i < 8; i++) {
        probes[i] = (probe){ &rec, ids[i] };
        zrt_phase phase = ids[i] == 8 ? ZRT_PHASE_FIXED_PHYSICS
                                      : (zrt_phase)(ids[i] - 1);
        CHECK(zrt_pipeline_add(&pipe, phase, ids[i], probe_fn, &probes[i]) ==
              ZRT_OK);
    }
    CHECK(zrt_pipeline_add(&pipe, ZRT_PHASE_INPUT, 1, probe_fn, NULL) ==
          ZRT_ERR_ARG);
    zrt_step step = { .substeps = 3, .fixed_dt_s = 1.0 / 60 };
    zrt_run a, b;
    CHECK(zrt_pipeline_run(&pipe, &step, NULL, NULL, &a) == ZRT_OK);
    static const uint32_t want[] = { 100, 200, 800, 201, 801, 202, 802,
                                     300, 400, 500, 600, 700 };
    CHECK(rec.count == 12 && a.calls == 12);
    CHECK(memcmp(rec.log, want, sizeof want) == 0);
    rec.count = 0;
    CHECK(zrt_pipeline_run(&pipe, &step, NULL, NULL, &b) == ZRT_OK);
    CHECK(a.trace == b.trace);

    rec.count = 0;
    CHECK(zrt_pipeline_set_phase(&pipe, ZRT_PHASE_FIXED_PHYSICS, false) ==
          ZRT_OK);
    CHECK(zrt_pipeline_run(&pipe, &step, NULL, NULL, &b) == ZRT_OK);
    CHECK(rec.count == 6 && a.trace != b.trace);

    rec.count = 0;
    rec.fail_id = 3;
    CHECK(zrt_pipeline_run(&pipe, &step, NULL, NULL, &b) == ZRT_ERR_SYSTEM);
    CHECK(rec.count == 2 && b.failed_id == 3 && b.failed_rc == 7);
    CHECK(b.failed_phase == ZRT_PHASE_AI_NAV);
    CHECK(zrt_pipeline_run(&pipe, &step, NULL, NULL, &b) == ZRT_ERR_HALTED);
    CHECK(rec.count == 2);
    zrt_pipeline_clear_halt(&pipe);
    rec.fail_id = 0;
    CHECK(zrt_pipeline_run(&pipe, &step, NULL, NULL, &b) == ZRT_OK);
}

static const zrt_transform unit = { .rotation = { 0, 0, 0, 1 },
                                    .scale = { 1, 1, 1 } };

static zrt_command cmd(zrt_cmd_type type, uint32_t id, uint64_t asset)
{
    return (zrt_command){ .type = type, .entity_id = id, .asset_id = asset,
                          .xf = unit };
}

static zrt_status commit_two(zrt_world *w, zrt_command first,
                             zrt_command second, uint32_t *failed)
{
    zrt_command store[2];
    zrt_entity scratch[4];
    zrt_tx tx;
    CHECK(zrt_tx_init(&tx, store, 2) == ZRT_OK);
    CHECK(zrt_tx_push(&tx, &first) == ZRT_OK);
    CHECK(zrt_tx_push(&tx, &second) == ZRT_OK);
    zrt_status status = zrt_tx_commit(&tx, w, scratch, failed);
    CHECK(tx.count == 0);
    return status;
}

static void test_tx(void)
{
    zrt_entity live[4], copy[4], scratch[4];
    zrt_world world;
    uint32_t failed = 99;
    CHECK(zrt_world_init(&world, live, 4) == ZRT_OK);
    CHECK(commit_two(&world, cmd(ZRT_CMD_SPAWN, 1, 10),
                     cmd(ZRT_CMD_SPAWN, 2, 20), &failed) == ZRT_OK);
    CHECK(commit_two(&world, cmd(ZRT_CMD_SWAP_ASSET, 1, 11),
                     cmd(ZRT_CMD_DESPAWN, 2, 0), &failed) == ZRT_OK);
    CHECK(world.live_count == 1 && world.revision == 2);
    CHECK(zrt_world_find(&world, 1)->asset_id == 11);
    CHECK(zrt_world_find(&world, 2) == NULL);

    memcpy(copy, live, sizeof live);
    zrt_world saved = world;
    zrt_command nan_move = cmd(ZRT_CMD_SET_TRANSFORM, 1, 0);
    nan_move.xf.position[1] = NAN;
    const struct { zrt_command bad; zrt_status want; } cases[] = {
        { nan_move, ZRT_ERR_VALUE },
        { cmd(ZRT_CMD_SPAWN, 1, 5), ZRT_ERR_EXISTS },
        { cmd(ZRT_CMD_DESPAWN, 9, 0), ZRT_ERR_MISSING },
        { cmd(ZRT_CMD_SWAP_ASSET, 1, 0), ZRT_ERR_VALUE },
        { cmd((zrt_cmd_type)99, 1, 0), ZRT_ERR_VALUE },
        { cmd(ZRT_CMD_SPAWN, 0, 1), ZRT_ERR_ARG },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        CHECK(commit_two(&world, cmd(ZRT_CMD_SPAWN, 3, 30), cases[i].bad,
                         &failed) == cases[i].want);
        CHECK(failed == 1);
        CHECK(memcmp(copy, live, sizeof live) == 0);
        CHECK(world.live_count == saved.live_count);
        CHECK(world.revision == saved.revision);
    }

    zrt_command one[1], spawn = cmd(ZRT_CMD_SPAWN, 4, 40);
    zrt_tx tx;
    CHECK(zrt_tx_init(&tx, one, 1) == ZRT_OK);
    CHECK(zrt_tx_push(&tx, &spawn) == ZRT_OK);
    CHECK(zrt_tx_push(&tx, &spawn) == ZRT_ERR_FULL);
    CHECK(zrt_tx_commit(&tx, &world, scratch, &failed) == ZRT_ERR_FULL);
    CHECK(memcmp(copy, live, sizeof live) == 0 && failed == 1);
    CHECK(zrt_tx_commit(&tx, &world, live, &failed) == ZRT_ERR_ARG);
}

static void test_profile(void)
{
    static zrt_profile prof, again;
    uint32_t phases[ZRT_PHASE_COUNT] = { 0 };
    zrt_stats s;
    CHECK(zrt_profile_init(&prof, 0) == ZRT_ERR_ARG);
    CHECK(zrt_profile_init(&prof, 8333) == ZRT_OK);
    CHECK(zrt_profile_init(&again, 8333) == ZRT_OK);
    /* 1..100 ms-scale values in a scrambled order (37 is coprime to 100) */
    for (uint32_t i = 0; i < 100; i++) {
        uint32_t v = (i * 37) % 100 + 1;
        phases[ZRT_PHASE_AI_NAV] = v;
        CHECK(zrt_profile_record(&prof, phases, v * 100) == ZRT_OK);
        CHECK(zrt_profile_record(&again, phases, v * 100) == ZRT_OK);
    }
    CHECK(zrt_profile_stats(&prof, ZRT_SERIES_FRAME, &s) == ZRT_OK);
    CHECK(s.count == 100 && s.p50_us == 5000 && s.p95_us == 9500);
    CHECK(s.p99_us == 9900 && s.max_us == 10000);
    CHECK(s.over_budget == 17 && prof.overruns == 17);
    CHECK(zrt_profile_stats(&prof, ZRT_PHASE_AI_NAV, &s) == ZRT_OK);
    CHECK(s.p50_us == 50 && s.p99_us == 99 && s.max_us == 100);
    CHECK(zrt_digest(&prof) == zrt_digest(&again));
    CHECK(zrt_profile_record(&again, phases, 1) == ZRT_OK);
    CHECK(zrt_digest(&prof) != zrt_digest(&again));
    for (uint32_t i = 0; i < ZRT_PROFILE_WINDOW; i++)
        CHECK(zrt_profile_record(&prof, phases, 5) == ZRT_OK);
    CHECK(zrt_profile_stats(&prof, ZRT_SERIES_FRAME, &s) == ZRT_OK);
    CHECK(s.count == ZRT_PROFILE_WINDOW && s.max_us == 5);
    CHECK(prof.overruns == 17 && prof.frames == 356);
    CHECK(zrt_profile_stats(&prof, ZRT_SERIES_FRAME + 1, &s) == ZRT_ERR_ARG);
    /* lifetime counters saturate instead of wrapping */
    prof.frames = UINT64_MAX;
    prof.overruns = UINT64_MAX;
    CHECK(zrt_profile_record(&prof, phases, prof.budget_us + 1u) == ZRT_OK);
    CHECK(prof.frames == UINT64_MAX && prof.overruns == UINT64_MAX);
}

typedef struct {
    zrt_tx *tx;
    zrt_command next;
    int rc;
    uint64_t now;
} frame_host;

static int enqueue_fn(void *user, const zrt_tick *tick)
{
    frame_host *host = user;
    (void)tick;
    CHECK(zrt_tx_push(host->tx, &host->next) == ZRT_OK);
    return host->rc;
}

static uint64_t fake_clock(void *user)
{
    frame_host *host = user;
    return host->now += 10;
}

static void test_frame(void)
{
    zrt_entity live[2], scratch[2];
    zrt_command store[4];
    zrt_world world;
    zrt_tx tx;
    zrt_pacer pacer;
    zrt_pipeline pipe;
    static zrt_profile prof;
    frame_host host = { .tx = &tx, .next = cmd(ZRT_CMD_SPAWN, 1, 1) };
    CHECK(zrt_world_init(&world, live, 2) == ZRT_OK);
    CHECK(zrt_tx_init(&tx, store, 4) == ZRT_OK);
    CHECK(zrt_pacer_init(&pacer, &cfg60) == ZRT_OK);
    CHECK(zrt_pipeline_init(&pipe) == ZRT_OK);
    CHECK(zrt_pipeline_add(&pipe, ZRT_PHASE_INPUT, 1, enqueue_fn, &host) ==
          ZRT_OK);
    CHECK(zrt_profile_init(&prof, 16667) == ZRT_OK);
    zrt_runtime rt = { .pacer = &pacer, .pipeline = &pipe, .tx = &tx,
                       .world = &world, .scratch = scratch, .profile = &prof,
                       .clock = fake_clock, .clock_user = &host };
    zrt_frame frame;
    CHECK(zrt_runtime_frame(&rt, 0.016, &frame) == ZRT_OK);
    CHECK(world.live_count == 1 && prof.frames == 1);
    CHECK(frame.run.phase_us[ZRT_PHASE_INPUT] == 10);
    /* the same spawn again is rejected at the boundary */
    CHECK(zrt_runtime_frame(&rt, 0.016, &frame) == ZRT_ERR_EXISTS);
    CHECK(frame.tx_status == ZRT_ERR_EXISTS && world.revision == 1);
    host.next = cmd(ZRT_CMD_DESPAWN, 1, 0);
    host.rc = 1;
    CHECK(zrt_runtime_frame(&rt, 0.016, &frame) == ZRT_ERR_SYSTEM);
    CHECK(world.live_count == 1 && tx.count == 0);
    CHECK(zrt_runtime_frame(&rt, 0.016, &frame) == ZRT_ERR_HALTED);
    CHECK(pacer.frame_id == 3);
}

int main(void)
{
    test_pacer();
    test_pipeline();
    test_tx();
    test_profile();
    test_frame();
    CHECK(strcmp(zrt_status_name(ZRT_ERR_VALUE), "bad-value") == 0);
    if (failures) {
        fprintf(stderr, "zruntime: %d check(s) failed\n", failures);
        return 1;
    }
    puts("zruntime: all checks passed");
    return 0;
}
