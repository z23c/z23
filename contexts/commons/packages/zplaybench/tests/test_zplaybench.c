/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zplaybench/zplaybench.h"
#include "test_ow.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { TICKS = 20 };
enum adjustment {
    SAME, WITHIN, P95_BAD, VRAM_BAD, HITCH_BAD, DIGEST_BAD, STALL_BAD, RAM_WARN
};

struct world { uint64_t state; };
struct fixture {
    struct zpb_tick ticks[TICKS];
    struct zpb_frame frames[TICKS];
    uint64_t scratch[2 * TICKS];
    struct zpb_scenario scenario;
    struct zpb_profile profile;
    struct zpb_storage storage;
    struct world world;
    struct zpb_run run;
};

static bool step(void *context, uint32_t tick, int32_t command, uint64_t *state)
{
    struct world *world = context;
    world->state = world->state * UINT64_C(1099511628211) +
                   (uint32_t)command + tick + 1;
    *state = world->state;
    return true;
}

static bool fail_step(void *context, uint32_t tick, int32_t command, uint64_t *state)
{
    (void)context; (void)tick; (void)command; (void)state;
    return false;
}

static struct zpb_gates gates(void)
{
    return (struct zpb_gates){
        .p95_budget_us = 16670, .max_vram_bytes = UINT64_C(2097152),
        .p95_tolerance_us = 500, .vram_tolerance_bytes = 1024,
        .ram_tolerance_bytes = 2048, .hitch_tolerance = 0
    };
}

static void prepare(struct fixture *f, enum adjustment adjustment)
{
    memset(f, 0, sizeof *f);
    assert(zplaybench_profile_hz(&f->profile, "profile_60", 60));
    for (unsigned i = 0; i < TICKS; ++i) {
        f->ticks[i] = (struct zpb_tick){
            .cpu_us = 8000 + i % 4 * 100, .gpu_us = 7900 + i % 3 * 50,
            .vram_bytes = UINT64_C(1048576) + i * 100,
            .ram_bytes = UINT64_C(2097152), .physics_substeps = 2,
            .command = (int32_t)(i % 7) - 3
        };
    }
    switch (adjustment) {
    case WITHIN:
        for (unsigned i = 0; i < TICKS; ++i) {
            f->ticks[i].cpu_us += 100;
            f->ticks[i].vram_bytes += 512;
            f->ticks[i].ram_bytes += 1024;
        }
        break;
    case P95_BAD:
        for (unsigned i = 0; i < TICKS; ++i)
            f->ticks[i].cpu_us = f->ticks[i].gpu_us = 18000;
        break;
    case VRAM_BAD: f->ticks[3].vram_bytes = UINT64_C(3145728); break;
    case HITCH_BAD: f->ticks[0].cpu_us = f->ticks[0].gpu_us = 30000; break;
    case DIGEST_BAD: ++f->ticks[4].command; break;
    case STALL_BAD: f->ticks[8].streaming_stalls = 2; break;
    case RAM_WARN: f->ticks[8].ram_bytes += 8192; break;
    case SAME: break;
    }
    f->scenario = (struct zpb_scenario){"walk", f->ticks, TICKS};
    f->storage = (struct zpb_storage){f->frames, TICKS, f->scratch, 2 * TICKS};
    assert(zplaybench_run(&f->scenario, &f->profile, &f->storage,
                          &f->world, step, &f->run));
}

static bool has_reason(const struct zpb_verdict *v, enum zpb_reason_code code,
                       enum zpb_verdict_level level)
{
    for (size_t i = 0; i < v->reason_count; ++i)
        if (v->reasons[i].code == code && v->reasons[i].level == level)
            return true;
    return false;
}

static void test_stats_small(void)
{
    uint64_t values[2] = {7}, scratch[2];
    struct zpb_stats s;
    assert(zplaybench_stats(values, 1, 10, scratch, 1, &s));
    assert(s.count == 1 && s.min_us == 7 && s.mean_us == 7);
    assert(s.p50_us == 7 && s.p95_us == 7 && s.p99_us == 7 && s.max_us == 7);
    assert(s.jitter_stddev_us == 0 && s.jitter_stddev_milli_us == 0);
    values[0] = 2; values[1] = 1;
    assert(zplaybench_stats(values, 2, 1, scratch, 2, &s));
    assert(scratch[0] == 1 && scratch[1] == 2);
    assert(s.p50_us == 1 && s.p95_us == 2 && s.p99_us == 2);
    assert(s.mean_us == 1 && s.mean_remainder == 1 && s.hitches == 1);
    assert(s.jitter_variance_us2 == 0 && s.jitter_variance_remainder == 1);
    assert(s.jitter_stddev_us == 0 && s.jitter_stddev_milli_us == 500);
}

static void test_stats_100(void)
{
    uint64_t values[100], scratch[100];
    struct zpb_stats s;
    for (unsigned i = 0; i < 100; ++i) values[i] = 100 - i;
    assert(zplaybench_stats(values, 100, 49, scratch, 100, &s));
    assert(s.min_us == 1 && s.p50_us == 50 && s.p95_us == 95);
    assert(s.p99_us == 99 && s.max_us == 100 && s.hitches == 27);
    assert(s.mean_us == 50 && s.mean_remainder == 50);
    assert(s.jitter_variance_us2 == 833 && s.jitter_variance_remainder == 2500);
    assert(s.jitter_stddev_us == 28 && s.jitter_stddev_milli_us == 28866);
}

static void test_stats_1000(void)
{
    uint64_t values[1000], scratch[1000];
    struct zpb_stats s;
    for (unsigned i = 0; i < 1000; ++i) values[i] = (i * 7919) % 1000 + 1;
    assert(zplaybench_stats(values, 1000, 500, scratch, 1000, &s));
    assert(s.min_us == 1 && s.p50_us == 500 && s.p95_us == 950);
    assert(s.p99_us == 990 && s.max_us == 1000 && s.hitches == 250);
    assert(s.mean_us == 500 && s.mean_remainder == 500);
    assert(s.jitter_variance_us2 == 83333);
    assert(s.jitter_variance_remainder == 250000);
    assert(s.jitter_stddev_us == 288 && s.jitter_stddev_milli_us == 288674);
    for (unsigned i = 0; i < 1000; ++i) assert(scratch[i] == i + 1);
}

static void test_ranks(void)
{
    assert(zplaybench_rank_index(0, 99) == 0);
    assert(zplaybench_rank_index(2, 50) == 0);
    assert(zplaybench_rank_index(100, 95) == 94);
    assert(zplaybench_rank_index(1000, 99) == 989);
    assert(zplaybench_rank_index(50000000u, 99) == 49499999u);
}

static void compare_case(const struct fixture *baseline, enum adjustment adjustment,
                         enum zpb_verdict_level level, enum zpb_reason_code code)
{
    struct fixture candidate;
    struct zpb_verdict verdict;
    prepare(&candidate, adjustment);
    struct zpb_gates gate = gates();
    assert(zplaybench_compare(&baseline->run, &candidate.run, &gate, &verdict));
    assert(verdict.level == level && has_reason(&verdict, code, level));
    assert(verdict.digest != 0);
}

static void test_comparator(void)
{
    struct fixture baseline, candidate;
    struct zpb_verdict verdict;
    struct zpb_gates gate = gates();
    prepare(&baseline, SAME);
    prepare(&candidate, WITHIN);
    assert(zplaybench_compare(&baseline.run, &candidate.run, &gate, &verdict));
    assert(verdict.level == ZPB_PASS && verdict.reason_count == 0);
    assert(!strcmp(zplaybench_verdict_name(verdict.level), "PASS"));
    compare_case(&baseline, P95_BAD, ZPB_FAIL, ZPB_REASON_P95_BUDGET);
    compare_case(&baseline, P95_BAD, ZPB_FAIL, ZPB_REASON_P95_REGRESSION);
    compare_case(&baseline, VRAM_BAD, ZPB_FAIL, ZPB_REASON_VRAM_CEILING);
    compare_case(&baseline, VRAM_BAD, ZPB_FAIL, ZPB_REASON_VRAM_REGRESSION);
    compare_case(&baseline, HITCH_BAD, ZPB_FAIL, ZPB_REASON_HITCH_REGRESSION);
    prepare(&candidate, HITCH_BAD);
    assert(zplaybench_compare(&baseline.run, &candidate.run, &gate, &verdict));
    assert(verdict.reason_count == 1 && candidate.run.frame.p95_us ==
           baseline.run.frame.p95_us);
    candidate.profile.budget_us = 25000;
    candidate.world.state = 0;
    assert(zplaybench_run(&candidate.scenario, &candidate.profile, &candidate.storage,
                          &candidate.world, step, &candidate.run));
    assert(candidate.run.frame.hitches == 0);
    assert(zplaybench_compare(&baseline.run, &candidate.run, &gate, &verdict));
    assert(verdict.level == ZPB_FAIL && verdict.reason_count == 1);
    assert(has_reason(&verdict, ZPB_REASON_PROFILE_MISMATCH, ZPB_FAIL));
    compare_case(&baseline, DIGEST_BAD, ZPB_FAIL, ZPB_REASON_STATE_DIGEST);
    compare_case(&baseline, STALL_BAD, ZPB_FAIL, ZPB_REASON_STREAMING_STALLS);
    compare_case(&baseline, RAM_WARN, ZPB_WARN, ZPB_REASON_RAM_REGRESSION);
    prepare(&candidate, WITHIN);
    gate.p95_budget_us = gate.max_vram_bytes = UINT64_MAX;
    gate.p95_tolerance_us = gate.vram_tolerance_bytes = UINT64_MAX;
    gate.ram_tolerance_bytes = gate.hitch_tolerance = UINT64_MAX;
    assert(zplaybench_compare(&baseline.run, &candidate.run, &gate, &verdict));
    assert(verdict.level == ZPB_PASS && verdict.reason_count == 0);
}

static void test_stat_arg_guards(void)
{
    uint64_t values[3] = {1, 2, 3}, scratch[3];
    struct zpb_stats s;
    assert(!zplaybench_stats(NULL, 1, 1, scratch, 3, &s));
    assert(!zplaybench_stats(values, 0, 1, scratch, 3, &s));
    assert(!zplaybench_stats(values, 3, 1, NULL, 3, &s));
    assert(!zplaybench_stats(values, 3, 1, scratch, 2, &s));
    assert(!zplaybench_stats(values, 3, 1, scratch, 3, NULL));
    assert(zplaybench_stats(values, 3, 2, scratch, 3, &s));
    assert(!zplaybench_stats(values, 3, 2, values, 3, &s));
    union { struct zpb_stats out; uint64_t input[64]; } alias = {{0}};
    alias.input[0] = 1; alias.input[1] = 2;
    assert(!zplaybench_stats(alias.input, 2, 2, scratch, 2, &alias.out));
}

static void test_stat_overflow(void)
{
    uint64_t values[2] = {UINT64_MAX}, scratch[2];
    struct zpb_stats s, before;
    assert(zplaybench_stats(values, 1, 1, scratch, 1, &s));
    assert(s.mean_us == UINT64_MAX && s.jitter_stddev_milli_us == 0);
    values[0] = UINT64_MAX; values[1] = 1;
    memset(&s, 0xa5, sizeof s); before = s;
    assert(!zplaybench_stats(values, 2, 1, scratch, 2, &s));
    assert(!memcmp(&s, &before, sizeof s));
    values[0] = 0; values[1] = UINT64_MAX;
    assert(!zplaybench_stats(values, 2, 1, scratch, 2, &s));
    values[1] = UINT32_MAX;
    assert(zplaybench_stats(values, 2, 1, scratch, 2, &s));
    assert(s.jitter_variance_us2 == UINT64_C(4611686016279904256));
    assert(s.jitter_variance_remainder == 1);
    assert(s.jitter_stddev_us == 2147483647);
    assert(s.jitter_stddev_milli_us == UINT64_C(2147483647500));
}

static void test_duration_guards(void)
{
    uint64_t converted = 9;
    assert(!zplaybench_duration_us(NAN, &converted));
    assert(!zplaybench_duration_us(INFINITY, &converted));
    assert(!zplaybench_duration_us(-1, &converted));
    assert(!zplaybench_duration_us(0x1p64, &converted));
    assert(!zplaybench_duration_us(1, NULL));
    assert(zplaybench_duration_us(16670.99, &converted) && converted == 16670);
    assert(zplaybench_duration_us(-0.0, &converted) && converted == 0);
}

static void test_run_null_guards(void)
{
    struct fixture f;
    struct zpb_run out;
    struct world world = {0};
    prepare(&f, SAME);
    assert(!zplaybench_run(NULL, &f.profile, &f.storage, &world, step, &out));
    assert(!zplaybench_run(&f.scenario, NULL, &f.storage, &world, step, &out));
    assert(!zplaybench_run(&f.scenario, &f.profile, NULL, &world, step, &out));
    assert(!zplaybench_run(&f.scenario, &f.profile, &f.storage, &world, NULL, &out));
    assert(!zplaybench_run(&f.scenario, &f.profile, &f.storage, &world, step, NULL));
    assert(!zplaybench_run(&f.scenario, &f.profile, &f.storage, &world, fail_step, &out));
}

static void test_run_input_guards(void)
{
    struct fixture f;
    struct zpb_run out;
    struct world world = {0};
    prepare(&f, SAME);
    struct zpb_scenario scenario = f.scenario;
    scenario.tick_count = 0;
    assert(!zplaybench_run(&scenario, &f.profile, &f.storage, &world, step, &out));
    struct zpb_storage storage = f.storage;
    storage.frame_capacity = TICKS - 1;
    assert(!zplaybench_run(&f.scenario, &f.profile, &storage, &world, step, &out));
    storage = f.storage; storage.scratch_capacity = 2 * TICKS - 1;
    assert(!zplaybench_run(&f.scenario, &f.profile, &storage, &world, step, &out));
    f.ticks[0].cpu_us = NAN;
    assert(!zplaybench_run(&f.scenario, &f.profile, &f.storage, &world, step, &out));
    f.ticks[0].cpu_us = -2;
    assert(!zplaybench_run(&f.scenario, &f.profile, &f.storage, &world, step, &out));
}

#include "test_alias.h"

static void test_alias_guards(void)
{
    struct fixture f;
    struct zpb_run out;
    struct world world = {0};
    prepare(&f, SAME);
    union { struct zpb_run out; struct zpb_frame frames[TICKS]; } alias;
    struct zpb_storage storage = f.storage;
    storage.frames = alias.frames;
    assert(!zplaybench_run(&f.scenario, &f.profile, &storage, &world, step, &alias.out));
    union { struct zpb_frame frames[TICKS]; uint64_t scratch[2 * TICKS]; } both;
    storage = (struct zpb_storage){both.frames, TICKS, both.scratch, 2 * TICKS};
    assert(!zplaybench_run(&f.scenario, &f.profile, &storage, &world, step, &out));
    assert(!zplaybench_compare(NULL, &f.run, &(struct zpb_gates){0},
                               &(struct zpb_verdict){0}));
    union { struct zpb_run run; struct zpb_verdict verdict; } compare_alias;
    compare_alias.run = f.run;
    struct zpb_gates gate = gates();
    assert(!zplaybench_compare(&compare_alias.run, &f.run, &gate,
                               &compare_alias.verdict));
}

static void test_profiles(void)
{
    struct zpb_profile profile;
    assert(!zplaybench_profile_hz(NULL, "profile", 60));
    assert(!zplaybench_profile_hz(&profile, NULL, 60));
    assert(!zplaybench_profile_hz(&profile, "profile", 0));
    assert(!zplaybench_profile_hz(&profile, "a name that is far too long", 60));
    assert(zplaybench_profile_hz(&profile, "profile_60", 60));
    assert(profile.budget_us == 16670);
    assert(zplaybench_profile_hz(&profile, "profile_120", 120));
    assert(profile.budget_us == 8330);
}

static void test_digest(void)
{
    struct fixture a, b;
    prepare(&a, SAME); prepare(&b, SAME);
    assert(a.run.report_digest && a.run.report_digest == b.run.report_digest);
    assert(a.run.state_digest == b.run.state_digest);
    assert(zplaybench_report_digest(&a.run) == a.run.report_digest);
    struct zpb_run copy = a.run; ++copy.frame_capacity;
    assert(zplaybench_report_digest(&copy) == a.run.report_digest);
    prepare(&b, WITHIN);
    assert(a.run.state_digest == b.run.state_digest);
    assert(a.run.report_digest != b.run.report_digest);
    prepare(&b, DIGEST_BAD);
    assert(a.run.state_digest != b.run.state_digest);
    assert(!zplaybench_report_digest(NULL));
    copy = a.run; copy.frames = NULL;
    assert(!zplaybench_report_digest(&copy));
    printf("zplaybench report=%016" PRIx64 "\n", a.run.report_digest);
}

int main(void)
{
    test_stats_small(); test_stats_100(); test_stats_1000(); test_ranks();
    test_comparator(); test_stat_arg_guards(); test_stat_overflow();
    test_duration_guards(); test_run_null_guards(); test_run_input_guards();
    test_run_input_aliases();
    test_alias_guards(); test_profiles(); test_digest();
    test_ow_traverse();
    test_ow_stationary();
    test_ow_faults();
    test_ow_replay();
    return 0;
}
