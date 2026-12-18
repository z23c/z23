/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zplaybench/zplaybench.h"

enum { OW_N = 128, OW_STILL_N = 1000 };

static struct zpb_ow_sample ow_samples[OW_STILL_N];
static uint64_t ow_scratch[OW_STILL_N * 2];

static bool ow_qualify(const struct zpb_ow_sample *samples, size_t count,
                       const struct zpb_ow_targets *targets,
                       struct zpb_ow_report *out)
{
    struct zpb_ow_storage storage = {ow_scratch, count * 2};
    return zplaybench_ow_qualify(samples, count, targets, &storage, out);
}

static void ow_zeroed(const struct zpb_ow_report *report)
{
    struct zpb_ow_report zero = {0};
    assert(memcmp(report, &zero, sizeof zero) == 0);
}

static void ow_reject(const struct zpb_ow_sample *samples, size_t count,
                      const struct zpb_ow_targets *targets, size_t scratch_cap)
{
    struct zpb_ow_report report;
    struct zpb_ow_storage storage = {ow_scratch, scratch_cap};
    memset(&report, 0xa5, sizeof report);
    assert(!zplaybench_ow_qualify(samples, count, targets, &storage, &report));
    ow_zeroed(&report);
}

static void ow_traverse_at(struct zpb_ow_sample *sample, unsigned i, unsigned n)
{
    double t = (double)i / (double)(n - 1);
    *sample = (struct zpb_ow_sample){
        .uncapped_cpu_us = 8000.0 + (i % 5) * 100.0,
        .uncapped_gpu_us = 10000.0 + (i % 7) * 200.0,
        .paced_frame_us = 14000.0 + (i % 4) * 300.0,
        .pos_x_m = 16000.0 * t,
        .pos_y_m = 1.5,
        .pos_z_m = 8000.0 * t,
        .dt_s = 1.0 / 60.0,
        .ram_bytes = UINT64_C(512) << 20,
        .vram_bytes = UINT64_C(256) << 20,
        .authored_instances = UINT64_C(10000000),
        .resident_instances = UINT64_C(250000),
        .visible_instances = UINT64_C(45000)
    };
}

static void ow_fill_traverse(unsigned n)
{
    for (unsigned i = 0; i < n; ++i)
        ow_traverse_at(&ow_samples[i], i, n);
}

static void ow_targets(struct zpb_ow_targets *targets)
{
    assert(zplaybench_ow_targets_1080p60(targets));
    assert(targets->p95_max_us == 16700);
    assert(targets->p99_max_us == 25000);
    assert(targets->max_streaming_stalls == 0);
    assert(targets->max_missing_collision_tiles == 0);
    assert(targets->max_stationary_fraction == 0.25);
    assert(targets->stationary_speed_eps_mps == 0.25);
    assert(targets->min_travel_distance_m == 1000.0);
    assert(targets->world_extent_m == 16000.0);
    assert(targets->require_uncapped_distinct);
}

static void test_ow_traverse(void)
{
    struct zpb_ow_targets targets;
    struct zpb_ow_report report;
    ow_targets(&targets);
    ow_fill_traverse(OW_N);
    assert(ow_qualify(ow_samples, OW_N, &targets, &report));
    assert(report.passed && report.fail_flags == 0);
    assert(report.sample_count == OW_N);
    assert(report.paced_frame.p95_us <= 16700);
    assert(report.paced_frame.p99_us <= 25000);
    assert(report.uncapped_frame.p95_us <= 16700);
    assert(report.uncapped_frame.p99_us <= 25000);
    assert(report.paced_frame.p95_us > report.uncapped_frame.p95_us);
    assert(report.streaming_stalls == 0);
    assert(report.missing_collision_tiles == 0);
    assert(report.stationary_ticks == 1);
    assert(report.stationary_fraction <= 0.25);
    assert(report.total_travel_m > 17000.0);
    assert(report.total_travel_m < 19000.0);
    assert(report.span_x_m == 16000.0);
    assert(report.span_z_m == 8000.0);
    assert(report.peak_authored_instances == UINT64_C(10000000));
    assert(report.peak_resident_instances == UINT64_C(250000));
    assert(report.peak_visible_instances == UINT64_C(45000));
    assert(report.digest == UINT64_C(0x214c58b8baec09f9));
    printf("zplaybench openworld=%016" PRIx64 "\n", report.digest);
}

static void ow_still_at(struct zpb_ow_sample *sample, unsigned i)
{
    *sample = (struct zpb_ow_sample){
        .uncapped_cpu_us = 9000.0,
        .uncapped_gpu_us = 9000.0,
        .paced_frame_us = 16600.0,
        .dt_s = 1.0 / 60.0,
        .ram_bytes = 4096,
        .vram_bytes = 4096,
        .authored_instances = UINT64_C(100000),
        .resident_instances = UINT64_C(10000),
        .visible_instances = UINT64_C(1000)
    };
    if (i < 897)
        sample->pos_x_m = 0.001 * (double)i;
    else
        sample->pos_x_m = 0.001 * 896.0 + 5.0 * (double)(i - 896);
}

static void test_ow_stationary(void)
{
    struct zpb_ow_targets targets;
    struct zpb_ow_report report;
    ow_targets(&targets);
    targets.min_travel_distance_m = 0.0;
    for (unsigned i = 0; i < OW_STILL_N; ++i)
        ow_still_at(&ow_samples[i], i);
    assert(ow_qualify(ow_samples, OW_STILL_N, &targets, &report));
    assert(!report.passed);
    assert(report.fail_flags == ZPB_OW_FAIL_STATIONARY);
    assert(report.stationary_ticks == 897);
    assert(report.stationary_fraction > 0.25);
    assert(report.paced_frame.min_us == 16600);
    assert(report.paced_frame.max_us == 16600);
    assert(report.paced_frame.p95_us == 16600);
    assert(report.paced_frame.p99_us == 16600);
}

static void ow_expect_flags(uint32_t flags)
{
    struct zpb_ow_targets targets;
    struct zpb_ow_report report;
    ow_targets(&targets);
    assert(ow_qualify(ow_samples, OW_N, &targets, &report));
    assert(!report.passed);
    assert(report.fail_flags == flags);
}

static void test_ow_p99(void)
{
    ow_fill_traverse(OW_N);
    ow_samples[OW_N - 2].paced_frame_us = 30000.0;
    ow_samples[OW_N - 1].paced_frame_us = 30000.0;
    ow_expect_flags(ZPB_OW_FAIL_P99);
}

static void test_ow_missing(void)
{
    ow_fill_traverse(OW_N);
    ow_samples[10].missing_collision_tiles = 4;
    ow_expect_flags(ZPB_OW_FAIL_MISSING_COLLISION);
}

static void test_ow_stalls(void)
{
    ow_fill_traverse(OW_N);
    ow_samples[4].streaming_stalls = 2;
    ow_expect_flags(ZPB_OW_FAIL_STALLS);
}

static void test_ow_ram(void)
{
    ow_fill_traverse(OW_N);
    ow_samples[1].ram_bytes = (UINT64_C(16) << 30) + 1;
    ow_expect_flags(ZPB_OW_FAIL_RAM);
}

static void test_ow_vram(void)
{
    ow_fill_traverse(OW_N);
    ow_samples[1].vram_bytes = (UINT64_C(8) << 30) + 1;
    ow_expect_flags(ZPB_OW_FAIL_VRAM);
}

static void test_ow_timestep(void)
{
    ow_fill_traverse(OW_N);
    ow_samples[3].dt_s = 0.25;
    ow_expect_flags(ZPB_OW_FAIL_TIMESTEP);
}

static void test_ow_uncapped(void)
{
    struct zpb_ow_targets targets;
    struct zpb_ow_report report;
    ow_fill_traverse(OW_N);
    for (unsigned i = 0; i < OW_N; ++i) {
        ow_samples[i].paced_frame_us = 16600.0;
        ow_samples[i].uncapped_cpu_us = 40000.0;
        ow_samples[i].uncapped_gpu_us = 2000.0;
    }
    ow_expect_flags(ZPB_OW_FAIL_P95 | ZPB_OW_FAIL_P99);
    ow_targets(&targets);
    targets.require_uncapped_distinct = false;
    assert(ow_qualify(ow_samples, OW_N, &targets, &report));
    assert(report.passed && report.fail_flags == 0);
    assert(report.paced_frame.max_us == 16600);
    assert(report.uncapped_frame.p99_us == 40000);
}

static void ow_scale_at(struct zpb_ow_sample *sample, unsigned i, unsigned n,
                        uint64_t authored, uint64_t resident, uint64_t visible)
{
    double t = (double)i / (double)(n - 1);
    *sample = (struct zpb_ow_sample){
        .uncapped_cpu_us = 9000.0,
        .uncapped_gpu_us = 9000.0,
        .paced_frame_us = 15000.0,
        .pos_x_m = 1500.0 * t,
        .dt_s = 1.0 / 60.0,
        .ram_bytes = 4096,
        .vram_bytes = 4096,
        .authored_instances = authored,
        .resident_instances = resident,
        .visible_instances = visible
    };
}

static void test_ow_scales(void)
{
    enum { N = 16 };
    struct zpb_ow_targets targets;
    struct zpb_ow_report report;
    ow_targets(&targets);
    for (unsigned i = 0; i < N; ++i) {
        uint64_t authored = UINT64_C(10000000);
        uint64_t resident = UINT64_C(900000);
        uint64_t visible = UINT64_C(50000);
        if (i == 0) {
            authored = UINT64_C(100000);
            resident = UINT64_C(80000);
            visible = UINT64_C(20000);
        } else if (i == 1) {
            authored = UINT64_C(1000000);
            resident = UINT64_C(500000);
            visible = UINT64_C(100000);
        } else if (i == 2) {
            authored = UINT64_C(10000000);
            resident = UINT64_C(1000000);
            visible = UINT64_C(100000);
        }
        ow_scale_at(&ow_samples[i], i, N, authored, resident, visible);
    }
    assert(ow_qualify(ow_samples, N, &targets, &report));
    assert(report.passed && report.fail_flags == 0);
    assert(report.peak_authored_instances == UINT64_C(10000000));
    assert(report.peak_resident_instances == UINT64_C(1000000));
    assert(report.peak_visible_instances == UINT64_C(100000));
    assert(report.total_travel_m > 1000.0);
}

static void test_ow_reject_instances(void)
{
    struct zpb_ow_targets targets;
    struct zpb_ow_sample sample;
    ow_targets(&targets);
    ow_scale_at(&sample, 0, 2, UINT64_C(100000), UINT64_C(100000),
                UINT64_C(100001));
    ow_reject(&sample, 1, &targets, 2);
    ow_scale_at(&sample, 0, 2, UINT64_C(1000000), UINT64_C(1000001),
                UINT64_C(1));
    ow_reject(&sample, 1, &targets, 2);
    ow_scale_at(&sample, 0, 2, UINT64_C(10000000), UINT64_C(10), UINT64_C(11));
    ow_reject(&sample, 1, &targets, 2);
}

static void test_ow_reject_numbers(void)
{
    struct zpb_ow_targets targets;
    struct zpb_ow_sample sample;
    ow_targets(&targets);
    ow_traverse_at(&sample, 0, 2);
    sample.uncapped_cpu_us = NAN;
    ow_reject(&sample, 1, &targets, 2);
    ow_traverse_at(&sample, 0, 2);
    sample.uncapped_gpu_us = INFINITY;
    ow_reject(&sample, 1, &targets, 2);
    ow_traverse_at(&sample, 0, 2);
    sample.paced_frame_us = -1.0;
    ow_reject(&sample, 1, &targets, 2);
    ow_traverse_at(&sample, 0, 2);
    sample.dt_s = -0.01;
    ow_reject(&sample, 1, &targets, 2);
    ow_traverse_at(&sample, 0, 2);
    sample.pos_z_m = NAN;
    ow_reject(&sample, 1, &targets, 2);
    ow_traverse_at(&sample, 0, 2);
    ow_reject(NULL, 1, &targets, 2);
    ow_reject(&sample, 0, &targets, 2);
    ow_reject(&sample, 1, NULL, 2);
    ow_reject(&sample, 1, &targets, 1);
    assert(!zplaybench_ow_targets_1080p60(NULL));
    assert(!zplaybench_ow_qualify(&sample, 1, &targets,
                                  &(struct zpb_ow_storage){ow_scratch, 2},
                                  NULL));
}

static void test_ow_travel_and_alias(void)
{
    ow_fill_traverse(OW_N);
    for (unsigned i = 0; i < OW_N; ++i) {
        ow_samples[i].pos_x_m = 2.0 * (double)i;
        ow_samples[i].pos_z_m = 0.0;
    }
    ow_expect_flags(ZPB_OW_FAIL_TRAVEL);
    ow_fill_traverse(OW_N);
    ow_samples[OW_N - 1].pos_x_m = 16001.0;
    ow_expect_flags(ZPB_OW_FAIL_TRAVEL);
    struct zpb_ow_report report;
    struct zpb_ow_targets *aliased = (struct zpb_ow_targets *)(void *)ow_scratch;
    ow_targets(aliased);
    memset(&report, 0xa5, sizeof report);
    assert(!zplaybench_ow_qualify(ow_samples, 1, aliased,
                                  &(struct zpb_ow_storage){ow_scratch, OW_STILL_N * 2},
                                  &report));
    ow_zeroed(&report);
}

static void test_ow_faults(void)
{
    test_ow_p99();
    test_ow_missing();
    test_ow_stalls();
    test_ow_ram();
    test_ow_vram();
    test_ow_timestep();
    test_ow_uncapped();
    test_ow_scales();
    test_ow_travel_and_alias();
    test_ow_reject_instances();
    test_ow_reject_numbers();
}

static void test_ow_replay(void)
{
    struct zpb_ow_targets targets;
    struct zpb_ow_report first, second;
    ow_targets(&targets);
    ow_fill_traverse(OW_N);
    assert(ow_qualify(ow_samples, OW_N, &targets, &first));
    assert(ow_qualify(ow_samples, OW_N, &targets, &second));
    assert(first.digest == UINT64_C(0x214c58b8baec09f9));
    assert(first.digest == second.digest);
    ow_samples[3].pos_y_m += 1.0;
    assert(ow_qualify(ow_samples, OW_N, &targets, &second));
    assert(second.digest != first.digest);
    ow_fill_traverse(OW_N);
    ow_samples[4].paced_frame_us += 1.0;
    assert(ow_qualify(ow_samples, OW_N, &targets, &second));
    assert(second.digest != first.digest);
    ow_fill_traverse(OW_N);
    ow_samples[5].visible_instances += 1;
    assert(ow_qualify(ow_samples, OW_N, &targets, &second));
    assert(second.digest != first.digest);
    ow_fill_traverse(OW_N);
    ow_samples[6].dt_s = 1.0 / 59.0;
    assert(ow_qualify(ow_samples, OW_N, &targets, &second));
    assert(second.digest != first.digest);
    ow_fill_traverse(OW_N);
    ow_samples[8].streaming_stalls = 1;
    assert(ow_qualify(ow_samples, OW_N, &targets, &second));
    assert(second.digest != first.digest);
}
