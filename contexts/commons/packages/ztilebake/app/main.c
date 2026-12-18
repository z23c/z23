/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztilebake/ztilebake.h"

#include <stdio.h>

enum { TARGETS = 3, UNITS = 6, STAGED = 18, OUTPUT = 9 };

static ztb_unit units[UNITS];
static double staged_rgb[STAGED * 3];
static uint64_t staged_counts[STAGED];
static uint8_t admitted[UNITS], dirty[TARGETS];
static double sums[OUTPUT * 3], means[OUTPUT * 3];
static uint64_t output_counts[OUTPUT];

static int deliver(ztb_bake *bake, const ztb_unit *unit)
{
    double rgb[12];
    uint64_t counts[4];
    for (size_t e = 0; e < unit->element_count; ++e) {
        counts[e] = unit->key.sample_count;
        for (unsigned c = 0; c < 3; ++c)
            rgb[e * 3 + c] = (double)unit->key.sample_count * (c + 1) * 0.125;
    }
    ztb_result result = {.key = unit->key, .element_count = unit->element_count,
                         .rgb_sum = rgb, .sample_counts = counts};
    return ztb_admit(bake, &result) == ZTB_OK;
}

int main(void)
{
    ztb_job job = {.world_root_hash = 11, .light_config_hash = 22,
                   .integrator_version = 3, .tiles_x = 2, .tiles_y = 1,
                   .tile_width = 2, .tile_height = 2, .probe_count = 1,
                   .total_samples = 8, .samples_per_chunk = 4};
    size_t count, elements;
    if (ztb_plan(&job, units, UNITS, &count, &elements) != ZTB_OK) return 1;
    ztb_storage storage = {staged_rgb, STAGED * 3, staged_counts, STAGED,
                           admitted, UNITS, dirty, TARGETS};
    ztb_bake bake;
    if (ztb_init(&bake, &job, units, count, &storage) != ZTB_OK) return 1;
    for (size_t i = count; i-- > 0;)
        if (!deliver(&bake, &units[i])) return 1;
    ztb_output output = {sums, OUTPUT * 3, means, OUTPUT * 3,
                         output_counts, OUTPUT};
    uint64_t digest;
    if (ztb_digest(&bake, &output, &digest) != ZTB_OK) return 1;
    printf("units=%zu samples=%llu mean0=%.3f digest=%016llx\n", count,
           (unsigned long long)output_counts[0], means[0],
           (unsigned long long)digest);
    const ztb_aabb bounds[TARGETS] = {
        {{0, 0, 0}, {1, 1, 1}}, {{2, 0, 0}, {3, 1, 1}},
        {{4, 0, 0}, {4, 0, 0}}
    };
    const ztb_aabb changed = {{0.25, 0, 0}, {0.75, 1, 1}};
    size_t dirty_count;
    if (ztb_invalidate(&bake, bounds, TARGETS, &changed, NULL, 0.25, 1,
                       &dirty_count) != ZTB_OK)
        return 1;
    printf("change: dirty=%zu config=%llu\n", dirty_count,
           (unsigned long long)bake.job.light_config_hash);
    return 0;
}
