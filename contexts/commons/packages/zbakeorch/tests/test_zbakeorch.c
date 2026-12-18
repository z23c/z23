/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zbakeorch/zbakeorch.h"

#define WORLD UINT64_C(0x0123456789abcdef)
#define CONFIG UINT64_C(0xfedcba9876543210)
#define VERSION 7u

static struct zbakeorch_work_unit make_unit(uint64_t start, uint64_t count)
{
    struct zbakeorch_work_unit unit = {
        {WORLD, CONFIG, VERSION, ZBAKEORCH_LIGHTMAP_TILE, 2u, 4u, start, count},
        8u, 8u
    };
    return unit;
}

static struct zbakeorch_shard make_shard(uint64_t start, uint64_t count,
                                         const double *values)
{
    struct zbakeorch_shard shard = {make_unit(start, count), values + 3u * start};
    return shard;
}

static void fill_values(double *values, uint64_t count)
{
    static const double scale[] = {1e16, 1.0, 0.125, 1e-8, 1e12, 3.5};
    for (uint64_t i = 0u; i < count; ++i)
        for (size_t c = 0u; c < 3u; ++c)
            values[i * 3u + c] = scale[(i + c) % 6u] * (double)(c + 1u);
}

static void test_partition(void)
{
    struct zbakeorch_lightmap_cfg cfg = {
        {WORLD, CONFIG, VERSION}, 5u, 3u, 2u, 2u, 10u, 4u
    };
    struct zbakeorch_work_unit units[18], again[18];
    size_t count = 99u;
    assert(zbakeorch_lightmap_unit_count(&cfg) == 18u);
    assert(zbakeorch_partition_lightmap(&cfg, units, 18u, &count));
    assert(count == 18u && units[0].key.tile_x == 0u);
    assert(units[0].key.sample_start == 0u && units[0].key.sample_count == 4u);
    assert(units[1].key.sample_start == 4u && units[2].key.sample_count == 2u);
    assert(units[3].key.tile_x == 2u && units[6].key.tile_x == 4u);
    assert(units[6].texel_width == 1u && units[9].key.tile_y == 2u);
    assert(units[9].texel_height == 1u);
    size_t again_count = 0u;
    assert(zbakeorch_partition_lightmap(&cfg, again, 18u, &again_count));
    assert(again_count == count && memcmp(units, again, sizeof units) == 0);

    struct zbakeorch_probe_cfg probes = {{WORLD, CONFIG, VERSION}, 2u, 5u, 2u};
    struct zbakeorch_work_unit probe_units[6];
    assert(zbakeorch_probe_unit_count(&probes) == 6u);
    assert(zbakeorch_partition_probes(&probes, probe_units, 6u, &count));
    assert(count == 6u && probe_units[3].key.tile_x == 1u);
    assert(probe_units[3].key.tile_y == 0u);
    assert(probe_units[2].key.sample_start == 4u);
    assert(probe_units[2].key.sample_count == 1u);

    count = 77u;
    assert(!zbakeorch_partition_lightmap(&cfg, units, 17u, &count));
    assert(count == 77u);
    assert(!zbakeorch_partition_lightmap(&cfg, units, 18u,
                                         (size_t *)&units[0]));
    assert(!zbakeorch_partition_lightmap(NULL, units, 18u, &count));
    assert(!zbakeorch_partition_lightmap(&cfg, NULL, 18u, &count));
    assert(!zbakeorch_partition_lightmap(&cfg, units, 18u, NULL));
    assert(!zbakeorch_partition_probes(NULL, units, 18u, &count));
    cfg.tile_width = 0u;
    assert(zbakeorch_lightmap_unit_count(&cfg) == 0u);
    cfg.tile_width = 2u;
    cfg.samples_per_unit = 0u;
    assert(zbakeorch_lightmap_unit_count(&cfg) == 0u);
    cfg = (struct zbakeorch_lightmap_cfg){
        {WORLD, CONFIG, VERSION}, UINT32_MAX, UINT32_MAX, 1u, 1u,
        UINT64_MAX, 1u
    };
    assert(zbakeorch_lightmap_unit_count(&cfg) == 0u);
    probes.probe_count = UINT32_MAX;
    probes.total_samples = UINT64_MAX;
    probes.samples_per_unit = 1u;
    assert(zbakeorch_probe_unit_count(&probes) == 0u);
}

static void test_admission(void)
{
    struct zbakeorch_work_unit storage[6];
    struct zbakeorch_scope scope = {WORLD, CONFIG, VERSION};
    struct zbakeorch_admission admission;
    assert(zbakeorch_admission_init(&admission, storage, 6u, &scope));
    struct zbakeorch_work_unit unit = make_unit(0u, 4u);
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_OK);
    unit = make_unit(4u, 4u);
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_OK);
    unit = make_unit(4u, 4u);
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_DUPLICATE);
    unit = make_unit(2u, 2u);
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_OVERLAP);
    unit = make_unit(6u, 4u);
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_OVERLAP);
    unit = make_unit(8u, 2u);
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_OK);
    unit = make_unit(0u, 4u);
    unit.key.tile_x = 3u;
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_OK);
    assert(admission.count == 4u);

    unit.key.world_root_hash++;
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_WORLD_MISMATCH);
    unit.key.world_root_hash--;
    unit.key.lighting_cfg_hash++;
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_CONFIG_MISMATCH);
    unit.key.lighting_cfg_hash--;
    unit.key.integrator_version++;
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_INTEGRATOR_MISMATCH);
    assert(admission.count == 4u);
    unit = make_unit(UINT64_MAX, 2u);
    assert(zbakeorch_admit(&admission, &unit) == ZBAKEORCH_ADMIT_INVALID);
    assert(zbakeorch_admit(&admission, NULL) == ZBAKEORCH_ADMIT_INVALID);
    assert(zbakeorch_admit(NULL, &unit) == ZBAKEORCH_ADMIT_INVALID);

    struct zbakeorch_admission one;
    assert(zbakeorch_admission_init(&one, storage, 1u, &scope));
    unit = make_unit(0u, 1u);
    assert(zbakeorch_admit(&one, &unit) == ZBAKEORCH_ADMIT_OK);
    unit = make_unit(1u, 1u);
    assert(zbakeorch_admit(&one, &unit) == ZBAKEORCH_ADMIT_FULL);
    assert(one.count == 1u);
    assert(!zbakeorch_admission_init(NULL, storage, 1u, &scope));
    assert(!zbakeorch_admission_init(&one, NULL, 1u, &scope));
    assert(!zbakeorch_admission_init(&one, storage, 0u, &scope));
    assert(!zbakeorch_admission_init(&one, storage, 1u, NULL));
    one.count = 2u;
    assert(zbakeorch_admit(&one, &unit) == ZBAKEORCH_ADMIT_INVALID);
}

static void test_merge_equivalence(void)
{
    double values[36];
    fill_values(values, 12u);
    struct zbakeorch_shard whole = make_shard(0u, 12u, values);
    struct zbakeorch_shard tiled[] = {
        make_shard(9u, 3u, values), make_shard(2u, 3u, values),
        make_shard(0u, 2u, values), make_shard(5u, 4u, values)
    };
    struct zbakeorch_shard reordered[4];
    for (size_t i = 0u; i < 4u; ++i)
        reordered[i] = tiled[3u - i];
    struct zbakeorch_merge_result reference, a, b;
    assert(zbakeorch_merge_canonical(&whole, 1u, &reference));
    assert(zbakeorch_merge_canonical(tiled, 4u, &a));
    assert(zbakeorch_merge_canonical(reordered, 4u, &b));
    assert(reference.sample_count == 12u);
    assert(memcmp(&reference, &a, sizeof a) == 0);
    assert(memcmp(&reference, &b, sizeof b) == 0);
    assert(zbakeorch_merge_digest(&reference) == zbakeorch_merge_digest(&a));

    double kahan_values[] = {1e16, 0, 0, 1, 0, 0, 1, 0, 0};
    struct zbakeorch_shard kahan = make_shard(0u, 3u, kahan_values);
    assert(zbakeorch_merge_canonical(&kahan, 1u, &a));
    assert(a.sum[0] == 10000000000000002.0 && a.sum[1] == 0.0);

    union alias_storage {
        double values[9];
        struct zbakeorch_merge_result result;
    } alias;
    memcpy(alias.values, kahan_values, sizeof kahan_values);
    struct zbakeorch_shard aliased = make_shard(0u, 3u, alias.values);
    assert(zbakeorch_merge_canonical(&aliased, 1u, &alias.result));
    assert(alias.result.sum[0] == 10000000000000002.0);
}

static void test_merge_rejection(void)
{
    double values[36];
    fill_values(values, 12u);
    struct zbakeorch_shard shards[2] = {
        make_shard(0u, 4u, values), make_shard(4u, 4u, values)
    };
    struct zbakeorch_merge_result out = {
        {1, 2, 3}, {4, 5, 6}, 77u
    }, keep = out;
    assert(!zbakeorch_merge_canonical(NULL, 2u, &out));
    assert(!zbakeorch_merge_canonical(shards, 0u, &out));
    assert(!zbakeorch_merge_canonical(shards, 2u, NULL));
    shards[1].unit.key.sample_start = 2u;
    assert(!zbakeorch_merge_canonical(shards, 2u, &out));
    assert(memcmp(&out, &keep, sizeof out) == 0);
    shards[1] = make_shard(4u, 4u, values);
    shards[1].unit.key.lighting_cfg_hash++;
    assert(!zbakeorch_merge_canonical(shards, 2u, &out));
    shards[1] = make_shard(4u, 4u, values);
    shards[1].radiance = NULL;
    assert(!zbakeorch_merge_canonical(shards, 2u, &out));
    shards[1] = make_shard(4u, 4u, values);
    values[15] = NAN;
    assert(!zbakeorch_merge_canonical(shards, 2u, &out));
    values[15] = INFINITY;
    assert(!zbakeorch_merge_canonical(shards, 2u, &out));
    values[15] = -1.0;
    assert(!zbakeorch_merge_canonical(shards, 2u, &out));
    values[15] = 1.0;
    double huge[] = {DBL_MAX, 0, 0, DBL_MAX, 0, 0};
    struct zbakeorch_shard overflow = make_shard(0u, 2u, huge);
    assert(!zbakeorch_merge_canonical(&overflow, 1u, &out));
    assert(memcmp(&out, &keep, sizeof out) == 0);
}

static size_t marked_count(const uint8_t *cells, size_t count)
{
    size_t marked = 0u;
    for (size_t i = 0u; i < count; ++i)
        marked += cells[i] != 0u;
    return marked;
}

static void test_invalidation(void)
{
    uint8_t cells[8 * 7 * 6] = {0};
    struct zbakeorch_cell_grid grid = {{8u, 7u, 6u}, cells, sizeof cells};
    struct zbakeorch_aabb dirty = {{2, 2, 2}, {4, 4, 3}}, out;
    assert(zbakeorch_invalidate_cells(&grid, &dirty, 2u,
                                      ZBAKEORCH_COVERAGE_UNCERTAIN, &out));
    assert(out.min[0] == 0 && out.min[1] == 0 && out.min[2] == 0);
    assert(out.max[0] == 6 && out.max[1] == 6 && out.max[2] == 5);
    assert(marked_count(cells, sizeof cells) == 6u * 6u * 5u);
    assert(cells[0] == 1u && cells[6] == 0u);

    memset(cells, 0, sizeof cells);
    assert(zbakeorch_invalidate_cells(&grid, &dirty, UINT64_MAX,
                                      ZBAKEORCH_COVERAGE_COMPLETE, &out));
    assert(memcmp(&out, &dirty, sizeof out) == 0);
    assert(marked_count(cells, sizeof cells) == 4u);
    struct zbakeorch_aabb aliased = dirty;
    assert(zbakeorch_invalidate_cells(&grid, &aliased, UINT64_MAX,
                                      ZBAKEORCH_COVERAGE_UNCERTAIN, &aliased));
    for (size_t axis = 0u; axis < 3u; ++axis) {
        assert(aliased.min[axis] == 0);
        assert(aliased.max[axis] == (int64_t)grid.extent[axis]);
    }
    assert(marked_count(cells, sizeof cells) == sizeof cells);

    out = dirty;
    memset(cells, 0, sizeof cells);
    assert(!zbakeorch_invalidate_cells(NULL, &dirty, 1u, 0, &out));
    assert(!zbakeorch_invalidate_cells(&grid, NULL, 1u, 0, &out));
    assert(!zbakeorch_invalidate_cells(&grid, &dirty, 1u, 0, NULL));
    assert(!zbakeorch_invalidate_cells(&grid, &dirty, 1u, 2, &out));
    grid.cell_count--;
    assert(!zbakeorch_invalidate_cells(&grid, &dirty, 1u, 0, &out));
    grid.cell_count++;
    grid.cells = NULL;
    assert(!zbakeorch_invalidate_cells(&grid, &dirty, 1u, 0, &out));
    grid.cells = cells;
    dirty.min[0] = -1;
    assert(!zbakeorch_invalidate_cells(&grid, &dirty, 1u, 0, &out));
    dirty.min[0] = 2;
    dirty.max[1] = 8;
    assert(!zbakeorch_invalidate_cells(&grid, &dirty, 1u, 0, &out));
    assert(memcmp(&out, &dirty, sizeof out) != 0);
    assert(marked_count(cells, sizeof cells) == 0u);
}

static void test_digest(void)
{
    struct zbakeorch_work_unit unit = make_unit(4u, 8u);
    uint64_t digest = zbakeorch_work_key_digest(&unit.key);
    assert(digest == UINT64_C(0xf8d2fc700eb2bb89));
    assert(digest == zbakeorch_work_key_digest(&unit.key));
    assert(digest != 0u && zbakeorch_work_key_digest(NULL) == 0u);
    unit.key.sample_start++;
    assert(digest != zbakeorch_work_key_digest(&unit.key));
    double values[9] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    struct zbakeorch_shard shard = make_shard(0u, 3u, values);
    struct zbakeorch_merge_result result, zeros;
    assert(zbakeorch_merge_canonical(&shard, 1u, &result));
    uint64_t merge_digest = zbakeorch_merge_digest(&result);
    assert(merge_digest == UINT64_C(0x2ce19ed58700e392));
    assert(merge_digest == zbakeorch_merge_digest(&result));
    assert(zbakeorch_merge_digest(NULL) == 0u);
    zeros = result;
    zeros.sum[0] = 0.0;
    zeros.compensation[0] = 0.0;
    result.sum[0] = -0.0;
    result.compensation[0] = -0.0;
    assert(zbakeorch_merge_digest(&result) == zbakeorch_merge_digest(&zeros));
    printf("zbakeorch key=%016" PRIx64 " merge=%016" PRIx64 "\n",
           digest, merge_digest);
}

#include "test_lease.h"

int main(void)
{
    test_partition();
    test_admission();
    test_merge_equivalence();
    test_merge_rejection();
    test_invalidation();
    test_digest();
    test_lease_failover_and_digest();
    test_lease_cache_and_dirty();
    test_lease_timeout();
    test_lease_pool_init_rejections();
    test_lease_rejections();
    puts("zbakeorch tests ok");
    return 0;
}
