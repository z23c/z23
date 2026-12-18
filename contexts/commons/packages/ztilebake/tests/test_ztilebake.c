/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "ztilebake/ztilebake.h"
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define OK(call) assert((call) == ZTB_OK)
enum { TARGETS = 6, UNITS = 18, OUT = 18, STAGED = 54 };

typedef struct {
    ztb_unit units[UNITS];
    ztb_bake bake;
    double rgb[STAGED * 3];
    uint64_t counts[STAGED];
    uint8_t admitted[UNITS], dirty[TARGETS];
    double sums[OUT * 3], means[OUT * 3];
    uint64_t out_counts[OUT];
} bench;

typedef struct {
    ztb_result result;
    double rgb[12];
    uint64_t counts[4];
} payload;

static ztb_job base_job(void)
{
    return (ztb_job){.world_root_hash = 0x1234, .light_config_hash = 0x5678,
                     .integrator_version = 7, .tiles_x = 2, .tiles_y = 2,
                     .tile_width = 2, .tile_height = 2, .probe_count = 2,
                     .total_samples = 10, .samples_per_chunk = 4};
}

static ztb_output output(bench *b)
{
    return (ztb_output){b->sums, OUT * 3, b->means, OUT * 3,
                        b->out_counts, OUT};
}

static void init_bench(bench *b)
{
    memset(b, 0, sizeof *b);
    ztb_job job = base_job();
    size_t units, elements;
    OK(ztb_plan(&job, b->units, UNITS, &units, &elements));
    assert(units == UNITS && elements == STAGED);
    ztb_storage storage = {b->rgb, STAGED * 3, b->counts, STAGED,
                           b->admitted, UNITS, b->dirty, TARGETS};
    OK(ztb_init(&b->bake, &job, b->units, units, &storage));
}

static void make_payload(payload *p, bench *b, size_t index)
{
    static const double magnitude[3] = {1.0, 0x1p-53, 0x1p-53};
    memset(p, 0, sizeof *p);
    ztb_unit *u = &b->units[index];
    p->result = (ztb_result){.key = u->key, .element_count = u->element_count,
                             .rgb_sum = p->rgb, .sample_counts = p->counts};
    size_t chunk = index % 3;
    for (size_t e = 0; e < u->element_count; ++e) {
        p->counts[e] = u->key.sample_count;
        for (size_t c = 0; c < 3; ++c)
            p->rgb[e * 3 + c] = magnitude[chunk] * (double)(1 + e + c);
    }
}

static uint64_t digest(bench *b)
{
    uint64_t value;
    ztb_output out = output(b);
    OK(ztb_digest(&b->bake, &out, &value));
    return value;
}

static void expect_reject(bench *b, const ztb_result *r, ztb_status want)
{
    static bench before;
    memcpy(&before, b, sizeof before);
    assert(ztb_admit(&b->bake, r) == want);
    assert(memcmp(&before, b, sizeof before) == 0);
}

static void run_order(bench *b, unsigned mode, uint64_t *out_digest)
{
    init_bench(b);
    size_t order[UNITS];
    unsigned seed = 9;
    for (size_t i = 0; i < UNITS; ++i) order[i] = mode == 1 ? UNITS - 1 - i : i;
    if (mode == 2)
        for (size_t i = UNITS; i-- > 1;) {
            seed = seed * 1664525u + 1013904223u;
            size_t j = seed % (i + 1), tmp = order[i];
            order[i] = order[j];
            order[j] = tmp;
        }
    for (size_t i = 0; i < UNITS; ++i) {
        payload p;
        make_payload(&p, b, order[i]);
        OK(ztb_admit(&b->bake, &p.result));
    }
    ztb_progress_info progress;
    OK(ztb_progress(&b->bake, &progress));
    assert(progress.complete && !progress.dirty_count);
    *out_digest = digest(b);
}

static void test_order(void)
{
    static bench forward, reverse, shuffled;
    uint64_t a, r, s, again;
    run_order(&forward, 0, &a);
    run_order(&reverse, 1, &r);
    run_order(&shuffled, 2, &s);
    assert(!memcmp(forward.sums, reverse.sums, sizeof forward.sums));
    assert(!memcmp(forward.sums, shuffled.sums, sizeof forward.sums));
    assert(!memcmp(forward.means, reverse.means, sizeof forward.means));
    assert(!memcmp(forward.out_counts, shuffled.out_counts, sizeof forward.out_counts));
    for (size_t i = 0; i < OUT * 3; ++i)
        assert(fabs(forward.sums[i] - shuffled.sums[i]) < 1e-12);
    assert(a == r && a == s);
    assert(forward.sums[0] == 1.0 && forward.out_counts[0] == 10);
    assert(fabs(forward.means[0] - 0.1) < 1e-12);
    again = digest(&forward);
    assert(a == again);
    printf("ztilebake digest=%016llx\n", (unsigned long long)a);
}

static void test_identity(void)
{
    static bench b;
    init_bench(&b);
    size_t n, e;
    assert(ztb_plan(&(ztb_job){0}, NULL, 0, &n, &e) == ZTB_ERR_ARG);
    ztb_job job = base_job();
    OK(ztb_plan(&job, NULL, 0, &n, &e));
    assert(n == UNITS && e == STAGED && ztb_output_elements(&job) == OUT);
    assert(b.units[0].key.tile_id == 0 && b.units[0].key.sample_count == 4);
    assert(b.units[3].tx == 1 && b.units[3].ty == 0 && b.units[3].key.tile_id == 1);
    assert(b.units[12].kind == ZTB_PROBE && b.units[12].key.tile_id == 4);
    assert(b.units[2].key.sample_start == 8 && b.units[2].key.sample_count == 2);
    for (size_t i = 0; i < UNITS; ++i)
        for (size_t j = i + 1; j < UNITS; ++j)
            assert(memcmp(&b.units[i].key, &b.units[j].key, sizeof(ztb_key)));
    ztb_unit other[UNITS];
    ztb_job jobs[4];
    for (size_t field = 0; field < 4; ++field) jobs[field] = base_job();
    ++jobs[0].world_root_hash;
    ++jobs[1].light_config_hash;
    ++jobs[2].integrator_version;
    jobs[3].samples_per_chunk = 5;
    for (size_t field = 0; field < 4; ++field) {
        OK(ztb_plan(&jobs[field], other, UNITS, &n, &e));
        assert(memcmp(&other[0].key, &b.units[0].key, sizeof(ztb_key)));
    }
    job = base_job();
    job.tiles_x = job.tiles_y = job.tile_width = job.tile_height = 0;
    OK(ztb_plan(&job, NULL, 0, &n, &e));
    assert(n == 6 && e == 6 && ztb_output_elements(&job) == 2);
}

static void test_admission(void)
{
    static bench b;
    payload p;
    init_bench(&b);
    make_payload(&p, &b, 0);
    OK(ztb_admit(&b.bake, &p.result));
    uint64_t before_digest = digest(&b);
    expect_reject(&b, &p.result, ZTB_ERR_DUPLICATE);
    p.rgb[0] = 9;
    expect_reject(&b, &p.result, ZTB_ERR_DUPLICATE);
    make_payload(&p, &b, 0);
    p.result.key.sample_start = 1;
    p.result.key.sample_count = 2;
    expect_reject(&b, &p.result, ZTB_ERR_OVERLAP);
    for (unsigned field = 0; field < 3; ++field) {
        make_payload(&p, &b, 1);
        if (field == 0) ++p.result.key.world_root_hash;
        if (field == 1) ++p.result.key.light_config_hash;
        if (field == 2) ++p.result.key.integrator_version;
        expect_reject(&b, &p.result, ZTB_ERR_MISMATCH);
    }
    make_payload(&p, &b, 1);
    p.result.key.tile_id = TARGETS;
    expect_reject(&b, &p.result, ZTB_ERR_TILE);
    make_payload(&p, &b, 1);
    p.result.key.sample_count = 0;
    expect_reject(&b, &p.result, ZTB_ERR_RANGE);
    make_payload(&p, &b, 1);
    p.result.key.sample_start = UINT64_MAX - 1;
    expect_reject(&b, &p.result, ZTB_ERR_RANGE);
    make_payload(&p, &b, 1);
    p.result.key.sample_start = 5;
    p.result.key.sample_count = 1;
    expect_reject(&b, &p.result, ZTB_ERR_RANGE);
    make_payload(&p, &b, 1);
    --p.result.element_count;
    expect_reject(&b, &p.result, ZTB_ERR_RANGE);
    const double bad[] = {NAN, INFINITY, -INFINITY, -1.0};
    for (size_t i = 0; i < 4; ++i) {
        make_payload(&p, &b, 1);
        p.rgb[11] = bad[i];
        expect_reject(&b, &p.result, ZTB_ERR_VALUE);
    }
    make_payload(&p, &b, 1);
    p.counts[3] = 0;
    expect_reject(&b, &p.result, ZTB_ERR_VALUE);
    p.counts[3] = 5;
    expect_reject(&b, &p.result, ZTB_ERR_VALUE);
    make_payload(&p, &b, 1);
    p.result.rgb_sum = b.rgb;
    expect_reject(&b, &p.result, ZTB_ERR_ALIAS);
    p.result.sample_counts = (uint64_t *)(void *)b.rgb;
    expect_reject(&b, &p.result, ZTB_ERR_ALIAS);
    make_payload(&p, &b, 1);
    p.result.rgb_sum = NULL;
    expect_reject(&b, &p.result, ZTB_ERR_ARG);
    expect_reject(&b, NULL, ZTB_ERR_ARG);
    assert(ztb_admit(NULL, &p.result) == ZTB_ERR_ARG);
    assert(b.bake.admitted_count == 1 && digest(&b) == before_digest);
}

static const ztb_aabb *spatial_bounds(void)
{
    static const ztb_aabb boxes[TARGETS] = {
        {{0, 0, 0}, {1, 1, 1}}, {{2, 0, 0}, {3, 1, 1}},
        {{4, 0, 0}, {5, 1, 1}}, {{6, 0, 0}, {7, 1, 1}},
        {{8, 0, 0}, {9, 1, 1}}, {{10, 0, 0}, {11, 1, 1}}
    };
    return boxes;
}

static void test_invalidation(void)
{
    static bench b, before;
    payload stale, p;
    init_bench(&b);
    make_payload(&stale, &b, 0);
    OK(ztb_admit(&b.bake, &stale.result));
    for (size_t i = 12; i < 15; ++i) {
        make_payload(&p, &b, i);
        OK(ztb_admit(&b.bake, &p.result));
    }
    uint64_t old_config = b.bake.job.light_config_hash;
    ztb_aabb old_box = {{0.2, 0, 0}, {0.7, 1, 1}};
    ztb_aabb new_box = {{4.2, 0, 0}, {4.8, 1, 1}};
    size_t dirty;
    OK(ztb_invalidate(&b.bake, spatial_bounds(), TARGETS, &old_box, &new_box,
                      1.5, 99, &dirty));
    assert(dirty == 5 && b.bake.job.light_config_hash != old_config);
    for (size_t i = 0; i < 4; ++i) assert(b.dirty[i] == 1);
    assert(b.dirty[4] == 0 && b.dirty[5] == 1 && b.bake.admitted_count == 3);
    assert(!b.admitted[0] && b.units[0].key.light_config_hash != old_config);
    expect_reject(&b, &stale.result, ZTB_ERR_MISMATCH);
    make_payload(&p, &b, 0);
    OK(ztb_admit(&b.bake, &p.result));
    ztb_output out = output(&b);
    OK(ztb_merge(&b.bake, &out));
    assert(b.out_counts[16] == 10 && b.out_counts[17] == 0);
    ztb_aabb far = {{100, 100, 100}, {101, 101, 101}};
    memcpy(&before, &b, sizeof before);
    OK(ztb_invalidate(&b.bake, spatial_bounds(), TARGETS, &far, NULL, 0, 4, &dirty));
    assert(dirty == 5 && !memcmp(&before, &b, sizeof before));
}

static void bad_invalidation(bench *b, const ztb_aabb *box, double margin,
                             ztb_status want)
{
    static bench before;
    size_t dirty = 77;
    memcpy(&before, b, sizeof before);
    assert(ztb_invalidate(&b->bake, spatial_bounds(), TARGETS, box, NULL,
                          margin, 1, &dirty) == want);
    assert(dirty == 77 && !memcmp(&before, b, sizeof before));
}

static void test_guards(void)
{
    static bench b;
    ztb_job job = base_job();
    size_t n = 9, e = 9;
    assert(ztb_plan(NULL, b.units, UNITS, &n, &e) == ZTB_ERR_ARG);
    assert(ztb_plan(&job, b.units, UNITS, NULL, &e) == ZTB_ERR_ARG);
    assert(ztb_plan(&(ztb_job){0}, b.units, UNITS, &n, &e) == ZTB_ERR_ARG);
    assert(ztb_plan(&job, b.units, UNITS - 1, &n, &e) == ZTB_ERR_CAPACITY);
    job.total_samples = UINT64_MAX;
    job.samples_per_chunk = 1;
    assert(ztb_plan(&job, b.units, UNITS, &n, &e) == ZTB_ERR_CAPACITY);
    init_bench(&b);
    ztb_job good = base_job();
    ztb_storage storage = {b.rgb, STAGED * 3, b.counts, STAGED,
                           b.admitted, UNITS, b.dirty, TARGETS};
    --storage.rgb_cap;
    assert(ztb_init(&b.bake, &good, b.units, UNITS, &storage) == ZTB_ERR_CAPACITY);
    ++storage.rgb_cap;
    storage.counts = (uint64_t *)(void *)b.rgb;
    assert(ztb_init(&b.bake, &good, b.units, UNITS, &storage) == ZTB_ERR_ALIAS);
    assert(ztb_init(&b.bake, &good, b.units, UNITS, NULL) == ZTB_ERR_ARG);
    ztb_progress_info progress;
    OK(ztb_progress(&b.bake, &progress));
    assert(progress.dirty_count == TARGETS && !progress.admitted_count);
    ztb_output out = output(&b);
    OK(ztb_merge(&b.bake, &out));
    for (size_t i = 0; i < OUT * 3; ++i) assert(b.sums[i] == 0 && b.means[i] == 0);
    out.sample_count_cap = OUT - 1;
    assert(ztb_merge(&b.bake, &out) == ZTB_ERR_CAPACITY);
    out = output(&b);
    out.rgb_sum = b.rgb;
    assert(ztb_merge(&b.bake, &out) == ZTB_ERR_ALIAS);
    assert(ztb_progress(&b.bake, NULL) == ZTB_ERR_ARG);
    assert(ztb_progress(&b.bake, (ztb_progress_info *)(void *)b.rgb) == ZTB_ERR_ALIAS);
    assert(ztb_digest(&b.bake, &out, NULL) == ZTB_ERR_ARG);
    out = output(&b);
    assert(ztb_digest(&b.bake, &out, (uint64_t *)(void *)b.sums) == ZTB_ERR_ALIAS);
    payload p;
    make_payload(&p, &b, 0);
    OK(ztb_admit(&b.bake, &p.result));
    make_payload(&p, &b, 1);
    OK(ztb_admit(&b.bake, &p.result));
    b.counts[b.units[0].offset] = UINT64_MAX;
    b.counts[b.units[1].offset] = 1;
    out = output(&b);
    assert(ztb_merge(&b.bake, &out) == ZTB_ERR_OVERFLOW);
    init_bench(&b);
    make_payload(&p, &b, 0);
    OK(ztb_admit(&b.bake, &p.result));
    make_payload(&p, &b, 1);
    OK(ztb_admit(&b.bake, &p.result));
    b.rgb[b.units[0].offset * 3] = DBL_MAX;
    b.rgb[b.units[1].offset * 3] = DBL_MAX;
    assert(ztb_merge(&b.bake, &out) == ZTB_ERR_OVERFLOW);
    ztb_aabb box = {{0, 0, 0}, {1, 1, 1}};
    bad_invalidation(&b, &box, -1, ZTB_ERR_VALUE);
    bad_invalidation(&b, &box, NAN, ZTB_ERR_VALUE);
    box.min[0] = 2;
    bad_invalidation(&b, &box, 0, ZTB_ERR_VALUE);
    bad_invalidation(&b, NULL, 0, ZTB_ERR_ARG);
    box.min[0] = 0;
    assert(ztb_invalidate(&b.bake, spatial_bounds(), TARGETS - 1, &box, NULL,
                          0, 1, &(size_t){0}) == ZTB_ERR_CAPACITY);
    assert(ztb_invalidate(&b.bake, spatial_bounds(), TARGETS, &box, NULL, 0, 1,
                          (size_t *)(void *)b.rgb) == ZTB_ERR_ALIAS);
}

#include "test_radiance.h"

int main(void)
{
    test_identity();
    test_order();
    test_admission();
    test_invalidation();
    test_cross_lineage();
    test_guards();
    test_radiance();
    puts("ztilebake: all tests passed");
    return 0;
}
