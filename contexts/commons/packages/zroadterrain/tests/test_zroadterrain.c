/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zroadterrain/zroadterrain.h"

enum { SIDE = 65, CELLS = SIDE * SIDE };
static const zrt_options options = {0.08, 8.0, 6.0, 6.0, 0.05, 8.0};

static double fixture_height(size_t column, size_t row)
{
    double x = (double)column * 4.0;
    double hill = fmin(fmax(x - 12.0, 0.0), 36.0) * 0.34;
    double canyon = fmin(14.0, fmax(0.0, 20.0 - fabs(x - 112.0) * 1.5));
    double ridge = fmin(22.0, fmax(0.0, 30.0 - fabs(x - 192.0) * 2.0));
    return hill - canyon + ridge + ((double)row - 32.0) * 0.08;
}

static void fixture(double *source, struct zcontract_vec3d *points)
{
    for (size_t x = 0; x < SIDE; ++x) {
        points[x] = (struct zcontract_vec3d){(double)x * 4.0, 0.0, 128.0};
        for (size_t z = 0; z < SIDE; ++z)
            source[z * SIDE + x] = fixture_height(x, z);
    }
    source[0] = -0.0;
}

static void digest_number(struct zcontract_digest *hash, double value)
{
    uint64_t word = (uint64_t)(int64_t)llround(value * 1000000.0);
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t)(word >> (8 * i));
    assert(zcontract_digest_update(hash, bytes, sizeof(bytes)) == ZCONTRACT_OK);
}

static void check_curves(const zrt_segment *segments)
{
    bool rounded = false;
    for (size_t i = 0; i < SIDE - 1; ++i) {
        const zrt_segment *s = &segments[i];
        double start = zrt_segment_elevation(s, 0.0);
        double end = zrt_segment_elevation(s, 1.0);
        assert(fabs(end - start) / s->run_m <= options.max_grade + 1e-6);
        for (unsigned sample = 0; sample < 32; ++sample) {
            double a = zrt_segment_elevation(s, sample / 32.0);
            double b = zrt_segment_elevation(s, (sample + 1) / 32.0);
            assert(fabs(b - a) * 32.0 / s->run_m <= options.max_grade + 1e-6);
        }
        if (i > 0) {
            const zrt_segment *prev = &segments[i - 1];
            double left = zrt_segment_elevation(prev, 1.0);
            double a = (left - zrt_segment_elevation(prev, 1.0 - 1e-5)) /
                       (prev->run_m * 1e-5);
            double b = (zrt_segment_elevation(s, 1e-5) - start) / (s->run_m * 1e-5);
            assert(fabs(start - left) < 1e-12);
            assert(fabs(a - b) < 2e-6);
            if (fabs(s->grade - prev->grade) > 1e-4)
                rounded |= fabs(start - s->start_m) > 1e-5;
        }
    }
    assert(rounded);
}

static void check_cell(double source, double target, uint8_t mask, double lateral,
                       const zrt_segment *s, double fraction)
{
    double distance = fabs(lateral);
    if (distance > options.road_half_w + options.blend_w) {
        assert(mask == ZRT_NATURAL);
        assert(memcmp(&source, &target, sizeof(source)) == 0);
        return;
    }
    if (s->tag != ZRT_GRADE) {
        assert(mask == (s->tag == ZRT_BRIDGE ? ZRT_BRIDGE_SHADOW : ZRT_TUNNEL_OVERBURDEN));
        assert(memcmp(&source, &target, sizeof(source)) == 0);
        return;
    }
    double bed = zrt_segment_elevation(s, fraction) + lateral * tan(options.bank_rad);
    if (distance <= options.road_half_w) {
        assert(mask == ZRT_ROADBED);
        assert(fabs(target - bed) <= 1e-9);
        return;
    }
    double t = (distance - options.road_half_w) / options.blend_w;
    double natural_weight = t * t * (3.0 - 2.0 * t);
    assert(mask == ZRT_SHOULDER);
    assert(fabs(target - (bed + natural_weight * (source - bed))) < 1e-10);
    assert(target >= fmin(bed, source) - 1e-12 && target <= fmax(bed, source) + 1e-12);
}

static void check_cells(const double *source, const double *target, const uint8_t *mask,
                        const zrt_segment *segments, zrt_earthwork total)
{
    zrt_earthwork measured = {0};
    zrt_earthwork by_segment[SIDE - 1] = {0};
    for (size_t i = 0; i < CELLS; ++i) {
        size_t x = i % SIDE, z = i / SIDE;
        size_t span = x == 0 ? 0 : x - 1;
        check_cell(source[i], target[i], mask[i], ((double)z - 32.0) * 4.0,
                   &segments[span], x == 0 ? 0.0 : 1.0);
        double change = (target[i] - source[i]) * 16.0;
        if (change < 0.0) {
            measured.cut_m3 -= change;
            by_segment[span].cut_m3 -= change;
        } else {
            measured.fill_m3 += change;
            by_segment[span].fill_m3 += change;
        }
    }
    for (size_t i = 0; i < SIDE - 1; ++i) {
        assert(segments[i].earthwork.cut_m3 == by_segment[i].cut_m3);
        assert(segments[i].earthwork.fill_m3 == by_segment[i].fill_m3);
    }
    assert(total.cut_m3 == measured.cut_m3 && total.cut_m3 > 0.0);
    assert(total.fill_m3 == measured.fill_m3 && total.fill_m3 > 0.0);
}

static uint64_t test_hillside(void)
{
    double source[CELLS], target[CELLS];
    uint8_t mask[CELLS];
    struct zcontract_vec3d points[SIDE];
    zrt_segment segments[SIDE - 1];
    zrt_earthwork total;
    fixture(source, points);
    zrt_grid grid = {source, CELLS, SIDE, SIDE, 4.0};
    assert(zrt_solve_profile(grid, points, SIDE, options, segments, SIDE - 1, &total) == ZCONTRACT_OK);
    assert(zrt_conform_terrain(grid, points, SIDE, options, segments, SIDE - 1,
                               target, CELLS, mask, CELLS) == ZCONTRACT_OK);
    assert(mask[32 * SIDE + 28] == ZRT_BRIDGE_SHADOW);
    assert(mask[32 * SIDE + 48] == ZRT_TUNNEL_OVERBURDEN);
    assert(mask[32 * SIDE + 9] == ZRT_ROADBED);
    /* The off-corridor origin retains the exact bytes of its negative zero. */
    assert(mask[0] == ZRT_NATURAL);
    assert(memcmp(&source[0], &target[0], sizeof(source[0])) == 0);
    check_curves(segments);
    check_cells(source, target, mask, segments, total);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    assert(zcontract_digest_update(&digest, mask, sizeof(mask)) == ZCONTRACT_OK);
    for (size_t i = 0; i < CELLS; ++i)
        digest_number(&digest, target[i]);
    for (size_t i = 0; i < SIDE - 1; ++i) {
        digest_number(&digest, zrt_segment_elevation(&segments[i], 0.0));
        digest_number(&digest, zrt_segment_elevation(&segments[i], 0.5));
        digest_number(&digest, segments[i].earthwork.cut_m3);
        digest_number(&digest, segments[i].earthwork.fill_m3);
    }
    digest_number(&digest, zrt_segment_elevation(&segments[SIDE - 2], 1.0));
    digest_number(&digest, total.cut_m3);
    digest_number(&digest, total.fill_m3);
    return zcontract_digest_finish(&digest);
}

static void test_banked_roadbed(void)
{
    enum { N = 9, NEG_Z = 1, MID = 4, POS_Z = 7 };
    double source[N] = {0}, target[N];
    uint8_t mask[N];
    const struct zcontract_vec3d points[] = {{0, 0, 1}, {2, 0, 1}};
    zrt_grid grid = {source, N, 3, 3, 1.0};
    const zrt_options o = {1.0, 8.0, 6.0, 1.0, 0.2, 1.0};
    zrt_segment segment;
    zrt_earthwork total;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(zrt_conform_terrain(grid, points, 2, o, &segment, 1, target, N, mask, N) ==
           ZCONTRACT_OK);

    /* At x = 1, the two cells are 1 m on either side of the flat centreline. */
    assert(mask[POS_Z] == ZRT_ROADBED && mask[NEG_Z] == ZRT_ROADBED);
    assert(target[POS_Z] > target[NEG_Z]);
    assert(fabs((target[POS_Z] - target[NEG_Z]) - 2.0 * tan(o.bank_rad)) <= 1e-9);

    /* A 1 m rise over 2 m puts the centreline midpoint at 0.5 m. */
    source[5] = 1.0;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(zrt_conform_terrain(grid, points, 2, o, &segment, 1, target, N, mask, N) ==
           ZCONTRACT_OK);
    assert(mask[MID] == ZRT_ROADBED);
    assert(fabs(target[MID] - 0.5) <= 1e-9);
}

static void test_exact_earthwork(void)
{
    const double source[] = {2, 2, 2, 0, 0, 0, -3, -3, -3};
    struct zcontract_vec3d points[] = {{0, 100, 1}, {2, -100, 1}};
    zrt_grid grid = {source, 9, 3, 3, 1.0};
    zrt_options o = {0.08, 8.0, 6.0, 1.0, 0.0, 1.0};
    zrt_segment segment;
    zrt_earthwork total;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(segment.tag == ZRT_GRADE);
    assert(total.cut_m3 == 6.0 && total.fill_m3 == 9.0);
    assert(segment.earthwork.cut_m3 == 6.0 && segment.earthwork.fill_m3 == 9.0);
}

static void test_between_stations(void)
{
    double source[] = {0, 40, 40, 0};
    struct zcontract_vec3d points[] = {{0, 0, 0}, {10, 0, 10}};
    zrt_grid grid = {source, 4, 2, 2, 10.0};
    zrt_options o = {0.08, 19.0, 19.0, 1.0, 0.0, 1.0};
    zrt_segment segment;
    zrt_earthwork total;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(segment.tag == ZRT_TUNNEL);
    assert(total.cut_m3 == 0.0 && total.fill_m3 == 0.0);
    source[1] = source[2] = -40;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(segment.tag == ZRT_BRIDGE);
    assert(total.cut_m3 == 0.0 && total.fill_m3 == 0.0);
    o.max_fill_m = 20.0;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(segment.tag == ZRT_GRADE);
}

static void test_narrow_diagonal(void)
{
    const double source[9] = {0};
    double target[9];
    uint8_t mask[9];
    const struct zcontract_vec3d points[] = {{0, 0, 0}, {2, 0, 2}};
    zrt_grid grid = {source, 9, 3, 3, 1.0};
    zrt_options o = {0.08, 8.0, 6.0, 1e-17, 0.0, 1e-17};
    zrt_segment segment;
    zrt_earthwork total;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(zrt_conform_terrain(grid, points, 2, o, &segment, 1, target, 9, mask, 9) ==
           ZCONTRACT_OK);
    assert(mask[4] == ZRT_ROADBED);
    assert(mask[1] == ZRT_NATURAL);
}

static void test_grade_precision(void)
{
    double source[] = {0, DBL_TRUE_MIN};
    struct zcontract_vec3d points[] = {{0, 0, 0}, {0.51, 0, 0}};
    zrt_grid grid = {source, 2, 2, 1, 0.51};
    zrt_options o = {DBL_TRUE_MIN, 0, 0, 1, 0, 1};
    zrt_segment segment;
    zrt_earthwork total;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(fabs(segment.grade) <= o.max_grade);
    grid.cell_size_m = points[1].x = 2.0;
    source[0] = o.max_grade = 0x1p100;
    source[1] = 1.0;
    assert(zrt_solve_profile(grid, points, 2, o, &segment, 1, &total) == ZCONTRACT_OK);
    assert(zrt_segment_elevation(&segment, 1.0) == 1.0);
    assert(segment.tag == ZRT_GRADE);
}

static void test_invalid_inputs(void)
{
    enum { N = 9 };
    double source[N] = {0}, target[N];
    double bad_source[N] = {0, 0, 0, 0, 0, 0, 0, 0, INFINITY};
    uint8_t mask[N];
    struct zcontract_vec3d points[] = {{0, 0, 1}, {2, 0, 1}};
    struct zcontract_vec3d bad_points[] = {{0, 0, 1}, {1, NAN, 1}};
    struct zcontract_vec3d repeats[] = {{0, 0, 1}, {0, 1, 1}};
    zrt_grid grid = {source, N, 3, 3, 1.0};
    zrt_segment segment;
    zrt_earthwork total = {45.0, 67.0}, measured;
    memset(&segment, 0x23, sizeof(segment));
    unsigned char saved_segment[sizeof(segment)];
    memcpy(saved_segment, &segment, sizeof(segment));
    const struct {
        zrt_grid grid;
        const struct zcontract_vec3d *points;
        size_t count, capacity;
        zrt_options opts;
        zrt_segment *out;
        zrt_earthwork *total;
        enum zcontract_err error;
    } cases[] = {
        {grid, nullptr, 2, 1, options, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {grid, points, 1, 1, options, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {grid, bad_points, 2, 1, options, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {grid, repeats, 2, 1, options, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {{nullptr, N, 3, 3, 1}, points, 2, 1, options, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {{bad_source, N, 3, 3, 1}, points, 2, 1, options, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {{source, N, 3, 3, 0}, points, 2, 1, options, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {{source, 0, 3, 3, 1}, points, 2, 1, options, &segment, &measured, ZCONTRACT_CAPACITY},
        {grid, points, 2, 1, {0, 8, 6, 1, 0, 1}, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {grid, points, 2, 1, {.08, 8, 6, NAN, 0, 1}, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {grid, points, 2, 1, {.08, 8, 6, 1, INFINITY, 1}, &segment, &measured, ZCONTRACT_INVALID_ARG},
        {grid, points, 2, 0, options, &segment, &measured, ZCONTRACT_CAPACITY},
        {grid, points, 2, 1, options, nullptr, &measured, ZCONTRACT_INVALID_ARG},
        {grid, points, 2, 1, options, &segment, nullptr, ZCONTRACT_INVALID_ARG},
        {grid, points, 2, 1, options, &segment, (void *)&segment, ZCONTRACT_INVALID_ARG},
    };
    memset(target, 0x56, sizeof(target));
    memset(mask, 0x42, sizeof(mask));
    unsigned char saved_target[sizeof(target)], saved_mask[sizeof(mask)];
    memcpy(saved_target, target, sizeof(target));
    memcpy(saved_mask, mask, sizeof(mask));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        measured = total;
        assert(zrt_solve_profile(cases[i].grid, cases[i].points, cases[i].count, cases[i].opts,
                                 cases[i].out, cases[i].capacity, cases[i].total) == cases[i].error);
        assert(memcmp(saved_segment, &segment, sizeof(segment)) == 0);
        assert(memcmp(&total, &measured, sizeof(total)) == 0);
        if (i < 11) {
            assert(zrt_conform_terrain(cases[i].grid, cases[i].points, cases[i].count, cases[i].opts,
                                       &segment, 1, target, N, mask, N) == cases[i].error);
            assert(memcmp(saved_target, target, sizeof(target)) == 0);
            assert(memcmp(saved_mask, mask, sizeof(mask)) == 0);
        }
    }
}

static void test_invalid_destinations(void)
{
    enum { N = 9 };
    double source[N + 1] = {0}, target[N];
    uint8_t mask[N];
    struct zcontract_vec3d points[] = {{0, 0, 1}, {2, 0, 1}};
    zrt_grid grid = {source, N, 3, 3, 1.0};
    zrt_segment segment;
    zrt_earthwork total;
    assert(zrt_solve_profile(grid, points, 2, options, &segment, 1, &total) == ZCONTRACT_OK);
    struct {
        const zrt_segment *line;
        double *destination;
        uint8_t *mask;
        size_t line_count, destination_count, mask_count;
        enum zcontract_err error;
    } cases[] = {
        {&segment, source, mask, 1, N, N, ZCONTRACT_INVALID_ARG},
        {&segment, source + 1, mask, 1, N, N, ZCONTRACT_INVALID_ARG},
        {&segment, target, (void *)source, 1, N, N, ZCONTRACT_INVALID_ARG},
        {&segment, target, (void *)target, 1, N, N, ZCONTRACT_INVALID_ARG},
        {&segment, target, mask, 1, 0, N, ZCONTRACT_CAPACITY},
        {&segment, target, mask, 1, N, N - 1, ZCONTRACT_CAPACITY},
        {&segment, target, mask, 0, N, N, ZCONTRACT_CAPACITY},
        {nullptr, target, mask, 1, N, N, ZCONTRACT_INVALID_ARG},
        {&segment, nullptr, mask, 1, N, N, ZCONTRACT_INVALID_ARG},
        {&segment, target, nullptr, 1, N, N, ZCONTRACT_INVALID_ARG},
    };
    memset(target, 0x56, sizeof(target));
    memset(mask, 0x42, sizeof(mask));
    unsigned char saved_source[sizeof(source)], saved_target[sizeof(target)], saved_mask[sizeof(mask)];
    memcpy(saved_source, source, sizeof(source));
    memcpy(saved_target, target, sizeof(target));
    memcpy(saved_mask, mask, sizeof(mask));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        assert(zrt_conform_terrain(grid, points, 2, options, cases[i].line, cases[i].line_count,
                                   cases[i].destination, cases[i].destination_count,
                                   cases[i].mask, cases[i].mask_count) == cases[i].error);
        assert(memcmp(saved_source, source, sizeof(source)) == 0);
        assert(memcmp(saved_target, target, sizeof(target)) == 0);
        assert(memcmp(saved_mask, mask, sizeof(mask)) == 0);
    }
}

int main(void)
{
    test_banked_roadbed();
    test_exact_earthwork();
    test_between_stations();
    test_narrow_diagonal();
    test_grade_precision();
    test_invalid_inputs();
    test_invalid_destinations();
    uint64_t digest = test_hillside();
    assert(digest == UINT64_C(0x017c9947330168ec));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
