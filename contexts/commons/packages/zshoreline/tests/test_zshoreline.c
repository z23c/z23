/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zshoreline/zshoreline.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { WIDTH = 129, HEIGHT = 5, COUNT = WIDTH * HEIGHT };
static const zsh_wave swell = {0.95, 8, {-1, 0}};

static zsh_sample sample(const zsh_coast *c, double x, double time)
{
    zsh_sample s;
    assert(zsh_eval_point(c, x, 2, time, &swell, &s) == ZCONTRACT_OK);
    return s;
}

static void hash_sample(struct zcontract_digest *digest, zsh_sample s)
{
    const double values[] = {
        s.bed_y_m, s.depth_m, s.coast.signed_dist_m, s.coast.nx, s.coast.nz,
        s.phase_speed_m_s, s.wave_height_m, s.breaking, s.runup_m,
        s.wet_sand_factor, s.foam_coverage, s.swash_velocity_xz.x, s.swash_velocity_xz.z,
        s.transmittance_rgb[0], s.transmittance_rgb[1], s.transmittance_rgb[2],
        s.color_rgb[0], s.color_rgb[1], s.color_rgb[2]
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        uint64_t q = (uint64_t)llround(values[i] * 100000);
        uint8_t bytes[8];
        for (unsigned j = 0; j < 8; ++j) bytes[j] = (uint8_t)(q >> (8 * j));
        assert(zcontract_digest_update(digest, bytes, sizeof(bytes)) == ZCONTRACT_OK);
    }
}

static void check_optics(zsh_sample s, zsh_sample last)
{
    if (s.depth_m > 0) {
        assert(s.transmittance_rgb[2] > s.transmittance_rgb[1]);
        assert(s.transmittance_rgb[1] > s.transmittance_rgb[0]);
    }
    for (size_t ch = 0; ch < 3; ++ch) {
        assert(s.transmittance_rgb[ch] >= last.transmittance_rgb[ch]);
        assert(s.transmittance_rgb[ch] <= 1);
        assert(s.color_rgb[ch] >= 0 && s.color_rgb[ch] <= 1);
    }
}

static void check_profile(const zsh_coast *c, const zsh_cell *cells,
                          struct zcontract_digest *digest)
{
    for (size_t x = 0; x < WIDTH; ++x) {
        const zsh_cell *cell = &cells[2 * WIDTH + x];
        assert((cell->signed_dist_m < 0) == (x < 80));
        assert((cell->signed_dist_m > 0) == (x > 80));
        assert(cell->nx > 0);
    }
    double foam = 0, foam_depth = 0, wet = 0, wet_dist = 0;
    const double crest_time = 0.8;
    zsh_sample last = sample(c, 0, crest_time);
    for (unsigned i = 0; i <= 4 * (WIDTH - 1); ++i) {
        double x = i * 0.25;
        zsh_sample s = sample(c, x, crest_time);
        assert((s.coast.signed_dist_m < 0) == (x < 80));
        assert((s.coast.signed_dist_m > 0) == (x > 80));
        if (i > 0) assert(s.coast.signed_dist_m > last.coast.signed_dist_m);
        if (s.depth_m > 15 || s.bed_y_m > 6) assert(s.foam_coverage == 0);
        if (s.bed_y_m > 6) assert(s.wet_sand_factor == 0);
        if (s.foam_coverage > foam) {
            foam = s.foam_coverage;
            foam_depth = s.depth_m;
        }
        if (x >= 80 && s.wet_sand_factor > wet) {
            wet = s.wet_sand_factor;
            wet_dist = s.coast.signed_dist_m;
        }
        check_optics(s, last);
        hash_sample(digest, s);
        last = s;
    }
    assert(foam > 0.3 && foam_depth > 0.3 && foam_depth < 2.5);
    assert(wet > 0.75 && wet_dist >= 0 && wet_dist < 2);
}

static void check_waves(const zsh_coast *c)
{
    zsh_sample shallows = sample(c, 79.99, 0);
    assert(shallows.breaking && shallows.wave_height_m == 0.78 * shallows.depth_m);
    assert(fabs(shallows.phase_speed_m_s / sqrt(9.81 * shallows.depth_m) - 1) < 0.001);
    zsh_sample deep;
    zsh_wave short_wave = {0.1, 1, {-1, 0}};
    assert(zsh_eval_point(c, 0, 2, 0, &short_wave, &deep) == ZCONTRACT_OK);
    assert(!deep.breaking && fabs(deep.wave_height_m - short_wave.height_m) < 1e-12);
    assert(fabs(deep.phase_speed_m_s - 9.81 / (2 * acos(-1))) < 1e-12);

    zsh_wave threshold = {0.78, 0.2, {-1, 0}};
    assert(zsh_eval_point(c, 76, 2, 0, &threshold, &deep) == ZCONTRACT_OK);
    assert(deep.breaking && deep.wave_height_m == 0.78);
    threshold.height_m = nextafter(threshold.height_m, 0);
    assert(zsh_eval_point(c, 76, 2, 0, &threshold, &deep) == ZCONTRACT_OK);
    assert(!deep.breaking);

    zsh_wave calm = {0, 8, {-1, 0}};
    assert(zsh_eval_point(c, 80, 2, 0, &calm, &deep) == ZCONTRACT_OK);
    assert(!deep.breaking && deep.foam_coverage == 0 && deep.runup_m == 0);

    zsh_sample sea = sample(c, 80 - 1e-7, 1), land = sample(c, 80 + 1e-7, 1);
    for (size_t ch = 0; ch < 3; ++ch)
        assert(fabs(sea.color_rgb[ch] - land.color_rgb[ch]) < 1e-6);
}

static void check_swash(const zsh_coast *c, struct zcontract_digest *digest)
{
    double low = 1, high = 0, advance_speed = 0, retreat_speed = 0;
    double min_runup = 1, max_runup = 0;
    const double x = 80.6;
    for (unsigned i = 0; i <= 256; ++i) {
        double time = swell.period_s * i / 256;
        zsh_sample s = sample(c, x, time);
        zsh_sample repeat = sample(c, x, time - swell.period_s);
        assert(fabs(s.runup_m - repeat.runup_m) < 1e-12);
        assert(fabs(s.wet_sand_factor - repeat.wet_sand_factor) < 1e-12);
        assert(fabs(s.swash_velocity_xz.x - repeat.swash_velocity_xz.x) < 1e-12);
        assert(fabs(s.bed_y_m - 2.15) < 1e-12);
        assert(isfinite(s.swash_velocity_xz.x) && fabs(s.swash_velocity_xz.x) <= 12);
        assert(s.swash_velocity_xz.z == 0);
        assert(s.wet_sand_factor >= 0 && s.wet_sand_factor <= 1);
        assert(s.foam_coverage >= 0 && s.foam_coverage <= 1);
        low = fmin(low, s.wet_sand_factor);
        high = fmax(high, s.wet_sand_factor);
        advance_speed = fmax(advance_speed, s.swash_velocity_xz.x);
        retreat_speed = fmin(retreat_speed, s.swash_velocity_xz.x);
        min_runup = fmin(min_runup, s.runup_m);
        max_runup = fmax(max_runup, s.runup_m);
        hash_sample(digest, s);
    }
    assert(low > 0 && high > low + 0.1);
    assert(min_runup < 0.15 && max_runup > 0.15);
    assert(advance_speed > -retreat_speed && retreat_speed < -0.1);
}

static void check_geometry(void)
{
    /* Oblique shoreline offset from every grid vertex. */
    double height[12];
    for (size_t z = 0; z < 3; ++z)
        for (size_t x = 0; x < 4; ++x)
            height[4 * z + x] = (double)(x + z) - 2.5;
    const zsh_terrain tile = {height, 4, 3, 12, 2, 0, {-10, 30}};
    zsh_cell cells[12];
    size_t index[12];
    zsh_coast c;
    assert(zsh_build_coast(&tile, cells, 12, index, 12, &c) == ZCONTRACT_OK);
    double unit = sqrt(0.5);
    assert(fabs(cells[1].signed_dist_m + 3 * unit) < 1e-12);
    assert(fabs(cells[1].nx - unit) < 1e-12 && fabs(cells[1].nz - unit) < 1e-12);
    /* The closest point to (3,0) is the endpoint on the tile edge. */
    assert(fabs(cells[3].signed_dist_m - 1) < 1e-12);

    zsh_sample s;
    assert(zsh_eval_point(&c, -7, 32, 0, &swell, &s) == ZCONTRACT_OK);
    assert(s.coast.signed_dist_m == 0 && s.depth_m == 0);
    assert(zsh_eval_point(&c, -7.5, 32, 0, &swell, &s) == ZCONTRACT_OK);
    assert(fabs(s.coast.signed_dist_m + 0.5 * unit) < 1e-12);
    assert(zsh_eval_point(&c, -6.5, 32, 0, &swell, &s) == ZCONTRACT_OK);
    assert(fabs(s.coast.signed_dist_m - 0.5 * unit) < 1e-12);

    for (size_t i = 0; i < 12; ++i) height[i] = -1;
    assert(zsh_build_coast(&tile, cells, 12, index, 12, &c) == ZCONTRACT_OK);
    assert(cells[0].signed_dist_m == -hypot(6, 4) && cells[0].nx == 0);
    height[11] = 0;
    assert(zsh_build_coast(&tile, cells, 12, index, 12, &c) == ZCONTRACT_OK);
    assert(cells[0].signed_dist_m == -hypot(6, 4) && cells[0].nx > 0);
    assert(cells[11].signed_dist_m == 0);
}

static void check_numeric_limits(void)
{
    double bed[9] = {1e-170, -1, -1, -1, -1, -1, -1, -1, -1};
    zsh_terrain tile = {bed, 3, 3, 9, 1, 0, {0, 0}};
    zsh_cell cells[9];
    size_t index[9];
    zsh_coast c;
    assert(zsh_build_coast(&tile, cells, 9, index, 9, &c) == ZCONTRACT_OK);
    assert(fabs(cells[0].signed_dist_m / 1e-170 - 1) < 1e-12);

    for (size_t i = 0; i < 9; ++i) bed[i] = (double)(i % 3) - 1;
    tile.cell_size_m = 5e307;
    const zsh_wave long_wave = {1, 1.1e154, {-1, 0}};
    zsh_sample s;
    assert(zsh_build_coast(&tile, cells, 9, index, 9, &c) == ZCONTRACT_OK);
    assert(zsh_eval_point(&c, tile.cell_size_m, 0, 0, &long_wave, &s) == ZCONTRACT_OK);
    assert(s.runup_m > 0.1 && s.runup_m < 0.65);
}

static void invalid_builds(void)
{
    double bed[9] = {-1, 0, 1, -1, 0, 1, -1, 0, 1};
    double nan_bed[9] = {0, 0, 0, 0, 0, 0, 0, 0, NAN};
    double inf_bed[9] = {0, 0, 0, 0, 0, 0, 0, 0, -INFINITY};
    const zsh_terrain bad[] = {
        {nullptr, 3, 3, 9, 1, 0, {0, 0}}, {bed, 2, 3, 9, 1, 0, {0, 0}},
        {bed, 3, 2, 9, 1, 0, {0, 0}}, {bed, 3, 3, 8, 1, 0, {0, 0}},
        {bed, 3, 3, 9, 0, 0, {0, 0}}, {bed, 3, 3, 9, -1, 0, {0, 0}},
        {bed, 3, 3, 9, NAN, 0, {0, 0}}, {bed, 3, 3, 9, 1, NAN, {0, 0}},
        {bed, 3, 3, 9, 1, INFINITY, {0, 0}}, {bed, 3, 3, 9, 1, 0, {INFINITY, 0}},
        {nan_bed, 3, 3, 9, 1, 0, {0, 0}}, {inf_bed, 3, 3, 9, 1, 0, {0, 0}},
        {bed, SIZE_MAX, 3, 9, 1, 0, {0, 0}}
    };
    const zsh_terrain valid = {bed, 3, 3, 9, 1, 0, {0, 0}};
    zsh_cell cells[9];
    size_t index[9];
    zsh_coast c;
    const struct {
        const zsh_terrain *tile;
        zsh_cell *cells;
        size_t cell_count, *index, index_count;
        zsh_coast *out;
    } calls[] = {
        {nullptr, cells, 9, index, 9, &c}, {&valid, nullptr, 9, index, 9, &c},
        {&valid, cells, 9, nullptr, 9, &c}, {&valid, cells, 9, index, 9, nullptr},
        {&valid, cells, 8, index, 9, &c}, {&valid, cells, 9, index, 8, &c}
    };
    unsigned char c_before[sizeof(c)], cells_before[sizeof(cells)], index_before[sizeof(index)];
    memset(&c, 0xa5, sizeof(c));
    memset(cells, 0x5a, sizeof(cells));
    memset(index, 0x69, sizeof(index));
    memcpy(c_before, &c, sizeof(c));
    memcpy(cells_before, cells, sizeof(cells));
    memcpy(index_before, index, sizeof(index));
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        assert(zsh_build_coast(&bad[i], cells, 9, index, 9, &c) != ZCONTRACT_OK);
    for (size_t i = 0; i < sizeof(calls) / sizeof(calls[0]); ++i) {
        assert(zsh_build_coast(calls[i].tile, calls[i].cells, calls[i].cell_count,
                               calls[i].index, calls[i].index_count, calls[i].out) != ZCONTRACT_OK);
    }
    assert(memcmp(&c, c_before, sizeof(c)) == 0);
    assert(memcmp(cells, cells_before, sizeof(cells)) == 0);
    assert(memcmp(index, index_before, sizeof(index)) == 0);
}

static void invalid_samples(const zsh_coast *c)
{
    const zsh_wave bad[] = {
        {NAN, 8, {-1, 0}}, {INFINITY, 8, {-1, 0}}, {-1, 8, {-1, 0}},
        {1, 0, {-1, 0}}, {1, -1, {-1, 0}}, {1, NAN, {-1, 0}}, {1, INFINITY, {-1, 0}},
        {1, 8, {0, 0}}, {1, 8, {NAN, 0}}, {1, 8, {-1, INFINITY}}
    };
    const double bad_coords[][3] = {
        {NAN, 2, 0}, {1, INFINITY, 0}, {1, 2, NAN}, {1, 2, -INFINITY}, {-1, 2, 0}, {1, 5, 0}
    };
    zsh_sample s;
    unsigned char before[sizeof(s)];
    memset(&s, 0x5a, sizeof(s));
    memcpy(before, &s, sizeof(s));
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        assert(zsh_eval_point(c, 1, 2, 0, &bad[i], &s) == ZCONTRACT_INVALID_ARG);
    for (size_t i = 0; i < sizeof(bad_coords) / sizeof(bad_coords[0]); ++i) {
        assert(zsh_eval_point(c, bad_coords[i][0], bad_coords[i][1], bad_coords[i][2],
                              &swell, &s) != ZCONTRACT_OK);
    }
    assert(zsh_eval_point(nullptr, 1, 2, 0, &swell, &s) == ZCONTRACT_INVALID_ARG);
    assert(zsh_eval_point(c, 1, 2, 0, nullptr, &s) == ZCONTRACT_INVALID_ARG);
    assert(zsh_eval_point(c, 1, 2, 0, &swell, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&s, before, sizeof(s)) == 0);
}

int main(void)
{
    double height[COUNT];
    zsh_cell cells[COUNT];
    size_t index[COUNT];
    zsh_coast c;
    for (size_t i = 0; i < COUNT; ++i) {
        double z = (double)(i / WIDTH) - 2;
        height[i] = ((double)(i % WIDTH) - 80) * 0.25 + 2 + 0.05 * z * z;
    }
    const zsh_terrain tile = {height, WIDTH, HEIGHT, COUNT, 1, 2, {0, 0}};
    assert(zsh_build_coast(&tile, cells, COUNT, index, COUNT, &c) == ZCONTRACT_OK);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    check_profile(&c, cells, &digest);
    check_waves(&c);
    check_swash(&c, &digest);
    check_geometry();
    check_numeric_limits();
    invalid_builds();
    invalid_samples(&c);
    uint64_t golden = zcontract_digest_finish(&digest);
    assert(golden == UINT64_C(0xe704ef33a2dcaeaa));
    printf("%016" PRIx64 "\n", golden);
    return 0;
}
