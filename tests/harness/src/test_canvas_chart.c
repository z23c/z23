/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: exact pixels, clipping guards and SHA3 KATs for integer charts. */
#include "presentation/canvas_chart.h"
#include "sha3/sha3.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

enum { CHART_SIDE = 9, CHART_STRIDE = 32, CHART_GUARD = 16 };
struct chart_fixture {
    uint8_t storage[CHART_GUARD + CHART_SIDE * CHART_STRIDE + CHART_GUARD];
    struct zcl_present_canvas canvas;
};
static const struct zcl_present_color black = {0, 0, 0};
static const struct zcl_present_color white = {255, 255, 255};
static const struct zcl_present_color red = {197, 31, 7};
static const struct zcl_present_color blue = {3, 71, 211};

static void chart_fixture_init(struct chart_fixture *f)
{
    memset(f->storage, 0xa5, sizeof(f->storage));
    f->canvas = (struct zcl_present_canvas){f->storage + CHART_GUARD,
                                          CHART_SIDE, CHART_SIDE, CHART_STRIDE};
    for (size_t y = 0; y < CHART_SIDE; y++)
        memset(f->canvas.pixels + y * CHART_STRIDE, 0, CHART_SIDE * 3u);
}

static bool chart_guards(const struct chart_fixture *f)
{
    for (size_t i = 0; i < CHART_GUARD; i++) {
        if (f->storage[i] != 0xa5) return false;
        if (f->storage[sizeof(f->storage) - 1u - i] != 0xa5) return false;
    }
    for (size_t y = 0; y < CHART_SIDE; y++)
        for (size_t x = CHART_SIDE * 3u; x < CHART_STRIDE; x++)
            if (f->canvas.pixels[y * CHART_STRIDE + x] != 0xa5) return false;
    return true;
}

static bool chart_is(const struct chart_fixture *f, unsigned x, unsigned y,
                     struct zcl_present_color c)
{
    const uint8_t *p = f->canvas.pixels + y * CHART_STRIDE + x * 3u;
    return p[0] == c.r && p[1] == c.g && p[2] == c.b;
}

static bool chart_rows(const struct chart_fixture *f, const char *const rows[9])
{
    for (unsigned y = 0; y < CHART_SIDE; y++)
        for (unsigned x = 0; x < CHART_SIDE; x++) {
            struct zcl_present_color c = rows[y][x] == '#' ? white : black;
            if (!chart_is(f, x, y, c)) return false;
        }
    return chart_guards(f);
}

static void chart_all_operations(struct zcl_present_canvas *c, int32_t x,
                                  int32_t y, uint32_t w, uint32_t h)
{
    const int64_t samples[] = {INT64_MIN, 0, INT64_MAX};
    const uint64_t bars[] = {0, UINT64_MAX / 2u, UINT64_MAX};
    zcl_present_canvas_draw_progress(c, x, y, w, h, UINT64_MAX, UINT64_MAX,
                                    black, red, white);
    zcl_present_canvas_draw_sparkline(c, x, y, w, h, samples, 3,
                                     black, white, blue);
    zcl_present_canvas_draw_bars(c, x, y, w, h, bars, 3, 0, black, red);
}

static bool chart_invalid(void)
{
    struct chart_fixture f;
    chart_fixture_init(&f);
    uint8_t before[sizeof(f.storage)];
    memcpy(before, f.storage, sizeof(before));
    chart_all_operations(NULL, 0, 0, 9, 9);
    zcl_present_canvas_draw_line(NULL, INT32_MIN, 0, INT32_MAX, 0, white);
    chart_all_operations(&f.canvas, 0, 0, 0, 9);
    chart_all_operations(&f.canvas, 0, 0, 9, 0);
    chart_all_operations(&f.canvas, INT32_MAX, INT32_MAX, UINT32_MAX, UINT32_MAX);
    chart_all_operations(&f.canvas, INT32_MIN, INT32_MIN, 1, 1);
    zcl_present_canvas_draw_line(&f.canvas, -9, -9, -1, -1, white);
    zcl_present_canvas_draw_line(&f.canvas, 9, INT32_MIN, 9, INT32_MAX, white);
    const struct zcl_present_canvas invalid[] = {
        {NULL, 9, 9, CHART_STRIDE}, {f.canvas.pixels, 0, 9, CHART_STRIDE},
        {f.canvas.pixels, 9, 0, CHART_STRIDE}, {f.canvas.pixels, 9, 9, 1},
        {f.canvas.pixels, 9, 9, SIZE_MAX},
        {f.canvas.pixels, UINT32_MAX, 9, CHART_STRIDE},
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct zcl_present_canvas c = invalid[i];
        chart_all_operations(&c, 0, 0, 9, 9);
        zcl_present_canvas_draw_line(&c, 0, 0, 8, 8, white);
    }
    return memcmp(before, f.storage, sizeof(before)) == 0;
}

static bool chart_line_examples(void)
{
    static const struct {
        int32_t x0, y0, x1, y1;
        const char *rows[9];
    } cases[] = {
        {-4, 4, 12, 4, {".........", ".........", ".........", ".........", "#########", ".........", ".........", ".........", "........."}},
        {4, -4, 4, 12, {"....#....", "....#....", "....#....", "....#....", "....#....", "....#....", "....#....", "....#....", "....#...."}},
        {-2, -2, 10, 10, {"#........", ".#.......", "..#......", "...#.....", "....#....", ".....#...", "......#..", ".......#.", "........#"}},
        {0, 0, 2, 8, {"#........", "#........", ".#.......", ".#.......", ".#.......", ".#.......", "..#......", "..#......", "..#......"}},
        {-4, -2, 8, 4, {"#........", ".##......", "...##....", ".....##..", ".......##", ".........", ".........", ".........", "........."}},
        {INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX, {"#........", ".#.......", "..#......", "...#.....", "....#....", ".....#...", "......#..", ".......#.", "........#"}},
        {3, 3, 3, 3, {".........", ".........", ".........", "...#.....", ".........", ".........", ".........", ".........", "........."}},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct chart_fixture f;
        chart_fixture_init(&f);
        zcl_present_canvas_draw_line(&f.canvas, cases[i].x0, cases[i].y0,
                                     cases[i].x1, cases[i].y1, white);
        if (!chart_rows(&f, cases[i].rows)) return false;
    }
    return true;
}

/* Existing unoptimized recurrence is an independent phase/tie oracle for
 * short lines, including every octant, reversal and off-canvas prefix. */
static bool chart_line_oracle(int32_t x0, int32_t y0, int32_t x1, int32_t y1)
{
    struct chart_fixture actual, expected;
    chart_fixture_init(&actual);
    chart_fixture_init(&expected);
    zcl_present_canvas_draw_line(&actual.canvas, x0, y0, x1, y1, white);
    zcl_present_canvas_line(&expected.canvas, x0, y0, x1, y1, white);
    return memcmp(actual.storage, expected.storage, sizeof(actual.storage)) == 0;
}

static bool chart_line_octants(void)
{
    for (int32_t y = -5; y <= 13; y++)
        for (int32_t x = -5; x <= 13; x++) {
            if (!chart_line_oracle(4, 4, x, y)) return false;
            if (!chart_line_oracle(x, y, 4, 4)) return false;
            if (!chart_line_oracle(-3, 2, x, y)) return false;
        }
    return true;
}

static bool chart_progress(void)
{
    static const struct { uint64_t value, max; unsigned columns; } cases[] = {
        {0, 100, 0}, {50, 100, 3}, {100, 100, 7}, {101, 100, 7},
        {100, 0, 0}, {UINT64_MAX / 2u, UINT64_MAX, 3},
        {UINT64_MAX, UINT64_MAX, 7},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct chart_fixture f;
        chart_fixture_init(&f);
        zcl_present_canvas_draw_progress(&f.canvas, 0, 0, 9, 9,
                          cases[i].value, cases[i].max, black, red, white);
        for (unsigned x = 1; x < 8; x++) {
            struct zcl_present_color c = x <= cases[i].columns ? red : black;
            if (!chart_is(&f, x, 4, c)) return false;
        }
        if (!chart_is(&f, 0, 4, white) || !chart_is(&f, 8, 4, white)) return false;
        if (!chart_is(&f, 4, 0, white) || !chart_is(&f, 4, 8, white)) return false;
        if (!chart_guards(&f)) return false;
    }
    return true;
}

static bool chart_spark_shapes(void)
{
    static const int64_t samples[][3] = {
        {0, 1, 2}, {2, 1, 0}, {-9, -5, -1}, {INT64_MIN, 0, INT64_MAX},
    };
    static const unsigned middle[] = {4, 4, 4, 4};
    for (size_t i = 0; i < 4; i++) {
        struct chart_fixture f;
        chart_fixture_init(&f);
        zcl_present_canvas_draw_sparkline(&f.canvas, 0, 0, 9, 9,
                                          samples[i], 3, black, white, blue);
        unsigned first = i == 1 ? 0 : 8;
        unsigned last = i == 1 ? 8 : 0;
        if (!chart_is(&f, 0, first, white)) return false;
        if (!chart_is(&f, 4, middle[i], white)) return false;
        if (!chart_is(&f, 8, last, white)) return false;
        if (!chart_is(&f, 8, 8, i == 1 ? white : blue)) return false;
        if (!chart_guards(&f)) return false;
    }
    return true;
}

static bool chart_spark_degenerate(void)
{
    struct chart_fixture f;
    chart_fixture_init(&f);
    const int64_t flat[] = {-7, -7, -7};
    zcl_present_canvas_draw_sparkline(&f.canvas, 0, 0, 9, 9, flat, 0, red, white, blue);
    if (!chart_is(&f, 4, 4, red)) return false;
    zcl_present_canvas_draw_sparkline(&f.canvas, 0, 0, 9, 9, NULL, 3, black, white, blue);
    if (!chart_is(&f, 4, 4, black)) return false;
    zcl_present_canvas_draw_sparkline(&f.canvas, 0, 0, 9, 9, flat, 1, black, white, black);
    if (!chart_is(&f, 0, 4, white) || !chart_is(&f, 1, 4, black)) return false;
    zcl_present_canvas_draw_sparkline(&f.canvas, 0, 0, 9, 9, flat, 3, black, white, black);
    for (unsigned x = 0; x < 9; x++)
        if (!chart_is(&f, x, 4, white)) return false;
    return chart_is(&f, 4, 5, black) && chart_guards(&f);
}

static bool chart_bars(void)
{
    struct chart_fixture f;
    chart_fixture_init(&f);
    const uint64_t values[] = {0, UINT64_MAX / 2u, UINT64_MAX};
    zcl_present_canvas_draw_bars(&f.canvas, 0, 0, 9, 9, values, 3, 0, black, red);
    if (!chart_is(&f, 1, 8, black) || !chart_is(&f, 4, 5, red)) return false;
    if (!chart_is(&f, 4, 4, black) || !chart_is(&f, 7, 0, red)) return false;
    const uint64_t explicit[] = {0, 3, 99};
    zcl_present_canvas_draw_bars(&f.canvas, 0, 0, 9, 9, explicit, 3, 9, black, red);
    if (!chart_is(&f, 4, 6, red) || !chart_is(&f, 4, 5, black)) return false;
    const uint64_t zero[] = {0, 0, 0};
    zcl_present_canvas_draw_bars(&f.canvas, 0, 0, 9, 9, zero, 3, 0, black, red);
    if (!chart_is(&f, 7, 8, black)) return false;
    zcl_present_canvas_draw_bars(&f.canvas, 0, 0, 9, 9, NULL, 3, 0, black, red);
    zcl_present_canvas_draw_bars(&f.canvas, 0, 0, 9, 9, values, 0, 0, blue, red);
    return chart_is(&f, 0, 0, blue) && chart_is(&f, 8, 8, blue) && chart_guards(&f);
}

static bool chart_dense(void)
{
    struct chart_fixture f;
    chart_fixture_init(&f);
    const uint64_t values[] = {9, 0, 9, 0, 9, 9};
    zcl_present_canvas_draw_bars(&f.canvas, 0, 0, 3, 9, values, 6, 9, black, red);
    if (!chart_is(&f, 0, 8, black) || !chart_is(&f, 1, 8, black)) return false;
    if (!chart_is(&f, 2, 0, red) || !chart_is(&f, 3, 0, black)) return false;
    const int64_t samples[] = {0, 1, 0, 1, 0, 1};
    zcl_present_canvas_draw_sparkline(&f.canvas, 0, 0, 1, 9, samples, 6, black, white, blue);
    for (unsigned y = 0; y < 9; y++)
        if (!chart_is(&f, 0, y, white)) return false;
    return chart_guards(&f);
}

static bool chart_extents(void)
{
    struct chart_fixture f;
    chart_fixture_init(&f);
    chart_all_operations(&f.canvas, INT32_MIN, INT32_MIN, UINT32_MAX, UINT32_MAX);
    chart_all_operations(&f.canvas, -4, -4, 9, 9);
    chart_all_operations(&f.canvas, 8, 8, 1, 1);
    chart_all_operations(&f.canvas, 0, 0, UINT32_MAX, 1);
    return chart_guards(&f);
}

static void chart_region_render(struct chart_fixture *f, unsigned mode,
                                 int32_t x, int32_t y)
{
    const int64_t samples[] = {-8, 7, -3, 9};
    const uint64_t values[] = {1, 3, 2, 9};
    switch (mode) {
    case 0:
        zcl_present_canvas_draw_progress(&f->canvas, x, y, 7, 6, 2, 3,
                                         blue, red, white);
        break;
    case 1:
        zcl_present_canvas_draw_sparkline(&f->canvas, x, y, 7, 6, samples,
                                          4, blue, white, red);
        break;
    default:
        zcl_present_canvas_draw_bars(&f->canvas, x, y, 7, 6, values, 4, 0,
                                     blue, red);
        break;
    }
}

static bool chart_crop_matches(unsigned mode, int32_t dx, int32_t dy)
{
    struct chart_fixture original, clipped;
    chart_fixture_init(&original);
    chart_fixture_init(&clipped);
    chart_region_render(&original, mode, 0, 0);
    chart_region_render(&clipped, mode, dx, dy);
    for (int32_t y = 0; y < 9; y++)
        for (int32_t x = 0; x < 9; x++) {
            int32_t sx = x - dx, sy = y - dy;
            struct zcl_present_color expected = black;
            if (sx >= 0 && sy >= 0 && sx < 7 && sy < 6) {
                const uint8_t *p = original.canvas.pixels +
                    (size_t)sy * CHART_STRIDE + (size_t)sx * 3u;
                expected = (struct zcl_present_color){p[0], p[1], p[2]};
            }
            if (!chart_is(&clipped, (unsigned)x, (unsigned)y, expected)) return false;
        }
    return chart_guards(&clipped);
}

static bool chart_cropping(void)
{
    for (unsigned mode = 0; mode < 3; mode++) {
        if (!chart_crop_matches(mode, -2, -3)) return false;
        if (!chart_crop_matches(mode, 5, 6)) return false;
    }
    return true;
}

static void chart_kat_render(struct chart_fixture *f)
{
    chart_fixture_init(f);
    const int64_t samples[] = {INT64_MIN, -7, INT64_MAX, 0, INT64_MIN};
    const uint64_t values[] = {UINT64_MAX, 0, 17, UINT64_MAX / 3u};
    zcl_present_canvas_draw_sparkline(&f->canvas, -2, -1, 12, 7,
                                     samples, 5, black, white, blue);
    zcl_present_canvas_draw_bars(&f->canvas, 0, 6, 9, 3, values, 4, 0, black, red);
    zcl_present_canvas_draw_progress(&f->canvas, 1, 2, 7, 4, 3, 5, blue, red, white);
    zcl_present_canvas_draw_line(&f->canvas, INT32_MIN, 4, INT32_MAX, 4, blue);
}

static bool chart_digest(void)
{
    /* RGB bytes in row order; excludes stride padding and guard bytes. */
    static const uint8_t expected[2][32] = {{
        0x2b, 0x34, 0x90, 0xce, 0x92, 0xe5, 0x94, 0xfd,
        0x86, 0xf0, 0x61, 0xa4, 0xf0, 0x90, 0xb7, 0xe8,
        0x68, 0x3d, 0x6c, 0x6f, 0xc2, 0x67, 0xb4, 0xc1,
        0xf7, 0x0f, 0x52, 0xe0, 0x12, 0xa2, 0x8e, 0x3f,
    }, {
        /* Independently checked as SHA3-256 of 243 zero RGB bytes. */
        0xfd, 0x93, 0x89, 0x37, 0xcb, 0x2b, 0x2e, 0xd3,
        0x2f, 0x50, 0x9e, 0xa1, 0x40, 0xd9, 0x3a, 0x9c,
        0xc0, 0x0a, 0x39, 0x00, 0x3b, 0x97, 0x45, 0x56,
        0x9a, 0x15, 0x6b, 0x47, 0xb4, 0x38, 0xe3, 0xbf,
    }};
    struct chart_fixture f;
    uint8_t digest[32];
    for (unsigned repeat = 0; repeat < 6; repeat++) {
        chart_kat_render(&f);
        unsigned scene = repeat % 2u;
        if (scene)
            zcl_present_canvas_draw_sparkline(&f.canvas, 0, 0, 9, 9,
                                              NULL, 0, black, white, blue);
        struct sha3_256_ctx ctx;
        sha3_256_init(&ctx);
        for (size_t y = 0; y < CHART_SIDE; y++)
            sha3_256_write(&ctx, f.canvas.pixels + y * CHART_STRIDE, CHART_SIDE * 3u);
        sha3_256_finalize(&ctx, digest);
        if (memcmp(expected[scene], digest, sizeof(digest)) != 0) {
            fprintf(stderr, "canvas_chart KAT actual: ");
            for (size_t i = 0; i < sizeof(digest); i++) fprintf(stderr, "%02x", digest[i]);
            fputc('\n', stderr);
            return false;
        }
        if (!chart_guards(&f)) return false;
    }
    return true;
}

int test_canvas_chart(void)
{
    static const struct { const char *name; bool (*run)(void); } cases[] = {
        {"invalid/no writes", chart_invalid}, {"exact line pixels", chart_line_examples},
        {"line octants and clipping phase", chart_line_octants},
        {"progress percentages", chart_progress}, {"sparkline shapes/extrema", chart_spark_shapes},
        {"sparkline empty/single/flat", chart_spark_degenerate}, {"bars scaling", chart_bars},
        {"dense samples", chart_dense}, {"extreme rectangles", chart_extents},
        {"crop invariance and rectangle bounds", chart_cropping},
        {"SHA3-256 repeated pixel KAT", chart_digest},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bool ok = cases[i].run();
        printf("canvas_chart: %s... %s\n", cases[i].name, ok ? "OK" : "FAIL");
        if (!ok) failures++;
    }
    return failures;
}
