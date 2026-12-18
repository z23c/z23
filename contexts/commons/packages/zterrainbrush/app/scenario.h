/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTB_SCENARIO_H
#define ZTB_SCENARIO_H

#include "zterrainbrush/zterrainbrush.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { SIDE = 32, CELLS = SIDE * SIDE, STROKES = 6 };
typedef struct {
    double height[CELLS], splat[4][CELLS], water[CELLS], foliage[4][CELLS];
} terrain;

typedef struct {
    terrain live;
    ztb_editor editor;
    double scratch[CELLS];
    uint32_t heads[CELLS];
    ztb_pending pending[4096];
    ztb_delta deltas[8192];
    ztb_entry strokes[STROKES];
} fixture;

#define CHECK(condition) do { \
    if (!(condition)) { fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return false; } \
} while (0)

static void baseline(terrain *t)
{
    *t = (terrain){0};
    for (size_t i = 0; i < CELLS; ++i) {
        t->splat[0][i] = 1;
        t->water[i] = ZTB_DRY;
    }
}

static ztb_field field(terrain *t)
{
    return (ztb_field){SIDE, SIDE, CELLS, 2, t->height,
        {t->splat[0], t->splat[1], t->splat[2], t->splat[3]}, t->water,
        {t->foliage[0], t->foliage[1], t->foliage[2], t->foliage[3]}};
}

static ztb_storage buffers(fixture *f)
{
    return (ztb_storage){f->scratch, f->heads, f->pending, 4096,
        f->deltas, 8192, f->strokes, STROKES, NULL, 0};
}

static bool equal(const terrain *a, const terrain *b)
{
    return memcmp(a->height, b->height, sizeof a->height) == 0 &&
           memcmp(a->splat, b->splat, sizeof a->splat) == 0 &&
           memcmp(a->water, b->water, sizeof a->water) == 0 &&
           memcmp(a->foliage, b->foliage, sizeof a->foliage) == 0;
}

static bool dab(ztb_editor *e, ztb_brush b, unsigned expect)
{
    ztb_dirty dirty;
    CHECK(ztb_apply_brush(e, &b, &dirty) == ZCONTRACT_OK);
    CHECK(dirty.layers == expect);
    return true;
}

static bool stroke(ztb_editor *e, ztb_brush b, unsigned expect)
{
    CHECK(ztb_stroke_begin(e) == ZCONTRACT_OK);
    CHECK(dab(e, b, expect));
    CHECK(ztb_stroke_end(e) == ZCONTRACT_OK);
    return true;
}

static double max_slope(const double *h)
{
    double top = 0;
    for (size_t z = 0; z < SIDE; ++z) {
        for (size_t x = 0; x < SIDE; ++x) {
            size_t i = z * SIDE + x;
            if (x) top = fmax(top, fabs(h[i] - h[i - 1]) / 2);
            if (z) top = fmax(top, fabs(h[i] - h[i - SIDE]) / 2);
        }
    }
    return top;
}

static bool conserved(const double *before, const double *after, ztb_brush b)
{
    double net = 0;
    for (size_t z = 0; z < SIDE; ++z) {
        for (size_t x = 0; x < SIDE; ++x) {
            size_t i = z * SIDE + x;
            double radius = hypot((double)x * 2 - b.x, (double)z * 2 - b.z);
            if (radius > b.radius) {
                CHECK(memcmp(&before[i], &after[i], sizeof(double)) == 0);
            } else {
                net += (after[i] - before[i]) * 4;
            }
        }
    }
    CHECK(fabs(net) < 1e-5);
    return true;
}

static bool sculpt_demo(fixture *f)
{
    ztb_editor *e = &f->editor;
    ztb_brush hill = {.mode = ZTB_RAISE, .x = 32, .z = 32, .radius = 12, .strength = 9};
    CHECK(stroke(e, hill, ZTB_HEIGHT));
    CHECK(e->bounds.high == 9 && e->bounds.low == 0);
    CHECK(ztb_stroke_begin(e) == ZCONTRACT_OK);
    hill.mode = ZTB_SMOOTH;
    hill.strength = 1;
    CHECK(dab(e, hill, ZTB_HEIGHT));
    CHECK(e->bounds.high < 9);

    double before[CELLS];
    memcpy(before, f->live.height, sizeof before);
    double peak = e->bounds.high;
    hill.mode = ZTB_THERMAL_EROSION;
    hill.radius = 16;
    hill.talus = 0.12;
    CHECK(dab(e, hill, ZTB_HEIGHT));
    CHECK(e->bounds.high < peak);
    CHECK(max_slope(f->live.height) < max_slope(before));
    CHECK(conserved(before, f->live.height, hill));
    CHECK(ztb_stroke_end(e) == ZCONTRACT_OK);

    memcpy(before, f->live.height, sizeof before);
    hill.mode = ZTB_HYDRAULIC_EROSION;
    hill.strength = 0.5;
    CHECK(stroke(e, hill, ZTB_HEIGHT));
    CHECK(conserved(before, f->live.height, hill));
    return true;
}

static bool paint_material(fixture *f)
{
    ztb_editor *e = &f->editor;
    ztb_brush b = {.mode = ZTB_MATERIAL_SPLAT, .x = 30, .z = 32,
                   .radius = 12, .strength = 0.75, .channel = 1};
    CHECK(ztb_stroke_begin(e) == ZCONTRACT_OK);
    CHECK(dab(e, b, ZTB_SPLAT));
    b.channel = 2;
    b.x += 4;
    CHECK(dab(e, b, ZTB_SPLAT));
    CHECK(ztb_stroke_end(e) == ZCONTRACT_OK);
    for (size_t i = 0; i < CELLS; ++i) {
        double sum = 0;
        for (unsigned k = 0; k < 4; ++k) {
            CHECK(f->live.splat[k][i] >= 0);
            sum += f->live.splat[k][i];
        }
        CHECK(fabs(sum - 1) < 1e-6);
    }
    size_t center = 16 * SIDE + 16;
    CHECK(f->live.splat[1][center] > 0 && f->live.splat[2][center] > 0);
    return true;
}

static bool paint_water_and_foliage(fixture *f)
{
    size_t pond = 24 * SIDE + 8, dry = 22 * SIDE + 12;
    ztb_editor *e = &f->editor;
    ztb_brush b = {.mode = ZTB_LOWER, .x = 16, .z = 48, .radius = 8, .strength = 3};
    CHECK(ztb_stroke_begin(e) == ZCONTRACT_OK);
    CHECK(dab(e, b, ZTB_HEIGHT));
    b.mode = ZTB_WATER;
    b.strength = 1;
    b.target = -1;
    b.falloff = ZTB_FLAT;
    CHECK(dab(e, b, ZTB_WATER_HEIGHT));
    CHECK(ztb_stroke_end(e) == ZCONTRACT_OK);
    CHECK(f->live.water[pond] == -1 && ztb_water_depth(e, pond) == 2);
    CHECK(ztb_water_depth(e, dry) == 0);

    b = (ztb_brush){.mode = ZTB_VEGETATION, .x = 24, .z = 44, .radius = 15,
                    .strength = 0.8, .target = 1, .max_slope = 0.15, .channel = 2};
    CHECK(stroke(e, b, ZTB_FOLIAGE));
    CHECK(f->live.foliage[2][pond] == 0);
    CHECK(f->live.foliage[2][dry] == 0.8);
    size_t dry_rim = 22 * SIDE + 10;
    CHECK(ztb_water_depth(e, dry_rim) == 0 && f->live.foliage[2][dry_rim] == 0);
    return true;
}

static void digest_plane(struct zcontract_digest *digest, const double *plane)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    for (size_t i = 0; i < CELLS; ++i) {
        uint64_t bits;
        unsigned char bytes[8];
        memcpy(&bits, &plane[i], sizeof bits);
        for (unsigned k = 0; k < 8; ++k) bytes[k] = (unsigned char)(bits >> (8 * k));
        zcontract_digest_update(digest, bytes, sizeof bytes);
    }
}

static uint64_t terrain_digest(const terrain *t)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    digest_plane(&digest, t->height);
    for (unsigned k = 0; k < 4; ++k) digest_plane(&digest, t->splat[k]);
    digest_plane(&digest, t->water);
    for (unsigned k = 0; k < 4; ++k) digest_plane(&digest, t->foliage[k]);
    return zcontract_digest_finish(&digest);
}

static bool round_trip(fixture *f, const terrain *initial)
{
    static terrain post;
    memcpy(&post, &f->live, sizeof post);
    ztb_dirty dirty;
    for (unsigned i = 0; i < STROKES; ++i)
        CHECK(ztb_undo(&f->editor, &dirty) == ZCONTRACT_OK && dirty.layers);
    CHECK(equal(initial, &f->live));
    CHECK(ztb_undo(&f->editor, &dirty) == ZCONTRACT_NOT_FOUND);
    CHECK(f->editor.bounds.low == 0 && f->editor.bounds.high == 0);
    for (unsigned i = 0; i < STROKES; ++i)
        CHECK(ztb_redo(&f->editor, &dirty) == ZCONTRACT_OK && dirty.layers);
    CHECK(equal(&post, &f->live));
    CHECK(ztb_redo(&f->editor, &dirty) == ZCONTRACT_NOT_FOUND);
    return true;
}

static bool scenario(uint64_t *digest)
{
    static fixture f;
    static terrain initial;
    baseline(&initial);
    memcpy(&f.live, &initial, sizeof f.live);
    CHECK(ztb_init(&f.editor, field(&f.live), buffers(&f)) == ZCONTRACT_OK);
    CHECK(sculpt_demo(&f));
    CHECK(paint_material(&f));
    CHECK(paint_water_and_foliage(&f));
    CHECK(round_trip(&f, &initial));
    *digest = terrain_digest(&f.live);
    return true;
}

#endif
