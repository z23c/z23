/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include "zterrainlod/zterrainlod.h"
#include <inttypes.h>

static bool invalid_init(fixture *f)
{
    ztb_field layers = field(&f->live);
    ztb_storage storage = buffers(f);
    CHECK(ztb_init(NULL, layers, storage) == ZCONTRACT_INVALID_ARG);
    layers.splat[2] = layers.splat[1] + 1;
    CHECK(ztb_init(&f->editor, layers, storage) == ZCONTRACT_INVALID_ARG);
    layers = field(&f->live);
    layers.foliage[3] = NULL;
    CHECK(ztb_init(&f->editor, layers, storage) == ZCONTRACT_INVALID_ARG);
    layers = field(&f->live);
    layers.width = SIZE_MAX;
    CHECK(ztb_init(&f->editor, layers, storage) == ZCONTRACT_OVERFLOW);
    storage.delta_capacity = SIZE_MAX;
    CHECK(ztb_init(&f->editor, field(&f->live), storage) == ZCONTRACT_OVERFLOW);
    return true;
}

static bool reject_brushes(ztb_editor *e, ztb_dirty *out)
{
    ztb_brush b = {.mode = ZTB_RAISE, .x = 4, .z = 4, .radius = 4, .strength = 1};
    CHECK(ztb_apply_brush(e, NULL, out) == ZCONTRACT_INVALID_ARG);
    CHECK(ztb_apply_brush(e, &b, NULL) == ZCONTRACT_INVALID_ARG);
    CHECK(ztb_apply_brush(e, &b, (ztb_dirty *)e->field.height) == ZCONTRACT_INVALID_ARG);
    b.x = NAN;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_INVALID_ARG);
    b.x = 4;
    b.radius = INFINITY;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_INVALID_ARG);
    b.radius = 0;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_INVALID_ARG);
    b.radius = -1;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_INVALID_ARG);
    b.radius = 4;
    b.strength = NAN;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_INVALID_ARG);
    b.strength = DBL_MAX;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_OUT_OF_RANGE);
    b.strength = 1;
    b.mode = (ztb_mode)99;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_INVALID_ARG);
    b.mode = ZTB_RAISE;
    CHECK(ztb_apply_brush(e, &b, out) == ZCONTRACT_CAPACITY);
    return true;
}

static bool fail_closed(void)
{
    static fixture f;
    static terrain initial;
    baseline(&f.live);
    memcpy(&initial, &f.live, sizeof initial);
    CHECK(invalid_init(&f));
    CHECK(equal(&f.live, &initial));
    ztb_storage storage = buffers(&f);
    storage.delta_capacity = 1;
    CHECK(ztb_init(&f.editor, field(&f.live), storage) == ZCONTRACT_OK);
    CHECK(ztb_stroke_begin(&f.editor) == ZCONTRACT_OK);

    ztb_brush b = {.mode = ZTB_RAISE, .x = 18, .z = 10, .radius = 1, .strength = 1};
    ztb_dirty dirty;
    CHECK(ztb_apply_brush(&f.editor, &b, &dirty) == ZCONTRACT_OK);
    CHECK(dirty.x0 == 9 && dirty.z0 == 5 && dirty.x1 == 10 && dirty.z1 == 6);
    initial.height[5 * SIDE + 9] = 1;
    dirty = (ztb_dirty){.x0 = 55};
    CHECK(reject_brushes(&f.editor, &dirty));
    CHECK(dirty.x0 == 55 && equal(&f.live, &initial) && f.editor.bounds.high == 1);
    CHECK(ztb_stroke_end(&f.editor) == ZCONTRACT_OK);
    CHECK(ztb_undo(&f.editor, &dirty) == ZCONTRACT_OK);
    baseline(&initial);
    CHECK(equal(&f.live, &initial));
    CHECK(ztb_redo(&f.editor, &dirty) == ZCONTRACT_OK && f.editor.bounds.high == 1);
    return true;
}

static bool ring_and_branch(void)
{
    static fixture f;
    baseline(&f.live);
    f.live.height[0] = -0.0;
    ztb_storage storage = buffers(&f);
    storage.delta_capacity = 3;
    storage.stroke_capacity = 2;
    ztb_editor *e = &f.editor;
    CHECK(ztb_init(e, field(&f.live), storage) == ZCONTRACT_OK);
    ztb_brush b = {.mode = ZTB_RAISE, .radius = 1, .strength = 1};
    CHECK(ztb_stroke_begin(e) == ZCONTRACT_OK);
    CHECK(dab(e, b, ZTB_HEIGHT) && dab(e, b, ZTB_HEIGHT));
    CHECK(ztb_stroke_end(e) == ZCONTRACT_OK && e->delta_count == 1);
    ztb_dirty dirty;
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK && signbit(f.live.height[0]));
    CHECK(ztb_redo(e, &dirty) == ZCONTRACT_OK && f.live.height[0] == 2);
    for (unsigned i = 1; i <= 4; ++i) {
        b.x = 2 * i;
        CHECK(stroke(e, b, ZTB_HEIGHT));
    }
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK && f.live.height[4] == 0);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK && f.live.height[3] == 0);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_NOT_FOUND && f.live.height[2] == 1);
    return true;
}

static bool abort_and_replace(void)
{
    static fixture f;
    baseline(&f.live);
    ztb_editor *e = &f.editor;
    CHECK(ztb_init(e, field(&f.live), buffers(&f)) == ZCONTRACT_OK);
    ztb_brush b = {.mode = ZTB_RAISE, .radius = 1, .strength = 1};
    CHECK(stroke(e, b, ZTB_HEIGHT));
    ztb_dirty dirty;
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK);
    CHECK(ztb_stroke_begin(e) == ZCONTRACT_OK);
    CHECK(ztb_stroke_end(e) == ZCONTRACT_OK);
    CHECK(ztb_redo(e, &dirty) == ZCONTRACT_OK);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK);
    CHECK(ztb_stroke_begin(e) == ZCONTRACT_OK);
    CHECK(dab(e, b, ZTB_HEIGHT));
    CHECK(ztb_stroke_abort(e, &dirty) == ZCONTRACT_OK && f.live.height[0] == 0);
    CHECK(ztb_redo(e, &dirty) == ZCONTRACT_OK && f.live.height[0] == 1);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK);
    b.x = 2;
    CHECK(stroke(e, b, ZTB_HEIGHT));
    CHECK(ztb_redo(e, &dirty) == ZCONTRACT_NOT_FOUND);
    return true;
}

static bool tree_and_modes(void)
{
    static fixture f;
    baseline(&f.live);
    ztr_bounds nodes[5];
    ztb_field layers = field(&f.live);
    layers.width = layers.depth = 5;
    layers.count = 25;
    ztb_storage storage = buffers(&f);
    storage.nodes = nodes;
    storage.node_capacity = 5;
    ztb_editor *e = &f.editor;
    CHECK(ztb_init(e, layers, storage) == ZCONTRACT_OK);
    ztb_brush b = {.mode = ZTB_RAMP, .falloff = ZTB_FLAT, .radius = 16, .strength = 1,
                   .ramp_x = 8, .ramp_start = -2, .ramp_end = 2};
    CHECK(stroke(e, b, ZTB_HEIGHT));
    CHECK(nodes[0].low == -2 && nodes[0].high == 2 && f.live.height[2] == 0);
    CHECK(nodes[1].high == 0 && nodes[2].low == 0);
    b = (ztb_brush){.mode = ZTB_FLATTEN, .falloff = ZTB_GAUSSIAN, .x = 4, .z = 4,
                    .radius = 4, .strength = 1, .target = 3};
    CHECK(stroke(e, b, ZTB_HEIGHT));
    CHECK(f.live.height[12] == 3 && nodes[0].high == 3);
    /* Exercise native-grid normal slope path (5x5 has ztr_node_count > 0):
       at peak cell (2,2) central normal slope is strictly below max-neighbor fallback. */
    ztl_grid grid = {f.live.height, layers.count, 4, layers.spacing};
    ztl_surface surf;
    CHECK(ztl_sample(&grid, 4, 4, &surf));
    double s_native = hypot(surf.normal.x, surf.normal.z) / surf.normal.y;
    double s_fallback = fmax(fabs(f.live.height[12] - f.live.height[11]),
                             fabs(f.live.height[12] - f.live.height[13])) / layers.spacing;
    CHECK(s_native < s_fallback);
    ztb_brush veg = {.mode = ZTB_VEGETATION, .falloff = ZTB_FLAT, .x = 4, .z = 4,
                     .radius = 0.5, .strength = 1, .target = 0.8,
                     .max_slope = 0.5 * (s_native + s_fallback), .channel = 0};
    CHECK(stroke(e, veg, ZTB_FOLIAGE));
    CHECK(f.live.foliage[0][12] > 0.7);
    ztb_dirty veg_dirty;
    CHECK(ztb_undo(e, &veg_dirty) == ZCONTRACT_OK && f.live.foliage[0][12] == 0);
    b.mode = ZTB_NOISE;
    b.falloff = ZTB_LINEAR;
    b.seed = 42;
    CHECK(stroke(e, b, ZTB_HEIGHT));
    ztb_dirty dirty;
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK && nodes[0].high == 3);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK && nodes[0].high == 2);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK && nodes[0].high == 0);
    return true;
}

static bool wrap_deltas(void)
{
    static fixture f;
    baseline(&f.live);
    ztb_storage storage = buffers(&f);
    storage.delta_capacity = 4;
    ztb_editor *e = &f.editor;
    CHECK(ztb_init(e, field(&f.live), storage) == ZCONTRACT_OK);
    ztb_brush b = {.mode = ZTB_RAISE, .falloff = ZTB_FLAT, .radius = 1.1, .strength = 1};
    CHECK(stroke(e, b, ZTB_HEIGHT));
    b.x = 3;
    CHECK(stroke(e, b, ZTB_HEIGHT));
    b.x = 7;
    CHECK(stroke(e, b, ZTB_HEIGHT));
    ztb_dirty dirty;
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK);
    CHECK(dirty.x0 == 3 && dirty.x1 == 5 && f.live.height[3] == 0 && f.live.height[4] == 0);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_OK && f.live.height[1] == 0 && f.live.height[2] == 0);
    CHECK(ztb_undo(e, &dirty) == ZCONTRACT_NOT_FOUND && f.live.height[0] == 1);
    CHECK(ztb_redo(e, &dirty) == ZCONTRACT_OK);
    CHECK(ztb_redo(e, &dirty) == ZCONTRACT_OK && f.live.height[3] == 1 && f.live.height[4] == 1);
    return true;
}

static bool fractional_spacing(void)
{
    static fixture f;
    baseline(&f.live);
    ztb_field layers = field(&f.live);
    layers.spacing = 0.01;
    CHECK(ztb_init(&f.editor, layers, buffers(&f)) == ZCONTRACT_OK);
    ztb_brush b = {.mode = ZTB_RAISE, .falloff = ZTB_FLAT, .x = 0.08,
                   .radius = 0.01, .strength = 1};
    CHECK(stroke(&f.editor, b, ZTB_HEIGHT));
    CHECK(f.live.height[6] == 0 && f.live.height[7] == 1);
    return true;
}

int main(void)
{
    uint64_t digest;
    if (!scenario(&digest) || !fail_closed() || !ring_and_branch() || !abort_and_replace() ||
        !wrap_deltas() || !tree_and_modes() || !fractional_spacing()) return 1;
    printf("%016" PRIx64 "\n", digest);
    const uint64_t golden = UINT64_C(0x9ee9de1ac84564db);
    if (digest != golden) {
        fprintf(stderr, "golden digest mismatch: expected %016" PRIx64 "\n", golden);
        return 1;
    }
    return 0;
}
