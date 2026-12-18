/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <math.h>

typedef struct {
    double lo, hi;
} interval;

static void axes(const struct zcol_aabb *box, float lo[3], float hi[3])
{
    lo[0] = box->min.x;
    lo[1] = box->min.y;
    lo[2] = box->min.z;
    hi[0] = box->max.x;
    hi[1] = box->max.y;
    hi[2] = box->max.z;
}

bool zog_bounds_valid(const struct zcol_aabb *box)
{
    float lo[3], hi[3];
    axes(box, lo, hi);
    for (unsigned i = 0; i < 3; ++i)
        if (!isfinite(lo[i]) || !isfinite(hi[i]) || lo[i] > hi[i])
            return false;
    return true;
}

static interval clip_coordinate(const float *m, const float p[3])
{
    double a = (double)m[0] * p[0], b = (double)m[4] * p[1];
    double c = (double)m[8] * p[2], d = m[12];
    double value = (a + b) + (c + d);
    /* Bound rounding by the term magnitudes, including cancellation.
     * Nonfinite bounds disable occlusion. */
    double error = 8 * DBL_EPSILON * (fabs(a) + fabs(b) + fabs(c) + fabs(d))
                 + 8 * DBL_MIN;
    return (interval){nextafter(value - error, -INFINITY),
                      nextafter(value + error, INFINITY)};
}

static interval divide_positive(interval n, interval d)
{
    return (interval){nextafter(fmin(n.lo / d.lo, n.lo / d.hi), -INFINITY),
                      nextafter(fmax(n.hi / d.lo, n.hi / d.hi), INFINITY)};
}

static bool grow(zog_projection *box, const float *m, const float p[3])
{
    interval w = clip_coordinate(m + 3, p);
    if (!(w.lo > 0) || !isfinite(w.hi))
        return false;
    for (unsigned i = 0; i < 3; ++i) {
        interval clip = clip_coordinate(m + i, p);
        if (!isfinite(clip.lo) || !isfinite(clip.hi))
            return false;
        interval ndc = divide_positive(clip, w);
        if (!isfinite(ndc.lo) || !isfinite(ndc.hi))
            return false;
        box->lo[i] = fmin(box->lo[i], ndc.lo);
        box->hi[i] = fmax(box->hi[i], ndc.hi);
    }
    return box->lo[2] > -1;
}

static bool outside(const zog_projection *box)
{
    for (unsigned i = 0; i < 3; ++i)
        if (box->hi[i] < -1 || box->lo[i] > 1)
            return true;
    return false;
}

zog_projection zog_project(const zog_prepared *view, const struct zcol_aabb *bounds)
{
    float lo[3], hi[3];
    axes(bounds, lo, hi);
    zog_projection box = {.lo = {INFINITY, INFINITY, INFINITY},
                          .hi = {-INFINITY, -INFINITY, -INFINITY}};
    for (unsigned i = 0; i < 8; ++i) {
        float p[] = {i & 1 ? hi[0] : lo[0], i & 2 ? hi[1] : lo[1],
                     i & 4 ? hi[2] : lo[2]};
        if (!grow(&box, view->view->view_proj, p))
            return box;
    }
    if (outside(&box)) {
        /* Also require the frustum test on the world-space bounds to reject. */
        if (view->frustum_valid &&
            zrender_frustum_test_aabb(&view->frustum, lo, hi) == ZRENDER_CULL_OUT)
            box.visibility = ZOG_FRUSTUM_CULLED;
    } else {
        box.sampleable = true;
    }
    return box;
}

static uint32_t texel(double ndc, uint32_t dim, double direction)
{
    double unit = nextafter(1 + ndc, direction) * 0.5;
    double coordinate = nextafter(unit * dim, direction);
    if (coordinate <= 0)
        return 0;
    if (coordinate >= dim)
        return dim - 1;
    return (uint32_t)coordinate;
}

typedef struct {
    uint32_t x0, x1, y0, y1;
    unsigned level;
} tile_rect;

static tile_rect select_tiles(const zog_hiz *hiz, const zog_projection *box)
{
    for (unsigned i = 0; i < hiz->levels; ++i) {
        uint32_t w = hiz->width[i], h = hiz->height[i];
        tile_rect tiles = {texel(box->lo[0], w, -INFINITY), texel(box->hi[0], w, INFINITY),
                           texel(box->lo[1], h, -INFINITY), texel(box->hi[1], h, INFINITY), i};
        if (tiles.x1 - tiles.x0 <= 1 && tiles.y1 - tiles.y0 <= 1)
            return tiles;
    }
    return (tile_rect){0};
}

static enum zcontract_err sample_tiles(const zog_hiz *hiz, tile_rect r,
                                      float nearest, zog_visibility *out)
{
    bool hidden = true;
    for (uint32_t y = r.y0; y <= r.y1; ++y) {
        for (uint32_t x = r.x0; x <= r.x1; ++x) {
            float d = hiz->data[r.level][(size_t)y * hiz->width[r.level] + x];
            if (!zog_depth_valid(d))
                return ZCONTRACT_OUT_OF_RANGE;
            hidden &= hiz->reverse ? nearest < d : nearest > d;
        }
    }
    *out = hidden ? ZOG_HIZ_CULLED : ZOG_VISIBLE;
    return ZCONTRACT_OK;
}

enum zcontract_err zog_sample(const zog_hiz *hiz, const zog_projection *box,
                              zog_visibility *out)
{
    *out = box->visibility;
    if (!box->sampleable)
        return ZCONTRACT_OK;
    /* Preserve ties at buffer precision, including reverse depth stored
     * as the complement of rounded standard depth. */
    float standard = nextafterf((float)(nextafter(1 + box->lo[2], -INFINITY) * 0.5),
                                -INFINITY);
    float nearest = standard;
    if (hiz->reverse) {
        float direct = (float)(nextafter(1 - box->lo[2], INFINITY) * 0.5);
        nearest = nextafterf(fmaxf(direct, 1.0f - standard), INFINITY);
    }
    return sample_tiles(hiz, select_tiles(hiz, box), nearest, out);
}

enum zcontract_err zog_test_aabb(const zog_view *view, const struct zcol_aabb *box,
                                 zog_visibility *out)
{
    if (!out || !box)
        return ZCONTRACT_INVALID_ARG;
    zog_prepared input;
    enum zcontract_err err = zog_prepare(view, &input);
    if (err != ZCONTRACT_OK)
        return err;
    zog_span bounds = {box, sizeof(*box)}, result = {out, sizeof(*out)};
    if (zog_overlap(bounds, result))
        return ZCONTRACT_INVALID_ARG;
    for (unsigned i = 0; i < 4; ++i)
        if (zog_overlap(input.spans[i], result) || zog_overlap(input.spans[i], bounds))
            return ZCONTRACT_INVALID_ARG;
    if (!zog_bounds_valid(box))
        return ZCONTRACT_OUT_OF_RANGE;
    zog_visibility visible;
    zog_projection p = zog_project(&input, box);
    err = zog_sample(view->hiz, &p, &visible);
    if (err == ZCONTRACT_OK)
        *out = visible;
    return err;
}
