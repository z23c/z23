/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvegagen_internal.h"

#include <math.h>

static int zvg_class(float x)
{
    if (x != x) return ZVG_ERR_NAN;
    if (x > 1.0e20f || x < -1.0e20f) return ZVG_ERR_OVERFLOW;
    return ZVG_OK;
}

static int zvg_ordered(float lo, float hi)
{
    int st = zvg_class(lo);
    if (st) return st;
    st = zvg_class(hi);
    if (st) return st;
    if (lo > hi) return ZVG_ERR_RANGE;
    return ZVG_OK;
}

static int zvg_closed01(float x)
{
    int st = zvg_class(x);
    if (st) return st;
    if (x < 0.f || x > 1.f) return ZVG_ERR_RANGE;
    return ZVG_OK;
}

static int zvg_positive(float x, float lo, float hi)
{
    int st = zvg_class(x);
    if (st) return st;
    if (!(x >= lo) || x > hi) return ZVG_ERR_RANGE;
    return ZVG_OK;
}

static int zvg_slope_ok(float deg)
{
    int st = zvg_class(deg);
    if (st) return st;
    if (deg < 0.f || deg > 90.f) return ZVG_ERR_RANGE;
    return ZVG_OK;
}

static int zvg_amp_ok(float rad)
{
    int st = zvg_class(rad);
    if (st) return st;
    if (rad < 0.f || rad > 6.283185307179586f) return ZVG_ERR_RANGE;
    return ZVG_OK;
}

static int zvg_scale_ok(const struct zvg_species *sp)
{
    int st = zvg_ordered(sp->scale_min, sp->scale_max);
    if (st) return st;
    if (!(sp->scale_min > 0.f)) return ZVG_ERR_RANGE;
    if (sp->scale_max > 10000.f) return ZVG_ERR_RANGE;
    return ZVG_OK;
}

int zvg_species_ok(const struct zvg_species *sp)
{
    int st;
    if (sp->kind >= ZVG_KIND_COUNT) return ZVG_ERR_RANGE;
    st = zvg_ordered(sp->alt_min, sp->alt_max);
    if (st) return st;
    st = zvg_slope_ok(sp->slope_max_deg);
    if (st) return st;
    st = zvg_ordered(sp->moisture_lo, sp->moisture_hi);
    if (st) return st;
    st = zvg_closed01(sp->moisture_weight);
    if (st) return st;
    st = zvg_positive(sp->clearance, 0.05f, 10000.f);
    if (st) return st;
    st = zvg_scale_ok(sp);
    if (st) return st;
    st = zvg_amp_ok(sp->yaw_amp);
    if (st) return st;
    st = zvg_amp_ok(sp->tilt_amp);
    if (st) return st;
    st = zvg_closed01(sp->stiffness);
    if (st) return st;
    st = zvg_positive(sp->lod_fade, 0.05f, 1.0e6f);
    if (st) return st;
    return zvg_closed01(sp->density);
}

int zvg_species_all(const struct zvg_species *sp, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        int st = zvg_species_ok(&sp[i]);
        if (st) return st;
    }
    return ZVG_OK;
}

static int zvg_tile_ptrs(const struct zvg_tile *t)
{
    if (!t->height || !t->normal_y) return ZVG_ERR_NULL;
    if (!t->moisture || !t->biome) return ZVG_ERR_NULL;
    return ZVG_OK;
}

int zvg_tile_shape(const struct zvg_tile *t, uint32_t *n_out)
{
    int st = zvg_class(t->spacing);
    if (st) return st;
    st = zvg_class(t->sea_level);
    if (st) return st;
    st = zvg_class(t->origin_x);
    if (st) return st;
    st = zvg_class(t->origin_z);
    if (st) return st;
    if (!(t->spacing > 0.f) || t->spacing > 10000.f) return ZVG_ERR_RANGE;
    if (t->width == 0u || t->depth == 0u) return ZVG_ERR_RANGE;
    if (t->width > ZVG_SAMPLES_MAX) return ZVG_ERR_OVERFLOW;
    if (t->depth > ZVG_SAMPLES_MAX / t->width) return ZVG_ERR_OVERFLOW;
    st = zvg_tile_ptrs(t);
    if (st) return st;
    *n_out = t->width * t->depth;
    return ZVG_OK;
}

static int zvg_sample(const struct zvg_tile *t, uint32_t i)
{
    int st = zvg_class(t->height[i]);
    float ny;
    if (st) return st;
    ny = t->normal_y[i];
    st = zvg_class(ny);
    if (st) return st;
    if (ny < -1.f || ny > 1.f) return ZVG_ERR_RANGE;
    return zvg_class(t->moisture[i]);
}

int zvg_tile_values(const struct zvg_tile *t, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        int st = zvg_sample(t, i);
        if (st) return st;
    }
    return ZVG_OK;
}

float zvg_cos_lim(float deg)
{
    return fmaxf(0.f, cosf(deg * (3.141592653589793f / 180.f)));
}

int zvg_accept(const struct zvg_species *sp, float cos_lim, float sea,
               float h, float ny, float moist, uint16_t biome, uint64_t roll)
{
    float factor = 1.f;
    float u;
    if (h < sea || ny < 0.f) return 0;
    if (h < sp->alt_min || h > sp->alt_max) return 0;
    if (ny < cos_lim) return 0;
    if (biome >= 32u) return 0;
    if ((sp->biome_mask & (1u << biome)) == 0u) return 0;
    if (moist < sp->moisture_lo || moist > sp->moisture_hi)
        factor = 1.f - sp->moisture_weight;
    u = zvg_unit(roll);
    if (u >= zvg_mul(sp->density, factor)) return 0;
    return 1;
}

float zvg_sep(uint8_t ka, float ca, uint8_t kb, float cb)
{
    if (ka == ZVG_KIND_GRASS && kb == ZVG_KIND_GRASS)
        return ca > cb ? ca : cb;
    if (ka == ZVG_KIND_GRASS) return cb;
    if (kb == ZVG_KIND_GRASS) return ca;
    return ca > cb ? ca : cb;
}
