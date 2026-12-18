/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbs_internal.h"

#include <math.h>
#include <stdint.h>

int zbs_num(float x)
{
    return isfinite(x) ? ZBS_OK : ZBS_ERR_NAN;
}
int zbs_camera_ok(double x, double y, double z, double time)
{
    if (!isfinite(x) || !isfinite(y) || !isfinite(z) || !isfinite(time))
        return ZBS_ERR_NAN;
    if (fabs(x) > 1.0e6 || fabs(y) > 1.0e6 || fabs(z) > 1.0e6 || fabs(time) > 1.0e6)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}
static int ordered(float lo, float hi)
{
    int st = zbs_num(lo);
    if (st)
        return st;
    st = zbs_num(hi);
    if (st)
        return st;
    if (lo > hi)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}
static int unit01(float x)
{
    int st = zbs_num(x);
    if (st)
        return st;
    if (x < 0.f || x > 1.f)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int band(float x, float lo, float hi)
{
    int st = zbs_num(x);
    if (st)
        return st;
    if (x < lo || x > hi)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int positive_open(float x, float hi)
{
    int st = zbs_num(x);
    if (st)
        return st;
    if (!(x > 0.f) || x > hi)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int species_habitat(const struct zvg_species *sp)
{
    int st;
    if (sp->kind >= ZVG_KIND_COUNT)
        return ZBS_ERR_RANGE;
    st = ordered(sp->alt_min, sp->alt_max);
    if (st)
        return st;
    st = band(sp->slope_max_deg, 0.f, 90.f);
    if (st)
        return st;
    st = ordered(sp->moisture_lo, sp->moisture_hi);
    if (st)
        return st;
    return unit01(sp->moisture_weight);
}

static int species_shape(const struct zvg_species *sp)
{
    int st = band(sp->clearance, 0.05f, 10000.f);
    if (st)
        return st;
    st = ordered(sp->scale_min, sp->scale_max);
    if (st)
        return st;
    st = positive_open(sp->scale_min, 10000.f);
    if (st)
        return st;
    if (sp->scale_max > 10000.f)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int species_motion(const struct zvg_species *sp)
{
    int st = band(sp->yaw_amp, 0.f, 6.28318530718f);
    if (st)
        return st;
    st = band(sp->tilt_amp, 0.f, 6.28318530718f);
    if (st)
        return st;
    st = unit01(sp->stiffness);
    if (st)
        return st;
    st = band(sp->lod_fade, 0.05f, 1000000.f);
    if (st)
        return st;
    return unit01(sp->density);
}

static int species_one(const struct zvg_species *sp)
{
    int st = species_habitat(sp);
    if (st)
        return st;
    st = species_shape(sp);
    if (st)
        return st;
    return species_motion(sp);
}

static int species_set(const struct zvg_species *sp, uint32_t n)
{
    float mn, mx;
    uint32_t i;
    if (!sp)
        return ZBS_ERR_NULL;
    if (!n || n > ZVG_SPECIES_MAX)
        return ZBS_ERR_RANGE;
    for (i = 0; i < n; i++) {
        int st = species_one(&sp[i]);
        if (st)
            return st;
    }
    mn = mx = sp[0].clearance;
    for (i = 1; i < n; i++) {
        if (sp[i].clearance < mn)
            mn = sp[i].clearance;
        if (sp[i].clearance > mx)
            mx = sp[i].clearance;
    }
    if (mx > mn * 33.f)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int radii_num(const struct zbs_radii *r)
{
    if (!isfinite(r->full_m) || !isfinite(r->mid_m) || !isfinite(r->low_m))
        return ZBS_ERR_NAN;
    if (!isfinite(r->impostor_m) || !isfinite(r->hysteresis_m))
        return ZBS_ERR_NAN;
    return ZBS_OK;
}

static int radii_order(const struct zbs_radii *r)
{
    if (!(r->full_m > 0.f) || !(r->mid_m > r->full_m))
        return ZBS_ERR_RANGE;
    if (!(r->low_m > r->mid_m) || !(r->impostor_m > r->low_m))
        return ZBS_ERR_RANGE;
    if (!(r->hysteresis_m >= 0.f) || (double)r->impostor_m + r->hysteresis_m > 1000000.0)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int biome_ok(const struct zbio_world_cfg *c)
{
    if (!isfinite(c->scale_m) || !isfinite(c->sea_level))
        return ZBS_ERR_NAN;
    if (!isfinite(c->temp_lapse_rate) || !isfinite(c->river_threshold))
        return ZBS_ERR_NAN;
    if (!(c->scale_m > 0.f) || fabsf(c->sea_level) > 1.f)
        return ZBS_ERR_RANGE;
    if (c->temp_lapse_rate < 0.f || c->river_threshold < 0.f || c->river_threshold > 1.f)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int shape_num(const struct zbs_world *w)
{
    int st = zbs_num(w->tile_m);
    if (st)
        return st;
    st = zbs_num(w->spacing_m);
    if (st)
        return st;
    return zbs_num(w->sea_level);
}

static int shape_range(const struct zbs_world *w)
{
    float cover;
    if (!(w->tile_m >= 1.f) || w->tile_m > 10000.f)
        return ZBS_ERR_RANGE;
    if (!(w->spacing_m > 0.f) || w->spacing_m > 1000.f)
        return ZBS_ERR_RANGE;
    if (!w->cells || w->cells > 256u)
        return ZBS_ERR_RANGE;
    if (w->cells > 65536u / w->cells)
        return ZBS_ERR_RANGE;
    cover = (float)w->cells * w->spacing_m;
    if (fabsf(cover - w->tile_m) > 0.01f)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

static int limits_ok(const struct zbs_world *w)
{
    int st = zbs_num(w->alpine_height_m);
    if (st)
        return st;
    st = zbs_num(w->steep_deg);
    if (st)
        return st;
    st = unit01(w->fertility_min);
    if (st)
        return st;
    if (w->steep_deg < 0.f || w->steep_deg > 90.f)
        return ZBS_ERR_RANGE;
    return ZBS_OK;
}

int zbs_world_ok(const struct zbs_world *world)
{
    int st;
    if (!world)
        return ZBS_ERR_NULL;
    st = shape_num(world);
    if (st)
        return st;
    st = shape_range(world);
    if (st)
        return st;
    st = radii_num(&world->radii);
    if (st)
        return st;
    st = radii_order(&world->radii);
    if (st)
        return st;
    st = biome_ok(&world->biome);
    if (st)
        return st;
    st = limits_ok(world);
    if (st)
        return st;
    if (!ztr_valid(world->terrain) || !ztr_finite(world->terrain))
        return ZBS_ERR_RANGE;
    return species_set(world->species, world->species_count);
}

static int caps_ok(const struct zbs_buffers *b)
{
    if (!b->tile_cap || b->tile_cap > ZBS_TILE_MAX)
        return ZBS_ERR_CAPACITY;
    if (!b->instance_cap || !b->cell_cap || !b->scatter_cap)
        return ZBS_ERR_CAPACITY;
    if (!b->grid_stride || !b->grid_rows || !b->grid_slots)
        return ZBS_ERR_CAPACITY;
    if (b->mesh_cap < ZBS_MESH_COUNT)
        return ZBS_ERR_CAPACITY;
    return ZBS_OK;
}

static int grid_fit(const struct zbs_world *w, const struct zbs_buffers *b)
{
    float mn = w->species[0].clearance;
    float extent, need_f;
    uint32_t i, need;
    uint32_t cells = w->cells * w->cells;
    if (b->cell_cap < cells)
        return ZBS_ERR_CAPACITY;
    if (b->grid_slots < b->scatter_cap)
        return ZBS_ERR_CAPACITY;
    if (b->grid_stride > 1048576u || b->grid_rows > 1048576u / b->grid_stride)
        return ZBS_ERR_RANGE;
    if (b->scatter_cap > 1048576u)
        return ZBS_ERR_RANGE;
    for (i = 1; i < w->species_count; i++) {
        if (w->species[i].clearance < mn)
            mn = w->species[i].clearance;
    }
    extent = (float)w->cells * w->spacing_m;
    need_f = ceilf(extent / mn) + 2.f;
    if (need_f > 1048576.f)
        return ZBS_ERR_RANGE;
    need = (uint32_t)need_f;
    if (b->grid_stride < need || b->grid_rows < need)
        return ZBS_ERR_CAPACITY;
    return ZBS_OK;
}

struct zbs_span {
    const void *ptr;
    size_t bytes;
};

static int span_pair(const struct zbs_span *a, const struct zbs_span *b)
{
    uintptr_t as, ae, bs, be;
    if (!a->ptr || !a->bytes || !b->ptr || !b->bytes)
        return ZBS_ERR_NULL;
    as = (uintptr_t)a->ptr;
    bs = (uintptr_t)b->ptr;
    if (a->bytes > SIZE_MAX - as || b->bytes > SIZE_MAX - bs)
        return ZBS_ERR_RANGE;
    ae = as + a->bytes;
    be = bs + b->bytes;
    if (as < be && bs < ae)
        return ZBS_ERR_ALIAS;
    return ZBS_OK;
}

static int spans_ok(const struct zbs_span *span, uint32_t n)
{
    uint32_t i, j;
    for (i = 0; i < n; i++) {
        for (j = 0; j < i; j++) {
            int st = span_pair(&span[i], &span[j]);
            if (st)
                return st;
        }
        if (!span[i].ptr || !span[i].bytes)
            return ZBS_ERR_NULL;
    }
    return ZBS_OK;
}

static void push_span(struct zbs_span *span, uint32_t *n, const void *ptr, size_t bytes)
{
    span[*n].ptr = ptr;
    span[*n].bytes = bytes;
    (*n)++;
}

static int collect_spans(const struct zbs_world *w, const struct zbs_buffers *b,
                         struct zbs_span *span, uint32_t *n)
{
    uint32_t cells = w->cells * w->cells;
    size_t grid_n = (size_t)b->grid_stride * b->grid_rows;
    *n = 0;
    push_span(span, n, b->tiles, b->tile_cap * sizeof *b->tiles);
    push_span(span, n, b->instances, b->instance_cap * sizeof *b->instances);
    push_span(span, n, b->height, cells * sizeof *b->height);
    push_span(span, n, b->normal_y, cells * sizeof *b->normal_y);
    push_span(span, n, b->moisture, cells * sizeof *b->moisture);
    push_span(span, n, b->biome, cells * sizeof *b->biome);
    push_span(span, n, b->scatter, b->scatter_cap * sizeof *b->scatter);
    push_span(span, n, b->grid_head, grid_n * sizeof *b->grid_head);
    push_span(span, n, b->grid_next, b->grid_slots * sizeof *b->grid_next);
    push_span(span, n, b->ix, b->instance_cap * sizeof *b->ix);
    push_span(span, n, b->iy, b->instance_cap * sizeof *b->iy);
    push_span(span, n, b->iz, b->instance_cap * sizeof *b->iz);
    push_span(span, n, b->ir, b->instance_cap * sizeof *b->ir);
    push_span(span, n, b->mesh_id, b->instance_cap * sizeof *b->mesh_id);
    push_span(span, n, b->material_id, b->instance_cap * sizeof *b->material_id);
    push_span(span, n, b->clusters, b->tile_cap * sizeof *b->clusters);
    push_span(span, n, b->cluster_start, (b->tile_cap + 1u) * sizeof *b->cluster_start);
    push_span(span, n, b->geometry, b->mesh_cap * 4u * sizeof *b->geometry);
    push_span(span, n, w->species, w->species_count * sizeof *w->species);
    push_span(span, n, w->terrain.height, w->terrain.n * w->terrain.n * sizeof(double));
    return spans_ok(span, *n);
}

int zbs_buffers_ok(const struct zbs_world *world, const struct zbs_buffers *buffers)
{
    struct zbs_span span[24];
    uint32_t count = 0;
    int st;
    if (!buffers)
        return ZBS_ERR_NULL;
    st = caps_ok(buffers);
    if (st)
        return st;
    st = grid_fit(world, buffers);
    if (st)
        return st;
    return collect_spans(world, buffers, span, &count);
}
