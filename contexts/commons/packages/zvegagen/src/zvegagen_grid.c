/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvegagen_internal.h"

#include <math.h>

static int zvg_limits(const struct zvg_species *sp, uint32_t n,
                      float *mn, float *mx)
{
    uint32_t i;
    *mn = sp[0].clearance;
    *mx = sp[0].clearance;
    for (i = 1; i < n; i++) {
        if (sp[i].clearance < *mn) *mn = sp[i].clearance;
        if (sp[i].clearance > *mx) *mx = sp[i].clearance;
    }
    return ZVG_OK;
}

static int zvg_need_axis(float extent, float cell, uint32_t have, uint32_t *need)
{
    float n = ceilf(extent / cell);
    if (n > 100000.f) return ZVG_ERR_OVERFLOW;
    *need = (uint32_t)n + 2u;
    if (have < *need) return ZVG_ERR_CAPACITY;
    return ZVG_OK;
}

int zvg_cover_make(const struct zvg_request *req, uint32_t cap,
                   struct zvg_cover *c)
{
    const struct zvg_grid *g = &req->grid;
    float mn, mx, reach;
    uint32_t need_x = 0, need_z = 0;
    int st = zvg_limits(req->species, req->species_count, &mn, &mx);
    if (st) return st;
    if (g->slot_cap < cap) return ZVG_ERR_CAPACITY;
    if (g->stride == 0u || g->rows == 0u) return ZVG_ERR_RANGE;
    if (g->stride > 1048576u || g->rows > 1048576u / g->stride)
        return ZVG_ERR_OVERFLOW;
    if (g->slot_cap > 1048576u) return ZVG_ERR_OVERFLOW;
    c->cell = mn;
    c->origin_x = req->tile.origin_x;
    c->origin_z = req->tile.origin_z;
    st = zvg_need_axis((float)req->tile.width * req->tile.spacing, mn,
                       g->stride, &need_x);
    if (st) return st;
    st = zvg_need_axis((float)req->tile.depth * req->tile.spacing, mn,
                       g->rows, &need_z);
    if (st) return st;
    (void)need_x;
    (void)need_z;
    reach = ceilf(mx / mn) + 1.f;
    if (reach > 34.f) return ZVG_ERR_RANGE;
    c->reach = (int)reach;
    if (c->reach < 1) c->reach = 1;
    c->buckets = g->stride * g->rows;
    return ZVG_OK;
}

void zvg_grid_reset(const struct zvg_grid *g, uint32_t buckets)
{
    uint32_t i;
    for (i = 0; i < buckets; i++)
        g->head[i] = UINT32_MAX;
}

static int zvg_map(const struct zvg_cover *c, const struct zvg_grid *g,
                   float x, float z, int *bx, int *bz)
{
    float fx = floorf((x - c->origin_x) / c->cell);
    float fz = floorf((z - c->origin_z) / c->cell);
    if (fx < 0.f || fz < 0.f) return 0;
    if (fx >= (float)g->stride || fz >= (float)g->rows) return 0;
    *bx = (int)fx;
    *bz = (int)fz;
    return 1;
}

static int zvg_chain(const struct zvg_request *req, const struct zvg_instance *out,
                     uint32_t count, uint32_t bucket, uint32_t si, float x, float z)
{
    const struct zvg_species *sp = &req->species[si];
    const struct zvg_grid *g = &req->grid;
    uint32_t slot = g->head[bucket];
    uint32_t steps = 0;
    while (slot != UINT32_MAX) {
        float need;
        double dx, dz, lim;
        if (steps >= count || slot >= count) return 1;
        need = zvg_sep(sp->kind, sp->clearance, out[slot].kind,
                       req->species[out[slot].species].clearance);
        dx = (double)out[slot].x - (double)x;
        dz = (double)out[slot].z - (double)z;
        lim = (double)need;
        if (dx * dx + dz * dz < lim * lim) return 1;
        slot = g->next[slot];
        steps++;
    }
    return 0;
}

static int zvg_ring(const struct zvg_request *req, const struct zvg_instance *out,
                    uint32_t count, int bx, int bz, int dx, int dz,
                    uint32_t si, float x, float z)
{
    int nbx = bx + dx;
    int nbz = bz + dz;
    uint32_t bucket;
    if (nbx < 0 || nbz < 0) return 0;
    if ((uint32_t)nbx >= req->grid.stride) return 0;
    if ((uint32_t)nbz >= req->grid.rows) return 0;
    bucket = (uint32_t)nbz * req->grid.stride + (uint32_t)nbx;
    return zvg_chain(req, out, count, bucket, si, x, z);
}

int zvg_blocked(const struct zvg_request *req, const struct zvg_cover *c,
                const struct zvg_instance *out, uint32_t count,
                uint32_t si, float x, float z)
{
    int bx, bz, dx, dz;
    if (count == 0u) return 0;
    if (!zvg_map(c, &req->grid, x, z, &bx, &bz)) return 1;
    for (dz = -c->reach; dz <= c->reach; dz++) {
        for (dx = -c->reach; dx <= c->reach; dx++) {
            if (zvg_ring(req, out, count, bx, bz, dx, dz, si, x, z))
                return 1;
        }
    }
    return 0;
}

void zvg_insert(const struct zvg_grid *g, const struct zvg_cover *c,
                uint32_t slot, float x, float z)
{
    int bx, bz;
    uint32_t bucket;
    if (!zvg_map(c, g, x, z, &bx, &bz)) return;
    bucket = (uint32_t)bz * g->stride + (uint32_t)bx;
    g->next[slot] = g->head[bucket];
    g->head[bucket] = slot;
}
