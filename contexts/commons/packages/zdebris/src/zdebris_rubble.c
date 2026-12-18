/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris_int.h"

#include "zdebris_rng.h"

#include <string.h>

static void zdb_disk(struct zdb_pcg32 *rng, float spread, float *ox, float *oy)
{
    double limit = zdb_sq((double)spread);
    uint32_t n;
    for (n = 0; n < 24; n++) {
        float x = zdb_lerp(-spread, spread, zdb_u01(rng));
        float y = zdb_lerp(-spread, spread, zdb_u01(rng));
        if (zdb_dot2((double)x, (double)y) <= limit) {
            *ox = x;
            *oy = y;
            return;
        }
    }
    *ox = 0.f;
    *oy = 0.f;
}

static int zdb_frac_sizes(const struct zdb_fracture *c)
{
    if (!zdb_finite(c->size_min) || !zdb_finite(c->size_max)) return 0;
    if (!(c->size_min >= 0.01f)) return 0;
    if (c->size_max < c->size_min || c->size_max > 4096.f) return 0;
    if (!zdb_finite(c->exponent) || c->exponent < 0.25f) return 0;
    if (c->exponent > 8.f) return 0;
    if (!zdb_finite(c->spread) || !(c->spread > 0.f)) return 0;
    if (c->spread > c->size_max * 20000.f) return 0;
    return 1;
}

static int zdb_frac_place(const struct zdb_fracture *c)
{
    float lim = c->size_min * 8000.f;
    if (!zdb_v3_finite(c->origin) || !zdb_v3_finite(c->normal)) return 0;
    if (c->origin.x < -lim || c->origin.x > lim) return 0;
    if (c->origin.y < -lim || c->origin.y > lim) return 0;
    if (c->origin.z < -lim || c->origin.z > lim) return 0;
    if (c->spread > lim) return 0;
    return 1;
}

static int zdb_frac_ok(const struct zdb_fracture *c, uint32_t cap,
                       const struct zdb_grid3 *g)
{
    if (!c || !g) return 0;
    if (c->tries < 1 || c->tries > ZDB_TRIES_MAX) return 0;
    if (cap < 1 || cap > ZDB_CAP_MAX) return 0;
    if (!zdb_frac_sizes(c) || !zdb_frac_place(c)) return 0;
    if (g->slot_cap < cap || g->slot_cap > ZDB_CAP_MAX) return 0;
    return 1;
}

static int zdb_frac_ptrs(const struct zdb_rubble *out, const struct zdb_grid3 *g)
{
    if (!out || !g) return 0;
    if (!g->head || !g->next) return 0;
    return 1;
}

static int zdb_one(struct zdb_pcg32 *rng, const struct zdb_fracture *cfg,
                   const struct zdb_v3 *axis, const struct zdb_v3 *t,
                   const struct zdb_v3 *b, struct zdb_rubble *out,
                   uint32_t count, struct zdb_grid3 *grid)
{
    float ox, oy, radius;
    struct zdb_v3 q;
    struct zdb_rubble item;
    zdb_disk(rng, cfg->spread, &ox, &oy);
    radius = zdb_lerp(cfg->size_min, cfg->size_max,
                      zdb_unit_pow(zdb_u01(rng), cfg->exponent));
    if (radius < cfg->size_min) radius = cfg->size_min;
    if (radius > cfg->size_max) radius = cfg->size_max;
    q.x = zdb_madd(t->x, ox, zdb_madd(b->x, oy, cfg->origin.x));
    q.y = zdb_madd(t->y, ox, zdb_madd(b->y, oy, cfg->origin.y));
    q.z = zdb_madd(t->z, ox, zdb_madd(b->z, oy, cfg->origin.z));
    if (!zdb_grid3_rubble_ok(grid, out, q, radius)) return 0;
    memset(&item, 0, sizeof item);
    item.position = q;
    item.axis = *axis;
    item.radius = radius;
    item.yaw = zdb_u01(rng);
    out[count] = item;
    if (!zdb_grid3_add(grid, q.x, q.y, q.z, count)) return -1;
    return 1;
}

static int zdb_frac_run(const struct zdb_fracture *cfg, struct zdb_rubble *out,
                        uint32_t cap, struct zdb_grid3 *grid, uint32_t *out_count)
{
    struct zdb_pcg32 rng;
    struct zdb_v3 axis, tangent, bitangent;
    float inv = 0.5f / cfg->size_max;
    uint32_t count = 0;
    uint32_t misses = 0;
    zdb_seed(&rng, cfg->seed);
    if (!zdb_unit3(cfg->normal, &axis)) return 0;
    zdb_basis(axis, &tangent, &bitangent);
    if (!zdb_grid3_prepare(grid, cfg->origin.x - cfg->spread,
                           cfg->origin.y - cfg->spread,
                           cfg->origin.z - cfg->spread, inv))
        return 0;
    while (count < cap && misses < cfg->tries) {
        int rc = zdb_one(&rng, cfg, &axis, &tangent, &bitangent, out, count,
                         grid);
        if (rc < 0) return 0;
        if (rc == 0) misses++;
        else {
            count++;
            misses = 0;
        }
    }
    if (count == 0) return 0;
    *out_count = count;
    return 1;
}

static int zdb_frac_alias(const struct zdb_rubble *out, uint32_t cap,
                          const struct zdb_grid3 *grid, const uint32_t *out_count)
{
    struct zdb_span s[4];
    size_t ob = cap <= ZDB_CAP_MAX ? (size_t)cap * sizeof *out : 0;
    size_t hb = 0;
    size_t nb = 0;
    if (grid && grid->cells <= ZDB_CELLS_MAX)
        hb = (size_t)grid->cells * sizeof(uint32_t);
    if (grid && grid->slot_cap <= ZDB_CAP_MAX)
        nb = (size_t)grid->slot_cap * sizeof(uint32_t);
    s[0] = (struct zdb_span){out, ob};
    s[1] = (struct zdb_span){grid ? grid->head : NULL, hb};
    s[2] = (struct zdb_span){grid ? grid->next : NULL, nb};
    s[3] = (struct zdb_span){out_count, sizeof *out_count};
    return zdb_any_overlap(s, 4);
}

bool zdb_scatter_rubble(const struct zdb_fracture *cfg, struct zdb_rubble *out,
                        uint32_t cap, struct zdb_grid3 *grid, uint32_t *out_count)
{
    if (!out_count) return 0;
    if (zdb_frac_alias(out, cap, grid, out_count)) return 0;
    if (!zdb_frac_ptrs(out, grid)) {
        *out_count = 0;
        return 0;
    }
    if (!zdb_frac_ok(cfg, cap, grid)) {
        *out_count = 0;
        return 0;
    }
    if (!zdb_frac_run(cfg, out, cap, grid, out_count)) {
        *out_count = 0;
        return 0;
    }
    return 1;
}
