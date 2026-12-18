/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris_int.h"

#include "zdebris_rng.h"

#include <string.h>

static int zdb_range_ok(float a, float b)
{
    if (!zdb_finite(a) || !zdb_finite(b)) return 0;
    if (b < a) return 0;
    return 1;
}

static int zdb_foliage_cfg_ok(const struct zdb_foliage_cfg *c)
{
    if (!c) return 0;
    if (!zdb_finite(c->min_up) || c->min_up < -1.f || c->min_up > 1.f)
        return 0;
    if (!zdb_range_ok(c->elev_min, c->elev_max)) return 0;
    if (!zdb_range_ok(c->moisture_min, c->moisture_max)) return 0;
    if (!zdb_range_ok(c->scale_min, c->scale_max)) return 0;
    if (!(c->scale_min > 0.f)) return 0;
    if (!zdb_finite(c->radius) || c->radius < 0.01f) return 0;
    if (c->radius > 4096.f) return 0;
    return 1;
}

static int zdb_site_ok(const struct zdb_site *s, float radius)
{
    float lim = radius * 8000.f;
    if (!zdb_v3_finite(s->position) || !zdb_v3_finite(s->normal)) return 0;
    if (!zdb_finite(s->elevation) || !zdb_finite(s->moisture)) return 0;
    if (s->position.x < -lim || s->position.x > lim) return 0;
    if (s->position.z < -lim || s->position.z > lim) return 0;
    return 1;
}

static int zdb_sites_ok(const struct zdb_site *s, uint32_t n, float radius)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (!zdb_site_ok(&s[i], radius)) return 0;
    }
    return 1;
}

static int zdb_masked(const struct zdb_foliage_cfg *c, const struct zdb_site *s,
                      struct zdb_v3 *up)
{
    if (!zdb_unit3(s->normal, up)) return 0;
    if (up->y < c->min_up) return 0;
    if (s->elevation < c->elev_min) return 0;
    if (s->elevation > c->elev_max) return 0;
    if (s->moisture < c->moisture_min) return 0;
    if (s->moisture > c->moisture_max) return 0;
    return 1;
}

static int zdb_foliage_room(const struct zdb_grid2 *g, const struct zdb_foliage *out,
                            float x, float z, double min_d2)
{
    int oy, ox;
    for (oy = -1; oy <= 1; oy++) {
        for (ox = -1; ox <= 1; ox++) {
            uint32_t i, steps = 0;
            if (!zdb_grid2_bucket(g, x, z, ox, oy, &i)) return 0;
            for (; i != UINT32_MAX; i = g->next[i]) {
                double dx = (double)out[i].position.x - (double)x;
                double dz = (double)out[i].position.z - (double)z;
                if (steps >= g->slot_cap) return 0;
                steps++;
                if (zdb_dot2(dx, dz) < min_d2) return 0;
            }
        }
    }
    return 1;
}

static int zdb_foliage_emit(struct zdb_pcg32 *rng, const struct zdb_foliage_cfg *cfg,
                            const struct zdb_site *site, struct zdb_v3 up,
                            struct zdb_foliage *out, uint32_t count,
                            struct zdb_grid2 *grid)
{
    struct zdb_foliage item;
    memset(&item, 0, sizeof item);
    item.position = site->position;
    item.up = up;
    item.scale = zdb_lerp(cfg->scale_min, cfg->scale_max, zdb_u01(rng));
    item.wind_phase = zdb_u01(rng);
    item.variant = zdb_pcg32_next(rng) & 3u;
    out[count] = item;
    if (!zdb_grid2_add(grid, item.position.x, item.position.z, count)) return 0;
    return 1;
}

static int zdb_foliage_run(const struct zdb_foliage_cfg *cfg,
                           const struct zdb_site *sites, uint32_t site_count,
                           struct zdb_foliage *out, uint32_t cap,
                           struct zdb_grid2 *grid, uint32_t *out_count)
{
    struct zdb_pcg32 rng;
    double rr = zdb_sq((double)cfg->radius);
    float origin = -cfg->radius * 8000.f;
    uint32_t count = 0;
    uint32_t i;
    zdb_seed(&rng, cfg->seed);
    if (!zdb_grid2_prepare(grid, origin, origin, 1.f / cfg->radius)) return 0;
    for (i = 0; i < site_count && count < cap; i++) {
        struct zdb_v3 up;
        if (!zdb_masked(cfg, &sites[i], &up)) continue;
        if (!zdb_foliage_room(grid, out, sites[i].position.x,
                              sites[i].position.z, rr))
            continue;
        if (!zdb_foliage_emit(&rng, cfg, &sites[i], up, out, count, grid))
            return 0;
        count++;
    }
    *out_count = count;
    return 1;
}

static int zdb_foliage_caps(uint32_t site_count, uint32_t cap,
                            const struct zdb_grid2 *grid)
{
    if (cap < 1 || cap > ZDB_CAP_MAX) return 0;
    if (site_count > ZDB_SITES_MAX) return 0;
    if (grid->slot_cap < cap || grid->slot_cap > ZDB_CAP_MAX) return 0;
    return 1;
}

static int zdb_foliage_ready(const struct zdb_foliage_cfg *cfg,
                             const struct zdb_site *sites, uint32_t site_count,
                             const struct zdb_foliage *out, uint32_t cap,
                             const struct zdb_grid2 *grid)
{
    if (!cfg || !out || !grid) return 0;
    if (!grid->head || !grid->next) return 0;
    if (site_count > 0 && !sites) return 0;
    if (!zdb_foliage_caps(site_count, cap, grid)) return 0;
    if (!zdb_foliage_cfg_ok(cfg)) return 0;
    if (site_count > 0 && !zdb_sites_ok(sites, site_count, cfg->radius)) return 0;
    return 1;
}

static int zdb_foliage_alias(const struct zdb_site *sites, uint32_t site_count,
                             const struct zdb_foliage *out, uint32_t cap,
                             const struct zdb_grid2 *grid,
                             const uint32_t *out_count)
{
    struct zdb_span s[5];
    size_t sb = site_count <= ZDB_SITES_MAX ? (size_t)site_count * sizeof *sites : 0;
    size_t ob = cap <= ZDB_CAP_MAX ? (size_t)cap * sizeof *out : 0;
    size_t hb = 0;
    size_t nb = 0;
    if (grid && grid->cells <= ZDB_CELLS_MAX)
        hb = (size_t)grid->cells * sizeof(uint32_t);
    if (grid && grid->slot_cap <= ZDB_CAP_MAX)
        nb = (size_t)grid->slot_cap * sizeof(uint32_t);
    s[0] = (struct zdb_span){sites, sb};
    s[1] = (struct zdb_span){out, ob};
    s[2] = (struct zdb_span){grid ? grid->head : NULL, hb};
    s[3] = (struct zdb_span){grid ? grid->next : NULL, nb};
    s[4] = (struct zdb_span){out_count, sizeof *out_count};
    return zdb_any_overlap(s, 5);
}

bool zdb_place_foliage(const struct zdb_foliage_cfg *cfg,
                       const struct zdb_site *sites, uint32_t site_count,
                       struct zdb_foliage *out, uint32_t cap,
                       struct zdb_grid2 *grid, uint32_t *out_count)
{
    if (!out_count) return 0;
    if (zdb_foliage_alias(sites, site_count, out, cap, grid, out_count)) return 0;
    if (!zdb_foliage_ready(cfg, sites, site_count, out, cap, grid)) {
        *out_count = 0;
        return 0;
    }
    if (!zdb_foliage_run(cfg, sites, site_count, out, cap, grid, out_count)) {
        *out_count = 0;
        return 0;
    }
    return 1;
}
