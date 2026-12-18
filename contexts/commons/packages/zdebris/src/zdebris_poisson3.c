/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris_int.h"

#include "zdebris_rng.h"

static int zdb_annulus3(struct zdb_pcg32 *rng, struct zdb_v3 c, float radius,
                        struct zdb_v3 *out)
{
    double rr = zdb_sq((double)radius);
    uint32_t n;
    for (n = 0; n < 32; n++) {
        float dx = zdb_lerp(-2.f * radius, 2.f * radius, zdb_u01(rng));
        float dy = zdb_lerp(-2.f * radius, 2.f * radius, zdb_u01(rng));
        float dz = zdb_lerp(-2.f * radius, 2.f * radius, zdb_u01(rng));
        double d2 = zdb_dot3((double)dx, (double)dy, (double)dz);
        if (d2 < rr * 1.01) continue;
        if (d2 > rr * 4.0) continue;
        out->x = zdb_madd(1.f, dx, c.x);
        out->y = zdb_madd(1.f, dy, c.y);
        out->z = zdb_madd(1.f, dz, c.z);
        return 1;
    }
    return 0;
}

static int zdb_inside3(const struct zdb_box3 *b, struct zdb_v3 p)
{
    if (p.x < b->x0 || p.x > b->x1) return 0;
    if (p.y < b->y0 || p.y > b->y1) return 0;
    if (p.z < b->z0 || p.z > b->z1) return 0;
    return 1;
}

static int zdb_grow3(struct zdb_pcg32 *rng, const struct zdb_box3 *box,
                     float radius, double rr, struct zdb_v3 *pts,
                     uint32_t *count, uint32_t cap, uint32_t *active,
                     uint32_t *active_n, struct zdb_grid3 *grid, uint32_t tries)
{
    uint32_t slot, parent, k;
    if (*active_n == 0 || *count >= cap) return 0;
    slot = zdb_pcg32_next(rng) % *active_n;
    parent = active[slot];
    for (k = 0; k < tries; k++) {
        struct zdb_v3 q;
        if (!zdb_annulus3(rng, pts[parent], radius, &q)) continue;
        if (!zdb_inside3(box, q)) continue;
        if (!zdb_grid3_separated(grid, pts, q, rr)) continue;
        pts[*count] = q;
        if (!zdb_grid3_add(grid, q.x, q.y, q.z, *count)) return -1;
        active[*active_n] = *count;
        *active_n += 1;
        *count += 1;
        return 1;
    }
    *active_n -= 1;
    active[slot] = active[*active_n];
    return 0;
}

static int zdb_run3(const struct zdb_poisson3 *cfg, struct zdb_v3 *points,
                    uint32_t cap, uint32_t *active, struct zdb_grid3 *grid,
                    uint32_t *out_count)
{
    struct zdb_pcg32 rng;
    struct zdb_v3 first;
    double rr = zdb_sq((double)cfg->radius);
    uint32_t count = 1;
    uint32_t active_n = 1;
    zdb_seed(&rng, cfg->seed);
    first.x = zdb_lerp(cfg->box.x0, cfg->box.x1, zdb_u01(&rng));
    first.y = zdb_lerp(cfg->box.y0, cfg->box.y1, zdb_u01(&rng));
    first.z = zdb_lerp(cfg->box.z0, cfg->box.z1, zdb_u01(&rng));
    points[0] = first;
    if (!zdb_grid3_prepare(grid, cfg->box.x0, cfg->box.y0, cfg->box.z0,
                           1.f / cfg->radius))
        return 0;
    if (!zdb_grid3_add(grid, first.x, first.y, first.z, 0)) return 0;
    active[0] = 0;
    while (active_n > 0 && count < cap) {
        int grew = zdb_grow3(&rng, &cfg->box, cfg->radius, rr, points, &count,
                             cap, active, &active_n, grid, cfg->tries);
        if (grew < 0) return 0;
    }
    *out_count = count;
    return 1;
}

static int zdb_poisson3_ok(const struct zdb_poisson3 *cfg, uint32_t cap,
                           const struct zdb_grid3 *grid)
{
    if (!cfg || !grid) return 0;
    if (!zdb_finite(cfg->radius) || cfg->radius > 4096.f) return 0;
    if (cfg->tries < 1 || cfg->tries > ZDB_TRIES_MAX) return 0;
    if (cap < 1 || cap > ZDB_CAP_MAX) return 0;
    if (!zdb_axis_ok(cfg->box.x0, cfg->box.x1, cfg->radius)) return 0;
    if (!zdb_axis_ok(cfg->box.y0, cfg->box.y1, cfg->radius)) return 0;
    if (!zdb_axis_ok(cfg->box.z0, cfg->box.z1, cfg->radius)) return 0;
    if (grid->slot_cap < cap || grid->slot_cap > ZDB_CAP_MAX) return 0;
    return 1;
}

static int zdb_poisson3_ptrs(const struct zdb_v3 *points, const uint32_t *active,
                             const struct zdb_grid3 *grid)
{
    if (!points || !active || !grid) return 0;
    if (!grid->head || !grid->next) return 0;
    return 1;
}

static int zdb_poisson3_alias(const struct zdb_v3 *points, uint32_t cap,
                              const uint32_t *active,
                              const struct zdb_grid3 *grid,
                              const uint32_t *out_count)
{
    struct zdb_span s[5];
    size_t pb = cap <= ZDB_CAP_MAX ? (size_t)cap * sizeof *points : 0;
    size_t ab = cap <= ZDB_CAP_MAX ? (size_t)cap * sizeof *active : 0;
    size_t hb = 0;
    size_t nb = 0;
    if (grid && grid->cells <= ZDB_CELLS_MAX)
        hb = (size_t)grid->cells * sizeof(uint32_t);
    if (grid && grid->slot_cap <= ZDB_CAP_MAX)
        nb = (size_t)grid->slot_cap * sizeof(uint32_t);
    s[0] = (struct zdb_span){points, pb};
    s[1] = (struct zdb_span){active, ab};
    s[2] = (struct zdb_span){grid ? grid->head : NULL, hb};
    s[3] = (struct zdb_span){grid ? grid->next : NULL, nb};
    s[4] = (struct zdb_span){out_count, sizeof *out_count};
    return zdb_any_overlap(s, 5);
}

bool zdb_poisson_disk3(const struct zdb_poisson3 *cfg, struct zdb_v3 *points,
                       uint32_t cap, uint32_t *active, struct zdb_grid3 *grid,
                       uint32_t *out_count)
{
    if (!out_count) return 0;
    if (zdb_poisson3_alias(points, cap, active, grid, out_count)) return 0;
    if (!zdb_poisson3_ptrs(points, active, grid)) {
        *out_count = 0;
        return 0;
    }
    if (!zdb_poisson3_ok(cfg, cap, grid)) {
        *out_count = 0;
        return 0;
    }
    if (!zdb_run3(cfg, points, cap, active, grid, out_count)) {
        *out_count = 0;
        return 0;
    }
    return 1;
}
