/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris_int.h"
#include <math.h>

static int zdb_in_range(double t)
{
    if (t < -2000000000.0) return 0;
    if (t > 2000000000.0) return 0;
    return 1;
}

static int32_t zdb_floor_i32(double t)
{
    int32_t i = (int32_t)t;
    if ((double)i == t) return i;
    if (t < 0.0) return i - 1;
    return i;
}

static double zdb_rel(float v, float origin, float inv)
{
    volatile double d = (double)v - (double)origin;
    volatile double s = d * (double)inv;
    return s;
}

static int zdb_cell2(const struct zdb_grid2 *g, float x, float y, int32_t *ix,
                     int32_t *iy)
{
    double sx = zdb_rel(x, g->origin_x, g->inv_cell);
    double sy = zdb_rel(y, g->origin_y, g->inv_cell);
    if (!zdb_in_range(sx) || !zdb_in_range(sy)) return 0;
    *ix = zdb_floor_i32(sx);
    *iy = zdb_floor_i32(sy);
    return 1;
}

static int zdb_cell3(const struct zdb_grid3 *g, float x, float y, float z,
                     int32_t *ix, int32_t *iy, int32_t *iz)
{
    double sx = zdb_rel(x, g->origin_x, g->inv_cell);
    double sy = zdb_rel(y, g->origin_y, g->inv_cell);
    double sz = zdb_rel(z, g->origin_z, g->inv_cell);
    if (!zdb_in_range(sx) || !zdb_in_range(sy)) return 0;
    if (!zdb_in_range(sz)) return 0;
    *ix = zdb_floor_i32(sx);
    *iy = zdb_floor_i32(sy);
    *iz = zdb_floor_i32(sz);
    return 1;
}

static uint32_t zdb_hash2(int32_t ix, int32_t iy, uint32_t cells)
{
    uint32_t h = (uint32_t)ix * 73856093u;
    h ^= (uint32_t)iy * 19349663u;
    return h & (cells - 1u);
}

static uint32_t zdb_hash3(int32_t ix, int32_t iy, int32_t iz, uint32_t cells)
{
    uint32_t h = (uint32_t)ix * 73856093u;
    h ^= (uint32_t)iy * 19349663u;
    h ^= (uint32_t)iz * 83492791u;
    return h & (cells - 1u);
}

bool zdb_grid2_reset(struct zdb_grid2 *g)
{
    uint32_t i;
    if (!g || !g->head) return 0;
    if (!zdb_pot(g->cells) || g->cells > ZDB_CELLS_MAX) return 0;
    for (i = 0; i < g->cells; i++) g->head[i] = UINT32_MAX;
    return 1;
}

bool zdb_grid3_reset(struct zdb_grid3 *g)
{
    uint32_t i;
    if (!g || !g->head) return 0;
    if (!zdb_pot(g->cells) || g->cells > ZDB_CELLS_MAX) return 0;
    for (i = 0; i < g->cells; i++) g->head[i] = UINT32_MAX;
    return 1;
}

bool zdb_grid2_prepare(struct zdb_grid2 *g, float ox, float oy, float inv)
{
    if (!zdb_grid2_reset(g)) return 0;
    if (!zdb_finite(ox) || !zdb_finite(oy)) return 0;
    if (!zdb_finite(inv) || !(inv > 0.f)) return 0;
    g->origin_x = ox;
    g->origin_y = oy;
    {
        float lo = nextafterf(inv, 0.f);
        g->inv_cell = lo > 0.f ? lo : inv;
    }
    return 1;
}

bool zdb_grid3_prepare(struct zdb_grid3 *g, float ox, float oy, float oz,
                       float inv)
{
    if (!zdb_grid3_reset(g)) return 0;
    if (!zdb_finite(ox) || !zdb_finite(oy)) return 0;
    if (!zdb_finite(oz) || !zdb_finite(inv)) return 0;
    if (!(inv > 0.f)) return 0;
    g->origin_x = ox;
    g->origin_y = oy;
    g->origin_z = oz;
    {
        float lo = nextafterf(inv, 0.f);
        g->inv_cell = lo > 0.f ? lo : inv;
    }
    return 1;
}

bool zdb_grid2_add(struct zdb_grid2 *g, float x, float y, uint32_t index)
{
    int32_t ix, iy;
    uint32_t h;
    if (!g || !g->next || index >= g->slot_cap) return 0;
    if (!zdb_cell2(g, x, y, &ix, &iy)) return 0;
    h = zdb_hash2(ix, iy, g->cells);
    g->next[index] = g->head[h];
    g->head[h] = index;
    return 1;
}

bool zdb_grid3_add(struct zdb_grid3 *g, float x, float y, float z,
                   uint32_t index)
{
    int32_t ix, iy, iz;
    uint32_t h;
    if (!g || !g->next || index >= g->slot_cap) return 0;
    if (!zdb_cell3(g, x, y, z, &ix, &iy, &iz)) return 0;
    h = zdb_hash3(ix, iy, iz, g->cells);
    g->next[index] = g->head[h];
    g->head[h] = index;
    return 1;
}

int zdb_grid2_bucket(const struct zdb_grid2 *g, float x, float y, int ox,
                     int oy, uint32_t *out_head)
{
    int32_t ix, iy;
    if (!g || !g->head || !out_head) return 0;
    if (!zdb_cell2(g, x, y, &ix, &iy)) return 0;
    *out_head = g->head[zdb_hash2(ix + ox, iy + oy, g->cells)];
    return 1;
}

int zdb_grid3_bucket(const struct zdb_grid3 *g, float x, float y, float z,
                     int ox, int oy, int oz, uint32_t *out_head)
{
    int32_t ix, iy, iz;
    if (!g || !g->head || !out_head) return 0;
    if (!zdb_cell3(g, x, y, z, &ix, &iy, &iz)) return 0;
    *out_head = g->head[zdb_hash3(ix + ox, iy + oy, iz + oz, g->cells)];
    return 1;
}

static int zdb_chain_close2(const struct zdb_grid2 *g, const struct zdb_v2 *pts,
                            uint32_t head, struct zdb_v2 q, double min_d2)
{
    uint32_t i, steps = 0;
    for (i = head; i != UINT32_MAX; i = g->next[i]) {
        double dx, dy;
        if (steps >= g->slot_cap) return 1;
        steps++;
        dx = (double)pts[i].x - (double)q.x;
        dy = (double)pts[i].y - (double)q.y;
        if (zdb_dot2(dx, dy) < min_d2) return 1;
    }
    return 0;
}

bool zdb_grid2_separated(const struct zdb_grid2 *g, const struct zdb_v2 *pts,
                         struct zdb_v2 q, double min_d2)
{
    int oy, ox;
    if (!g || !pts) return 0;
    for (oy = -1; oy <= 1; oy++) {
        for (ox = -1; ox <= 1; ox++) {
            uint32_t head;
            if (!zdb_grid2_bucket(g, q.x, q.y, ox, oy, &head)) return 0;
            if (zdb_chain_close2(g, pts, head, q, min_d2)) return 0;
        }
    }
    return 1;
}

static int zdb_chain_close3(const struct zdb_grid3 *g, const struct zdb_v3 *pts,
                            uint32_t head, struct zdb_v3 q, double min_d2)
{
    uint32_t i, steps = 0;
    for (i = head; i != UINT32_MAX; i = g->next[i]) {
        double dx, dy, dz;
        if (steps >= g->slot_cap) return 1;
        steps++;
        dx = (double)pts[i].x - (double)q.x;
        dy = (double)pts[i].y - (double)q.y;
        dz = (double)pts[i].z - (double)q.z;
        if (zdb_dot3(dx, dy, dz) < min_d2) return 1;
    }
    return 0;
}

bool zdb_grid3_separated(const struct zdb_grid3 *g, const struct zdb_v3 *pts,
                         struct zdb_v3 q, double min_d2)
{
    int oz, oy, ox;
    if (!g || !pts) return 0;
    for (oz = -1; oz <= 1; oz++) {
        for (oy = -1; oy <= 1; oy++) {
            for (ox = -1; ox <= 1; ox++) {
                uint32_t head;
                if (!zdb_grid3_bucket(g, q.x, q.y, q.z, ox, oy, oz, &head))
                    return 0;
                if (zdb_chain_close3(g, pts, head, q, min_d2)) return 0;
            }
        }
    }
    return 1;
}

bool zdb_grid3_rubble_ok(const struct zdb_grid3 *g, const struct zdb_rubble *pts,
                         struct zdb_v3 q, float radius)
{
    int oz, oy, ox;
    if (!g || !pts) return 0;
    for (oz = -1; oz <= 1; oz++) {
        for (oy = -1; oy <= 1; oy++) {
            for (ox = -1; ox <= 1; ox++) {
                uint32_t i, steps = 0;
                if (!zdb_grid3_bucket(g, q.x, q.y, q.z, ox, oy, oz, &i))
                    return 0;
                for (; i != UINT32_MAX; i = g->next[i]) {
                    double dx, dy, dz, need;
                    if (steps >= g->slot_cap) return 0;
                    steps++;
                    dx = (double)pts[i].position.x - (double)q.x;
                    dy = (double)pts[i].position.y - (double)q.y;
                    dz = (double)pts[i].position.z - (double)q.z;
                    need = (double)pts[i].radius + (double)radius;
                    if (zdb_dot3(dx, dy, dz) < zdb_sq(need)) return 0;
                }
            }
        }
    }
    return 1;
}
