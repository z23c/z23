/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: tiled swimming-pool basin with a sloped floor, walls, steps, and deck.
 */
#include "zam_build.h"

struct pool_geom {
    float length;
    float width;
    float deep;
    float wall;
    float deck;
    float thick;
    float tile;
    float run;
    float rise;
    float step_end;
    float slope_y0;
    uint32_t steps;
};

struct col_cur {
    struct zam_collider *item;
    uint32_t capacity;
    uint32_t count;
};

static int pos_a(const struct zam_pool_desc *d)
{
    if (!zam_finite(d->length_m) || !(d->length_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->width_m) || !(d->width_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->shallow_m) || !(d->shallow_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->deep_m) || !(d->deep_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->wall_m) || !(d->wall_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

static int pos_b(const struct zam_pool_desc *d)
{
    if (!zam_finite(d->deck_m) || !(d->deck_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->deck_thick_m) || !(d->deck_thick_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->tile_m) || !(d->tile_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->step_run_m) || !(d->step_run_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

static int pool_tiles(const struct pool_geom *g)
{
    uint32_t n;
    float outer_x = g->length + 2.0f * (g->wall + g->deck);
    float outer_z = g->width + 2.0f * (g->wall + g->deck);
    int rc = zam_segments(g->length - g->step_end, g->tile, &n);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(g->width, g->tile, &n);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(g->deep, g->tile, &n);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(outer_x, g->tile, &n);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(g->deck, g->tile, &n);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(outer_z, g->tile, &n);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_segments(g->wall, g->tile, &n);
}

static int pool_load(const struct zam_pool_desc *d, struct pool_geom *g)
{
    int rc = pos_a(d);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = pos_b(d);
    if (rc != ZAM_OK) {
        return rc;
    }
    if (d->step_count < 1u || d->step_count > (uint32_t)ZAM_MAX_STEPS) {
        return ZAM_ERR_ARG;
    }
    if (d->deep_m <= d->shallow_m) {
        return ZAM_ERR_ARG;
    }
    g->length = d->length_m;
    g->width = d->width_m;
    g->deep = d->deep_m;
    g->wall = d->wall_m;
    g->deck = d->deck_m;
    g->thick = d->deck_thick_m;
    g->tile = d->tile_m;
    g->run = d->step_run_m;
    g->steps = d->step_count;
    g->rise = d->shallow_m / (float)d->step_count;
    g->step_end = (float)d->step_count * d->step_run_m;
    g->slope_y0 = -g->rise * (float)d->step_count;
    if (!(g->step_end < g->length)) {
        return ZAM_ERR_ARG;
    }
    if (g->rise * (float)d->step_count > g->deep + 1.0e-4f) {
        return ZAM_ERR_ARG;
    }
    return pool_tiles(g);
}

static float slope_y(const struct pool_geom *g, float x)
{
    float span = g->length - g->step_end;
    float t;

    if (x <= g->step_end) {
        return g->slope_y0;
    }
    if (x >= g->length) {
        return -g->deep;
    }
    t = (x - g->step_end) / span;
    return g->slope_y0 + (-g->deep - g->slope_y0) * t;
}

static float step_x0(const struct pool_geom *g, uint32_t i)
{
    return (float)i * g->run;
}

static float step_x1(const struct pool_geom *g, uint32_t i)
{
    if (i + 1u == g->steps) {
        return g->step_end;
    }
    return (float)(i + 1u) * g->run;
}

static int emit_xz(struct zam_mesh *mesh, float x0, float x1, float z0,
                   float z1, float y, float tile, float ny)
{
    uint32_t nx;
    uint32_t nz;
    uint32_t ix;
    uint32_t iz;
    int rc = zam_segments(x1 - x0, tile, &nx);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(z1 - z0, tile, &nz);
    if (rc != ZAM_OK) {
        return rc;
    }
    for (iz = 0u; iz < nz; iz++) {
        float za = zam_lerp(z0, z1, iz, nz);
        float zb = zam_lerp(z0, z1, iz + 1u, nz);
        for (ix = 0u; ix < nx; ix++) {
            float xa = zam_lerp(x0, x1, ix, nx);
            float xb = zam_lerp(x0, x1, ix + 1u, nx);
            rc = zam_emit_sided(mesh, xa, y, za, xb, y, za, xb, y, zb, xa, y,
                                zb, 0.0f, ny, 0.0f);
            if (rc != ZAM_OK) {
                return rc;
            }
        }
    }
    return ZAM_OK;
}

static int emit_xy(struct zam_mesh *mesh, float x0, float x1, float y0,
                   float y1, float z, float tile, float nz)
{
    uint32_t nx;
    uint32_t ny;
    uint32_t ix;
    uint32_t iy;
    int rc = zam_segments(x1 - x0, tile, &nx);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(y1 - y0, tile, &ny);
    if (rc != ZAM_OK) {
        return rc;
    }
    for (iy = 0u; iy < ny; iy++) {
        float ya = zam_lerp(y0, y1, iy, ny);
        float yb = zam_lerp(y0, y1, iy + 1u, ny);
        for (ix = 0u; ix < nx; ix++) {
            float xa = zam_lerp(x0, x1, ix, nx);
            float xb = zam_lerp(x0, x1, ix + 1u, nx);
            rc = zam_emit_sided(mesh, xa, ya, z, xb, ya, z, xb, yb, z, xa, yb,
                                z, 0.0f, 0.0f, nz);
            if (rc != ZAM_OK) {
                return rc;
            }
        }
    }
    return ZAM_OK;
}

static int emit_yz(struct zam_mesh *mesh, float x, float y0, float y1, float z0,
                   float z1, float tile, float nx)
{
    uint32_t ny;
    uint32_t nz;
    uint32_t iy;
    uint32_t iz;
    int rc = zam_segments(y1 - y0, tile, &ny);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(z1 - z0, tile, &nz);
    if (rc != ZAM_OK) {
        return rc;
    }
    for (iy = 0u; iy < ny; iy++) {
        float ya = zam_lerp(y0, y1, iy, ny);
        float yb = zam_lerp(y0, y1, iy + 1u, ny);
        for (iz = 0u; iz < nz; iz++) {
            float za = zam_lerp(z0, z1, iz, nz);
            float zb = zam_lerp(z0, z1, iz + 1u, nz);
            rc = zam_emit_sided(mesh, x, ya, za, x, ya, zb, x, yb, zb, x, yb,
                                za, nx, 0.0f, 0.0f);
            if (rc != ZAM_OK) {
                return rc;
            }
        }
    }
    return ZAM_OK;
}

static int emit_floor(struct zam_mesh *mesh, const struct pool_geom *g)
{
    uint32_t nx;
    uint32_t nz;
    uint32_t ix;
    uint32_t iz;
    int rc = zam_segments(g->length - g->step_end, g->tile, &nx);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_segments(g->width, g->tile, &nz);
    if (rc != ZAM_OK) {
        return rc;
    }
    for (iz = 0u; iz < nz; iz++) {
        float za = zam_lerp(0.0f, g->width, iz, nz);
        float zb = zam_lerp(0.0f, g->width, iz + 1u, nz);
        for (ix = 0u; ix < nx; ix++) {
            float xa = zam_lerp(g->step_end, g->length, ix, nx);
            float xb = zam_lerp(g->step_end, g->length, ix + 1u, nx);
            float ya = slope_y(g, xa);
            float yb = slope_y(g, xb);
            rc = zam_emit_sided(mesh, xa, ya, za, xb, yb, za, xb, yb, zb, xa,
                                ya, zb, 0.0f, 1.0f, 0.0f);
            if (rc != ZAM_OK) {
                return rc;
            }
        }
    }
    return ZAM_OK;
}

static int emit_one_step(struct zam_mesh *mesh, const struct pool_geom *g,
                         uint32_t i)
{
    float x0 = step_x0(g, i);
    float x1 = step_x1(g, i);
    float y_hi = -g->rise * (float)i;
    float y_lo = -g->rise * (float)(i + 1u);
    int rc = emit_xz(mesh, x0, x1, 0.0f, g->width, y_lo, g->tile, 1.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_yz(mesh, x0, y_lo, y_hi, 0.0f, g->width, g->tile, 1.0f);
}

static int emit_steps(struct zam_mesh *mesh, const struct pool_geom *g)
{
    uint32_t i;

    for (i = 0u; i < g->steps; i++) {
        int rc = emit_one_step(mesh, g, i);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int emit_step_side(struct zam_mesh *mesh, const struct pool_geom *g,
                          float z, float nz)
{
    uint32_t i;

    for (i = 0u; i < g->steps; i++) {
        float yb = -g->rise * (float)(i + 1u);
        int rc = emit_xy(mesh, step_x0(g, i), step_x1(g, i), yb, 0.0f, z,
                         g->tile, nz);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int emit_slope_side(struct zam_mesh *mesh, const struct pool_geom *g,
                           float z, float nz)
{
    uint32_t nx;
    uint32_t ix;
    int rc = zam_segments(g->length - g->step_end, g->tile, &nx);

    if (rc != ZAM_OK) {
        return rc;
    }
    for (ix = 0u; ix < nx; ix++) {
        float xa = zam_lerp(g->step_end, g->length, ix, nx);
        float xb = zam_lerp(g->step_end, g->length, ix + 1u, nx);
        rc = zam_emit_sided(mesh, xa, slope_y(g, xa), z, xb, slope_y(g, xb), z,
                            xb, 0.0f, z, xa, 0.0f, z, 0.0f, 0.0f, nz);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int emit_interior(struct zam_mesh *mesh, const struct pool_geom *g)
{
    int rc = emit_step_side(mesh, g, 0.0f, 1.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_step_side(mesh, g, g->width, -1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_slope_side(mesh, g, 0.0f, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_slope_side(mesh, g, g->width, -1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_yz(mesh, g->length, -g->deep, 0.0f, 0.0f, g->width, g->tile,
                   -1.0f);
}

static int emit_exterior(struct zam_mesh *mesh, const struct pool_geom *g)
{
    float x0 = -g->wall;
    float x1 = g->length + g->wall;
    float z0 = -g->wall;
    float z1 = g->width + g->wall;
    int rc = emit_xy(mesh, x0, x1, -g->deep, 0.0f, z0, g->tile, -1.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_xy(mesh, x0, x1, -g->deep, 0.0f, z1, g->tile, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_yz(mesh, x0, -g->deep, 0.0f, z0, z1, g->tile, -1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_yz(mesh, x1, -g->deep, 0.0f, z0, z1, g->tile, 1.0f);
}

static int emit_coping(struct zam_mesh *mesh, const struct pool_geom *g)
{
    float z1 = g->width + g->wall;
    int rc = emit_xz(mesh, 0.0f, g->length, -g->wall, 0.0f, 0.0f, g->tile, 1.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_xz(mesh, 0.0f, g->length, g->width, z1, 0.0f, g->tile, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_xz(mesh, -g->wall, 0.0f, -g->wall, z1, 0.0f, g->tile, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_xz(mesh, g->length, g->length + g->wall, -g->wall, z1, 0.0f,
                   g->tile, 1.0f);
}

static int emit_deck_top(struct zam_mesh *mesh, const struct pool_geom *g)
{
    float ox0 = -(g->wall + g->deck);
    float ox1 = g->length + g->wall + g->deck;
    float oz0 = -(g->wall + g->deck);
    float oz1 = g->width + g->wall + g->deck;
    float ix0 = -g->wall;
    float ix1 = g->length + g->wall;
    float iz0 = -g->wall;
    float iz1 = g->width + g->wall;
    int rc = emit_xz(mesh, ox0, ox1, oz0, iz0, 0.0f, g->tile, 1.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_xz(mesh, ox0, ox1, iz1, oz1, 0.0f, g->tile, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_xz(mesh, ox0, ix0, iz0, iz1, 0.0f, g->tile, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_xz(mesh, ix1, ox1, iz0, iz1, 0.0f, g->tile, 1.0f);
}

static int emit_fascia(struct zam_mesh *mesh, const struct pool_geom *g)
{
    float ox0 = -(g->wall + g->deck);
    float ox1 = g->length + g->wall + g->deck;
    float oz0 = -(g->wall + g->deck);
    float oz1 = g->width + g->wall + g->deck;
    int rc = emit_xy(mesh, ox0, ox1, -g->thick, 0.0f, oz0, g->tile, -1.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_xy(mesh, ox0, ox1, -g->thick, 0.0f, oz1, g->tile, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_yz(mesh, ox0, -g->thick, 0.0f, oz0, oz1, g->tile, -1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_yz(mesh, ox1, -g->thick, 0.0f, oz0, oz1, g->tile, 1.0f);
}

static int emit_basin(struct zam_mesh *mesh, const struct pool_geom *g)
{
    int rc = emit_floor(mesh, g);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_steps(mesh, g);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_interior(mesh, g);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_exterior(mesh, g);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_coping(mesh, g);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_deck_top(mesh, g);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_fascia(mesh, g);
}

static int col_push(struct col_cur *c, float x0, float y0, float z0, float x1,
                    float y1, float z1, uint32_t part)
{
    struct zam_collider *it;

    if (c->count >= c->capacity) {
        return ZAM_ERR_CAPACITY;
    }
    it = &c->item[c->count];
    it->box.min_x = x0;
    it->box.max_x = x1;
    it->box.min_y = y0;
    it->box.max_y = y1;
    it->box.min_z = z0;
    it->box.max_z = z1;
    it->part = part;
    c->count += 1u;
    return ZAM_OK;
}

static int col_steps(struct col_cur *c, const struct pool_geom *g)
{
    uint32_t i;

    for (i = 0u; i < g->steps; i++) {
        float y_hi = -g->rise * (float)(i + 1u);
        float y_lo = -g->rise * (float)(i + 2u);
        int rc = col_push(c, step_x0(g, i), y_lo, 0.0f, step_x1(g, i), y_hi,
                          g->width, ZAM_PART_STEP);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int col_walls(struct col_cur *c, const struct pool_geom *g)
{
    float z1 = g->width + g->wall;
    int rc = col_push(c, 0.0f, -g->deep, -g->wall, g->length, 0.0f, 0.0f,
                      ZAM_PART_WALL);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = col_push(c, 0.0f, -g->deep, g->width, g->length, 0.0f, z1,
                  ZAM_PART_WALL);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = col_push(c, -g->wall, -g->deep, -g->wall, 0.0f, 0.0f, z1,
                  ZAM_PART_WALL);
    if (rc != ZAM_OK) {
        return rc;
    }
    return col_push(c, g->length, -g->deep, -g->wall, g->length + g->wall, 0.0f,
                    z1, ZAM_PART_WALL);
}

static int col_deck(struct col_cur *c, const struct pool_geom *g)
{
    float ox0 = -(g->wall + g->deck);
    float ox1 = g->length + g->wall + g->deck;
    float oz0 = -(g->wall + g->deck);
    float oz1 = g->width + g->wall + g->deck;
    float ix0 = -g->wall;
    float ix1 = g->length + g->wall;
    float iz0 = -g->wall;
    float iz1 = g->width + g->wall;
    int rc = col_push(c, ox0, -g->thick, oz0, ox1, 0.0f, iz0, ZAM_PART_DECK);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = col_push(c, ox0, -g->thick, iz1, ox1, 0.0f, oz1, ZAM_PART_DECK);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = col_push(c, ox0, -g->thick, iz0, ix0, 0.0f, iz1, ZAM_PART_DECK);
    if (rc != ZAM_OK) {
        return rc;
    }
    return col_push(c, ix1, -g->thick, iz0, ox1, 0.0f, iz1, ZAM_PART_DECK);
}

static int emit_colliders(struct col_cur *c, const struct pool_geom *g)
{
    float y_hi = g->slope_y0;
    float y_lo = -g->deep;
    int rc;

    if (y_hi < y_lo) {
        float swap = y_hi;
        y_hi = y_lo;
        y_lo = swap;
    }
    rc = col_push(c, g->step_end, y_lo, 0.0f, g->length, y_hi, g->width,
                  ZAM_PART_FLOOR);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = col_steps(c, g);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = col_walls(c, g);
    if (rc != ZAM_OK) {
        return rc;
    }
    return col_deck(c, g);
}

static int pool_ptrs(const struct zam_pool_desc *desc, struct zam_mesh *mesh,
                     uint32_t *collider_count, struct zam_aabb *bounds,
                     struct zam_collider *collider)
{
    if (desc == NULL || mesh == NULL) {
        return ZAM_ERR_ARG;
    }
    if (collider_count == NULL || bounds == NULL || collider == NULL) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

int zam_pool_build(const struct zam_pool_desc *desc, struct zam_mesh *mesh,
                   struct zam_collider *collider, uint32_t collider_capacity,
                   uint32_t *collider_count, struct zam_aabb *bounds)
{
    struct pool_geom g;
    struct col_cur cols;
    uint32_t vertex_mark;
    uint32_t index_mark;
    uint32_t need;
    int rc = pool_ptrs(desc, mesh, collider_count, bounds, collider);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = pool_load(desc, &g);
    if (rc != ZAM_OK) {
        return rc;
    }
    need = 9u + g.steps;
    if (collider_capacity < need) {
        return ZAM_ERR_CAPACITY;
    }
    rc = zam_emit_mark(mesh, &vertex_mark, &index_mark);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_basin(mesh, &g);
    if (rc != ZAM_OK) {
        zam_emit_undo(mesh, vertex_mark, index_mark);
        return rc;
    }
    cols.item = collider;
    cols.capacity = collider_capacity;
    cols.count = 0u;
    rc = emit_colliders(&cols, &g);
    if (rc != ZAM_OK) {
        zam_emit_undo(mesh, vertex_mark, index_mark);
        return rc;
    }
    *collider_count = cols.count;
    return zam_emit_bounds(mesh, vertex_mark, bounds);
}
