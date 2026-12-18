/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: parametric stair flight with stringers, balusters, and a pitch rail.
 */
#include "zam_build.h"

#include <math.h>

struct stair_geom {
    uint32_t steps;
    uint32_t posts;
    float rise;
    float run;
    float width;
    float thick;
    float depth;
    float post;
    float rail_h;
    float rail;
    float dx, dy, px, py;
    float length;
};

struct frame {
    float ox, oy, oz;
    float dx, dy, dz;
    float px, py, pz;
    float tx, ty, tz;
    float length;
    float half_p;
    float half_t;
};

static int stair_pos(const struct zam_stair_desc *d)
{
    if (!zam_finite(d->rise_m) || !(d->rise_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->run_m) || !(d->run_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->width_m) || !(d->width_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->stringer_thick_m) || !(d->stringer_thick_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->stringer_depth_m) || !(d->stringer_depth_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

static int stair_rail_pos(const struct zam_stair_desc *d)
{
    if (!zam_finite(d->baluster_m) || !(d->baluster_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->handrail_height_m) || !(d->handrail_height_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    if (!zam_finite(d->handrail_m) || !(d->handrail_m > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

static int stair_fit(const struct zam_stair_desc *d, struct stair_geom *g)
{
    double len;
    float gap;

    if (d->steps < 1u || d->steps > (uint32_t)ZAM_MAX_STEPS) {
        return ZAM_ERR_ARG;
    }
    if (d->balusters_per_tread < 1u ||
        d->balusters_per_tread > (uint32_t)ZAM_MAX_BALUSTERS) {
        return ZAM_ERR_ARG;
    }
    gap = d->run_m / (float)d->balusters_per_tread;
    if (!(gap > d->baluster_m)) {
        return ZAM_ERR_ARG;
    }
    if (!(d->handrail_height_m > d->handrail_m)) {
        return ZAM_ERR_ARG;
    }
    len = hypot((double)d->run_m, (double)d->rise_m);
    if (!(len > 0.0)) {
        return ZAM_ERR_ARG;
    }
    g->steps = d->steps;
    g->posts = d->balusters_per_tread;
    g->rise = d->rise_m;
    g->run = d->run_m;
    g->width = d->width_m;
    g->thick = d->stringer_thick_m;
    g->depth = d->stringer_depth_m;
    g->post = d->baluster_m;
    g->rail_h = d->handrail_height_m;
    g->rail = d->handrail_m;
    g->dx = (float)((double)d->run_m / len);
    g->dy = (float)((double)d->rise_m / len);
    g->px = (float)(-(double)d->rise_m / len);
    g->py = (float)((double)d->run_m / len);
    g->length = (float)((double)d->steps * len);
    return ZAM_OK;
}

static void corner(const struct frame *f, int along, int perp, int side,
                   float *x, float *y, float *z)
{
    float a = along ? f->length : 0.0f;
    float p = perp ? f->half_p : -f->half_p;
    float t = side ? f->half_t : -f->half_t;

    *x = f->ox + f->dx * a + f->px * p + f->tx * t;
    *y = f->oy + f->dy * a + f->py * p + f->ty * t;
    *z = f->oz + f->dz * a + f->pz * p + f->tz * t;
}

static int frame_face(struct zam_mesh *mesh, const struct frame *f, int a0,
                      int p0, int t0, int a1, int p1, int t1, int a2, int p2,
                      int t2, int a3, int p3, int t3, float nx, float ny,
                      float nz)
{
    float x0, y0, z0, x1, y1, z1, x2, y2, z2, x3, y3, z3;

    corner(f, a0, p0, t0, &x0, &y0, &z0);
    corner(f, a1, p1, t1, &x1, &y1, &z1);
    corner(f, a2, p2, t2, &x2, &y2, &z2);
    corner(f, a3, p3, t3, &x3, &y3, &z3);
    return zam_emit_sided(mesh, x0, y0, z0, x1, y1, z1, x2, y2, z2, x3, y3, z3,
                          nx, ny, nz);
}

static int emit_ends(struct zam_mesh *mesh, const struct frame *f)
{
    int rc = frame_face(mesh, f, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, f->dx,
                        f->dy, f->dz);

    if (rc != ZAM_OK) {
        return rc;
    }
    return frame_face(mesh, f, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, -f->dx,
                      -f->dy, -f->dz);
}

static int emit_sides(struct zam_mesh *mesh, const struct frame *f)
{
    int rc = frame_face(mesh, f, 0, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, f->px,
                        f->py, f->pz);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = frame_face(mesh, f, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0, -f->px, -f->py,
                    -f->pz);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = frame_face(mesh, f, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1, f->tx, f->ty,
                    f->tz);
    if (rc != ZAM_OK) {
        return rc;
    }
    return frame_face(mesh, f, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, -f->tx,
                      -f->ty, -f->tz);
}

static int emit_prism(struct zam_mesh *mesh, const struct frame *f)
{
    int rc = emit_ends(mesh, f);

    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_sides(mesh, f);
}

static void frame_init(struct frame *f, float ox, float oy, float oz, float dx,
                       float dy, float px, float py, float length, float half_p,
                       float half_t)
{
    f->ox = ox;
    f->oy = oy;
    f->oz = oz;
    f->dx = dx;
    f->dy = dy;
    f->dz = 0.0f;
    f->px = px;
    f->py = py;
    f->pz = 0.0f;
    f->tx = 0.0f;
    f->ty = 0.0f;
    f->tz = 1.0f;
    f->length = length;
    f->half_p = half_p;
    f->half_t = half_t;
}

static int emit_stringer(struct zam_mesh *mesh, const struct stair_geom *g,
                         float z)
{
    struct frame f;
    float half_d = 0.5f * g->depth;

    frame_init(&f, -g->px * half_d, -g->py * half_d, z, g->dx, g->dy, g->px,
               g->py, g->length, half_d, 0.5f * g->thick);
    return emit_prism(mesh, &f);
}

static int emit_rail(struct zam_mesh *mesh, const struct stair_geom *g, float z)
{
    struct frame f;
    float half = 0.5f * g->rail;

    frame_init(&f, 0.0f, g->rise + g->rail_h, z, g->dx, g->dy, g->px, g->py,
               g->length, half, half);
    return emit_prism(mesh, &f);
}

static int emit_treads(struct zam_mesh *mesh, const struct stair_geom *g)
{
    uint32_t i;

    for (i = 0u; i < g->steps; i++) {
        float x0 = (float)i * g->run;
        float x1 = (float)(i + 1u) * g->run;
        float y0 = (float)i * g->rise;
        float y1 = (float)(i + 1u) * g->rise;
        int rc = zam_emit_sided(mesh, x0, y1, 0.0f, x1, y1, 0.0f, x1, y1,
                                g->width, x0, y1, g->width, 0.0f, 1.0f, 0.0f);
        if (rc != ZAM_OK) {
            return rc;
        }
        rc = zam_emit_sided(mesh, x0, y0, 0.0f, x0, y0, g->width, x0, y1,
                            g->width, x0, y1, 0.0f, -1.0f, 0.0f, 0.0f);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int emit_posts(struct zam_mesh *mesh, const struct stair_geom *g, float z)
{
    uint32_t i;
    uint32_t j;
    float half = 0.5f * g->post;

    for (i = 0u; i < g->steps; i++) {
        float x_base = (float)i * g->run;
        float y_tread = (float)(i + 1u) * g->rise;
        for (j = 0u; j < g->posts; j++) {
            float u = ((float)j + 0.5f) / (float)g->posts;
            float x = x_base + u * g->run;
            float h = g->rail_h + g->rise * u;
            int rc = zam_emit_box(mesh, x - half, y_tread, z - half, x + half,
                                  y_tread + h, z + half);
            if (rc != ZAM_OK) {
                return rc;
            }
        }
    }
    return ZAM_OK;
}

static int emit_flight(struct zam_mesh *mesh, const struct stair_geom *g)
{
    float z_left = -0.5f * g->thick;
    float z_right = g->width + 0.5f * g->thick;
    int rc = emit_treads(mesh, g);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_stringer(mesh, g, z_left);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_stringer(mesh, g, z_right);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_rail(mesh, g, z_left);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_rail(mesh, g, z_right);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_posts(mesh, g, z_left);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_posts(mesh, g, z_right);
}

int zam_stair_build(const struct zam_stair_desc *desc, struct zam_mesh *mesh,
                    struct zam_aabb *bounds)
{
    struct stair_geom g;
    uint32_t vertex_mark;
    uint32_t index_mark;
    int rc;

    if (desc == NULL || mesh == NULL || bounds == NULL) {
        return ZAM_ERR_ARG;
    }
    rc = stair_pos(desc);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = stair_rail_pos(desc);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = stair_fit(desc, &g);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_mark(mesh, &vertex_mark, &index_mark);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_flight(mesh, &g);
    if (rc != ZAM_OK) {
        zam_emit_undo(mesh, vertex_mark, index_mark);
        return rc;
    }
    return zam_emit_bounds(mesh, vertex_mark, bounds);
}
