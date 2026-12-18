/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: fluted colonnade with arches, and a mullioned window bay.
 */
#include "zam_build.h"

#include <math.h>

struct ring {
    float x, z, nx, nz, u;
};

struct arch_pt {
    float ix, iy, ex, ey, ox, oy;
};

static int finite_pos(float v)
{
    return zam_finite(v) && v > 0.0f;
}

static int colonnade_dims(const struct zam_colonnade_desc *d)
{
    if (!finite_pos(d->spacing_m) || !finite_pos(d->height_m)) {
        return ZAM_ERR_ARG;
    }
    if (!finite_pos(d->radius_m) || !finite_pos(d->arch_rise_m)) {
        return ZAM_ERR_ARG;
    }
    if (!finite_pos(d->rib_m) || !finite_pos(d->beam_height_m)) {
        return ZAM_ERR_ARG;
    }
    if (!finite_pos(d->beam_depth_m) || !zam_finite(d->flute_depth)) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

static int colonnade_fit(const struct zam_colonnade_desc *d)
{
    float half = d->radius_m * 1.15f;
    float cap = d->radius_m * 0.6f;

    if (d->columns < 2u || d->columns > (uint32_t)ZAM_MAX_COLUMNS) {
        return ZAM_ERR_ARG;
    }
    if (d->flutes < 3u || d->flutes > (uint32_t)ZAM_MAX_FLUTES) {
        return ZAM_ERR_ARG;
    }
    if (d->arch_segments < 2u || d->arch_segments > (uint32_t)ZAM_MAX_ARCH) {
        return ZAM_ERR_ARG;
    }
    if (!(d->flute_depth > 0.0f) || !(d->flute_depth < 0.85f)) {
        return ZAM_ERR_ARG;
    }
    if (!(d->spacing_m > 2.0f * half + 0.05f)) {
        return ZAM_ERR_ARG;
    }
    if (!(d->height_m > d->radius_m + cap + d->arch_rise_m)) {
        return ZAM_ERR_ARG;
    }
    if (!(d->rib_m < d->beam_height_m)) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

static int flute_at(float radius, float depth, uint32_t flutes, uint32_t sample,
                    uint32_t samples, float *x, float *z, float *nx, float *nz)
{
    const double turn = 6.28318530717958647692;
    double theta = turn * (double)sample / (double)samples;
    double n = (double)flutes;
    double ct = cos(theta);
    double st = sin(theta);
    double wave = 0.5 - 0.5 * cos(n * theta);
    double rw = (double)radius * (1.0 - (double)depth * wave);
    double dr = (double)radius * (double)depth * (0.5 * n) * sin(n * theta);
    double tx = dr * ct - rw * st;
    double tz = dr * st + rw * ct;
    double nx0 = tz;
    double nz0 = -tx;
    float unx;
    float uny;
    float unz;
    int rc;

    if (nx0 * ct + nz0 * st < 0.0) {
        nx0 = -nx0;
        nz0 = -nz0;
    }
    rc = zam_unit3((float)nx0, 0.0f, (float)nz0, &unx, &uny, &unz);
    if (rc != ZAM_OK) {
        return rc;
    }
    *x = (float)(rw * ct);
    *z = (float)(rw * st);
    *nx = unx;
    *nz = unz;
    (void)uny;
    return ZAM_OK;
}

static int shaft_quad(struct zam_mesh *mesh, const struct ring *a,
                      const struct ring *b, float y0, float y1)
{
    uint32_t base = mesh->vertex_count;
    int rc = zam_emit_vert(mesh, a->x, y0, a->z, a->nx, 0.0f, a->nz, a->u, y0);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_vert(mesh, a->x, y1, a->z, a->nx, 0.0f, a->nz, a->u, y1);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_vert(mesh, b->x, y1, b->z, b->nx, 0.0f, b->nz, b->u, y1);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_vert(mesh, b->x, y0, b->z, b->nx, 0.0f, b->nz, b->u, y0);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_tri(mesh, base, base + 1u, base + 2u);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_tri(mesh, base, base + 2u, base + 3u);
}

static int emit_shaft(struct zam_mesh *mesh, float cx, float radius, float depth,
                      uint32_t flutes, float y0, float y1)
{
    struct ring ring[65];
    uint32_t samples = flutes * 4u;
    uint32_t s;
    float circ = 6.28318530718f * radius;
    int rc = ZAM_OK;

    if (samples > 64u) {
        return ZAM_ERR_ARG;
    }
    for (s = 0u; s < samples; s++) {
        float x;
        float z;
        float nx;
        float nz;
        rc = flute_at(radius, depth, flutes, s, samples, &x, &z, &nx, &nz);
        if (rc != ZAM_OK) {
            return rc;
        }
        ring[s].x = cx + x;
        ring[s].z = z;
        ring[s].nx = nx;
        ring[s].nz = nz;
        ring[s].u = circ * ((float)s / (float)samples);
    }
    ring[samples] = ring[0];
    ring[samples].u = circ;
    for (s = 0u; s < samples; s++) {
        rc = shaft_quad(mesh, &ring[s], &ring[s + 1u], y0, y1);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int emit_capital(struct zam_mesh *mesh, float cx, float radius, float height)
{
    float half = radius * 1.15f;
    float cap = radius * 0.6f;
    int rc = zam_emit_box(mesh, cx - half, 0.0f, -half, cx + half, radius, half);

    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_box(mesh, cx - half, height - cap, -half, cx + half, height,
                        half);
}

static void arch_at(float x0, float x1, float y_spring, float rise, float rib,
                    float t, struct arch_pt *p)
{
    const double pi = 3.14159265358979323846;
    double phi = pi * (1.0 - (double)t);
    double half = 0.5 * ((double)x1 - (double)x0);
    double cx = 0.5 * ((double)x0 + (double)x1);
    double ct = cos(phi);
    double st = sin(phi);
    double rx = half * ct;
    double ry = (double)rise * st;
    double len = hypot(rx, ry);
    double ox = 0.0;
    double oy = 1.0;

    if (len > 1.0e-12) {
        ox = rx / len;
        oy = ry / len;
    }
    p->ix = (float)(cx + rx);
    p->iy = (float)((double)y_spring + ry);
    p->ox = (float)ox;
    p->oy = (float)oy;
    p->ex = p->ix + p->ox * rib;
    p->ey = p->iy + p->oy * rib;
}

static int arch_segment(struct zam_mesh *mesh, const struct arch_pt *a,
                        const struct arch_pt *b, float z0, float z1)
{
    float inx = -(a->ox + b->ox);
    float iny = -(a->oy + b->oy);
    int rc = zam_emit_sided(mesh, a->ix, a->iy, z0, a->ix, a->iy, z1, b->ix,
                            b->iy, z1, b->ix, b->iy, z0, inx, iny, 0.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_sided(mesh, a->ex, a->ey, z0, b->ex, b->ey, z0, b->ex, b->ey,
                        z1, a->ex, a->ey, z1, -inx, -iny, 0.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_sided(mesh, a->ix, a->iy, z1, a->ex, a->ey, z1, b->ex, b->ey,
                        z1, b->ix, b->iy, z1, 0.0f, 0.0f, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_sided(mesh, a->ix, a->iy, z0, b->ix, b->iy, z0, b->ex, b->ey,
                          z0, a->ex, a->ey, z0, 0.0f, 0.0f, -1.0f);
}

static int emit_arch(struct zam_mesh *mesh, float x0, float x1, float y_spring,
                     float rise, float rib, float depth, uint32_t segments)
{
    struct arch_pt prev;
    struct arch_pt cur;
    float z0 = -0.5f * depth;
    float z1 = 0.5f * depth;
    uint32_t i;
    int rc = ZAM_OK;

    arch_at(x0, x1, y_spring, rise, rib, 0.0f, &prev);
    for (i = 1u; i <= segments; i++) {
        arch_at(x0, x1, y_spring, rise, rib, (float)i / (float)segments, &cur);
        rc = arch_segment(mesh, &prev, &cur, z0, z1);
        if (rc != ZAM_OK) {
            return rc;
        }
        prev = cur;
    }
    return rc;
}

static int emit_columns(struct zam_mesh *mesh, const struct zam_colonnade_desc *d)
{
    float cap = d->radius_m * 0.6f;
    uint32_t i;

    for (i = 0u; i < d->columns; i++) {
        float cx = (float)i * d->spacing_m;
        int rc = emit_capital(mesh, cx, d->radius_m, d->height_m);
        if (rc != ZAM_OK) {
            return rc;
        }
        rc = emit_shaft(mesh, cx, d->radius_m, d->flute_depth, d->flutes,
                        d->radius_m, d->height_m - cap);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int emit_arches(struct zam_mesh *mesh, const struct zam_colonnade_desc *d)
{
    float half = d->radius_m * 1.15f;
    float y0 = d->height_m - d->arch_rise_m;
    uint32_t i;

    for (i = 0u; i + 1u < d->columns; i++) {
        float x0 = (float)i * d->spacing_m + half;
        float x1 = (float)(i + 1u) * d->spacing_m - half;
        int rc = emit_arch(mesh, x0, x1, y0, d->arch_rise_m, d->rib_m,
                           d->beam_depth_m, d->arch_segments);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    return ZAM_OK;
}

static int emit_beam(struct zam_mesh *mesh, const struct zam_colonnade_desc *d)
{
    float half = d->radius_m * 1.15f;
    float x0 = -half;
    float x1 = (float)(d->columns - 1u) * d->spacing_m + half;
    float z1 = 0.5f * d->beam_depth_m;

    return zam_emit_box(mesh, x0, d->height_m, -z1, x1,
                        d->height_m + d->beam_height_m, z1);
}

static int emit_colonnade(struct zam_mesh *mesh, const struct zam_colonnade_desc *d)
{
    int rc = emit_columns(mesh, d);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_arches(mesh, d);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_beam(mesh, d);
}

int zam_colonnade_build(const struct zam_colonnade_desc *desc,
                        struct zam_mesh *mesh, struct zam_aabb *bounds)
{
    uint32_t vertex_mark;
    uint32_t index_mark;
    int rc;

    if (desc == NULL || mesh == NULL || bounds == NULL) {
        return ZAM_ERR_ARG;
    }
    rc = colonnade_dims(desc);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = colonnade_fit(desc);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_mark(mesh, &vertex_mark, &index_mark);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_colonnade(mesh, desc);
    if (rc != ZAM_OK) {
        zam_emit_undo(mesh, vertex_mark, index_mark);
        return rc;
    }
    return zam_emit_bounds(mesh, vertex_mark, bounds);
}

static int window_dims(const struct zam_window_desc *d)
{
    if (!finite_pos(d->width_m) || !finite_pos(d->height_m)) {
        return ZAM_ERR_ARG;
    }
    if (!finite_pos(d->depth_m) || !finite_pos(d->frame_m)) {
        return ZAM_ERR_ARG;
    }
    if (!finite_pos(d->mullion_m)) {
        return ZAM_ERR_ARG;
    }
    return ZAM_OK;
}

static int pane_size(float open, float bar, uint32_t panes, float *out)
{
    float bars = (float)(panes - 1u) * bar;
    float pane;

    if (!(open > bars)) {
        return ZAM_ERR_ARG;
    }
    pane = (open - bars) / (float)panes;
    if (!(pane > 0.0f)) {
        return ZAM_ERR_ARG;
    }
    *out = pane;
    return ZAM_OK;
}

static int window_fit(const struct zam_window_desc *d, float *pane_w, float *pane_h)
{
    float open_w;
    float open_h;
    int rc;

    if (d->panes_x < 2u || d->panes_x > (uint32_t)ZAM_MAX_PANES) {
        return ZAM_ERR_ARG;
    }
    if (d->panes_y < 2u || d->panes_y > (uint32_t)ZAM_MAX_PANES) {
        return ZAM_ERR_ARG;
    }
    if (!(d->depth_m > 0.02f)) {
        return ZAM_ERR_ARG;
    }
    if (!(d->width_m > 2.0f * d->frame_m) || !(d->height_m > 2.0f * d->frame_m)) {
        return ZAM_ERR_ARG;
    }
    open_w = d->width_m - 2.0f * d->frame_m;
    open_h = d->height_m - 2.0f * d->frame_m;
    rc = pane_size(open_w, d->mullion_m, d->panes_x, pane_w);
    if (rc != ZAM_OK) {
        return rc;
    }
    return pane_size(open_h, d->mullion_m, d->panes_y, pane_h);
}

static int emit_y_shell(struct zam_mesh *mesh, float x0, float y0, float z0,
                        float x1, float y1, float z1)
{
    int rc = zam_emit_sided(mesh, x0, y0, z0, x0, y1, z0, x0, y1, z1, x0, y0, z1,
                            -1.0f, 0.0f, 0.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_sided(mesh, x1, y0, z0, x1, y0, z1, x1, y1, z1, x1, y1, z0,
                        1.0f, 0.0f, 0.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_sided(mesh, x0, y0, z1, x1, y0, z1, x1, y1, z1, x0, y1, z1,
                        0.0f, 0.0f, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_sided(mesh, x0, y0, z0, x0, y1, z0, x1, y1, z0, x1, y0, z0,
                          0.0f, 0.0f, -1.0f);
}

static int emit_z_shell(struct zam_mesh *mesh, float x0, float y0, float z0,
                        float x1, float y1, float z1)
{
    int rc = zam_emit_sided(mesh, x0, y1, z0, x1, y1, z0, x1, y1, z1, x0, y1, z1,
                            0.0f, 1.0f, 0.0f);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_sided(mesh, x0, y0, z0, x0, y0, z1, x1, y0, z1, x1, y0, z0,
                        0.0f, -1.0f, 0.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_sided(mesh, x0, y0, z1, x1, y0, z1, x1, y1, z1, x0, y1, z1,
                        0.0f, 0.0f, 1.0f);
    if (rc != ZAM_OK) {
        return rc;
    }
    return zam_emit_sided(mesh, x0, y0, z0, x0, y1, z0, x1, y1, z0, x1, y0, z0,
                          0.0f, 0.0f, -1.0f);
}

static int emit_frame(struct zam_mesh *mesh, const struct zam_window_desc *d)
{
    float f = d->frame_m;
    float y1 = d->height_m - f;
    int rc = zam_emit_box(mesh, 0.0f, 0.0f, 0.0f, d->width_m, f, d->depth_m);

    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_box(mesh, 0.0f, y1, 0.0f, d->width_m, d->height_m, d->depth_m);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_y_shell(mesh, 0.0f, f, 0.0f, f, y1, d->depth_m);
    if (rc != ZAM_OK) {
        return rc;
    }
    return emit_y_shell(mesh, d->width_m - f, f, 0.0f, d->width_m, y1,
                        d->depth_m);
}

static int emit_mullions(struct zam_mesh *mesh, const struct zam_window_desc *d,
                         float pane_w, float pane_h)
{
    float ox = d->frame_m;
    float oy = d->frame_m;
    float oy1 = d->height_m - d->frame_m;
    float bar = d->mullion_m;
    uint32_t i;
    uint32_t j;
    uint32_t ix;

    for (i = 0u; i + 1u < d->panes_x; i++) {
        float x0 = ox + (float)(i + 1u) * pane_w + (float)i * bar;
        int rc = emit_y_shell(mesh, x0, oy, 0.0f, x0 + bar, oy1, d->depth_m);
        if (rc != ZAM_OK) {
            return rc;
        }
    }
    for (j = 0u; j + 1u < d->panes_y; j++) {
        float y0 = oy + (float)(j + 1u) * pane_h + (float)j * bar;
        for (ix = 0u; ix < d->panes_x; ix++) {
            float x0 = ox + (float)ix * (pane_w + bar);
            int rc = emit_z_shell(mesh, x0, y0, 0.0f, x0 + pane_w, y0 + bar,
                                  d->depth_m);
            if (rc != ZAM_OK) {
                return rc;
            }
        }
    }
    return ZAM_OK;
}

static int emit_glass(struct zam_mesh *mesh, const struct zam_window_desc *d,
                      float pane_w, float pane_h)
{
    float ox = d->frame_m;
    float oy = d->frame_m;
    float bar = d->mullion_m;
    float z = d->depth_m * 0.5f;
    uint32_t ix;
    uint32_t iy;

    for (iy = 0u; iy < d->panes_y; iy++) {
        float y0 = oy + (float)iy * (pane_h + bar);
        for (ix = 0u; ix < d->panes_x; ix++) {
            float x0 = ox + (float)ix * (pane_w + bar);
            int rc = zam_emit_sided(mesh, x0, y0, z + 0.002f, x0 + pane_w, y0,
                                    z + 0.002f, x0 + pane_w, y0 + pane_h,
                                    z + 0.002f, x0, y0 + pane_h, z + 0.002f,
                                    0.0f, 0.0f, 1.0f);
            if (rc != ZAM_OK) {
                return rc;
            }
            rc = zam_emit_sided(mesh, x0, y0, z - 0.002f, x0 + pane_w, y0,
                                z - 0.002f, x0 + pane_w, y0 + pane_h, z - 0.002f,
                                x0, y0 + pane_h, z - 0.002f, 0.0f, 0.0f, -1.0f);
            if (rc != ZAM_OK) {
                return rc;
            }
        }
    }
    return ZAM_OK;
}

int zam_window_build(const struct zam_window_desc *desc, struct zam_mesh *mesh,
                     struct zam_aabb *bounds)
{
    float pane_w = 0.0f;
    float pane_h = 0.0f;
    uint32_t vertex_mark;
    uint32_t index_mark;
    int rc;

    if (desc == NULL || mesh == NULL || bounds == NULL) {
        return ZAM_ERR_ARG;
    }
    rc = window_dims(desc);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = window_fit(desc, &pane_w, &pane_h);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = zam_emit_mark(mesh, &vertex_mark, &index_mark);
    if (rc != ZAM_OK) {
        return rc;
    }
    rc = emit_frame(mesh, desc);
    if (rc != ZAM_OK) {
        zam_emit_undo(mesh, vertex_mark, index_mark);
        return rc;
    }
    rc = emit_mullions(mesh, desc, pane_w, pane_h);
    if (rc != ZAM_OK) {
        zam_emit_undo(mesh, vertex_mark, index_mark);
        return rc;
    }
    rc = emit_glass(mesh, desc, pane_w, pane_h);
    if (rc != ZAM_OK) {
        zam_emit_undo(mesh, vertex_mark, index_mark);
        return rc;
    }
    return zam_emit_bounds(mesh, vertex_mark, bounds);
}
