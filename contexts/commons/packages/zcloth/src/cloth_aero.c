/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Flat-plate drag and lift on each triangle, shared among its vertices. */
#include "zcloth_internal.h"

static D3 mean_velocity(const Cloth *c, const uint32_t t[3])
{
    D3 sum = add(add(wide(c->vel[t[0]]), wide(c->vel[t[1]])), wide(c->vel[t[2]]));
    return scale(sum, 1.0/3);
}

/* Force from air moving at -rel past a plate with area vector 2*area*normal. */
static D3 plate_force(const struct zcl_aero *a, D3 rel, D3 area2)
{
    double speed = length(rel), len = length(area2);
    if (!(speed > 0) || !(len > 0))
        return (D3){0};
    D3 n = scale(area2, 1/len), dir = scale(rel, 1/speed);
    double facing = dot(n, dir);
    if (facing < 0) {
        n = scale(n, -1);
        facing = -facing;
    }
    double q = 0.5*a->air_density*speed*speed*(0.5*len)*facing;
    D3 lift = scale(sub(n, scale(dir, facing)), a->lift);
    return scale(add(scale(dir, a->drag), lift), -q);
}

static bool push_triangle(Cloth *c, const struct zcl_aero *a, const uint32_t t[3],
                          double h)
{
    D3 wind = wide(a->wind);
    D3 rel = sub(mean_velocity(c, t), wind);
    D3 p0 = wide(c->pos[t[0]]);
    D3 force = plate_force(a, rel, cross(sub(wide(c->pos[t[1]]), p0),
                                         sub(wide(c->pos[t[2]]), p0)));
    double heavy = fmax(c->inv_mass[t[0]], fmax(c->inv_mass[t[1]], c->inv_mass[t[2]]));
    double speed = length(rel);
    if (!speed)
        return true;
    /* Implicit-style limit: about six triangles act on a vertex, a third each. */
    double k = 2*length(force)*h*heavy/speed;
    D3 impulse = scale(force, h/(3*(1+k)));
    for (unsigned j = 0; j < 3; ++j) {
        uint32_t i = t[j];
        if (c->inv_mass[i] &&
            !store(&c->vel[i], add(wide(c->vel[i]), scale(impulse, c->inv_mass[i]))))
            return false;
    }
    return true;
}

bool zcl__aero_pass(Cloth *c, const struct zcl_aero *a, double h)
{
    for (uint32_t i = 0; i < a->tri_count; ++i)
        if (!push_triangle(c, a, &a->tris[3*(size_t)i], h))
            return false;
    return true;
}

bool zcl__aero_valid(const Cloth *c, const struct zcl_aero *a)
{
    if ((a->tri_count && !a->tris) || !finite_vec(a->wind) ||
        !nonnegative(a->air_density) || !nonnegative(a->drag) ||
        !nonnegative(a->lift) || !fits(a->tri_count, 3*sizeof(uint32_t)))
        return false;
    for (size_t i = 0; i < 3*(size_t)a->tri_count; ++i)
        if (a->tris[i] >= c->vert_count)
            return false;
    return true;
}

bool zcl_cloth_apply_aero(Cloth *c, const struct zcl_aero *a, float dt)
{
    if (!a || !isfinite(dt) || dt <= 0 || !zcl__cloth_valid(c) || !zcl__aero_valid(c, a))
        return false;
    return zcl__aero_pass(c, a, dt);
}

bool zcl_cloth_grid_triangles(uint32_t cols, uint32_t rows, uint32_t *tris,
                              uint32_t tri_cap, uint32_t *out_tri_count)
{
    if (!tris || !out_tri_count || cols < 2 || rows < 2 ||
        (uint64_t)cols*rows > UINT32_MAX ||
        (uint64_t)(cols-1)*(rows-1) > tri_cap/2)
        return false;
    size_t n = 0;
    for (uint32_t y = 0; y+1 < rows; ++y) {
        for (uint32_t x = 0; x+1 < cols; ++x) {
            uint32_t i = y*cols+x;
            uint32_t quad[6] = {i, i+1, i+cols, i+1, i+cols+1, i+cols};
            for (unsigned j = 0; j < 6; ++j)
                tris[n++] = quad[j];
        }
    }
    *out_tri_count = (uint32_t)(n/3);
    return true;
}
