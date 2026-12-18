/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* XPBD tetrahedra with two constraints on the deformation gradient F:
 * deviatoric ||F||^2 - 3 and hydrostatic det(F) - 1. Both vanish together
 * only when F is a rotation, so the rest shape is stable. */
#include "zcloth_internal.h"

/* Columns f[j] of F = Ds * inv_rest. */
static void deformation(const Cloth *c, const struct zcl_nh_tet *t, D3 f[3])
{
    D3 x0 = wide(c->pos[t->v[0]]), edge[3];
    for (unsigned k = 0; k < 3; ++k)
        edge[k] = sub(wide(c->pos[t->v[k+1]]), x0);
    for (unsigned j = 0; j < 3; ++j) {
        f[j] = (D3){0};
        for (unsigned k = 0; k < 3; ++k)
            f[j] = add(f[j], scale(edge[k], t->inv_rest[3*k+j]));
    }
}

/* Vertex gradients of a constraint whose derivative by F has columns p. */
static bool apply(Cloth *c, const struct zcl_nh_tet *t, const D3 p[3],
                  double error, double alpha, double *lambda)
{
    D3 grad[4] = {0};
    for (unsigned k = 0; k < 3; ++k) {
        for (unsigned j = 0; j < 3; ++j)
            grad[k+1] = add(grad[k+1], scale(p[j], t->inv_rest[3*k+j]));
        grad[0] = sub(grad[0], grad[k+1]);
    }
    return zcl__cloth_project(c, 4, t->v, grad, error, alpha, lambda);
}

bool zcl__nh_solve(Cloth *c, struct zcl_nh_tet *t, double h2)
{
    double per_volume = 1.0/(t->rest_vol*h2);
    D3 f[3], p[3];
    deformation(c, t, f);
    for (unsigned j = 0; j < 3; ++j)
        p[j] = scale(f[j], 2);
    double shear = dot(f[0], f[0]) + dot(f[1], f[1]) + dot(f[2], f[2]) - 3;
    if (!apply(c, t, p, shear, t->dev_compliance*per_volume, &t->lambda_dev))
        return false;
    deformation(c, t, f);
    p[0] = cross(f[1], f[2]);
    p[1] = cross(f[2], f[0]);
    p[2] = cross(f[0], f[1]);
    return apply(c, t, p, dot(f[0], p[0]) - 1, t->vol_compliance*per_volume,
                 &t->lambda_vol);
}

static bool valid_nh(const struct zcl_nh_tet *t, uint32_t n)
{
    for (unsigned i = 0; i < 4; ++i) {
        if (t->v[i] >= n)
            return false;
        for (unsigned j = 0; j < i; ++j)
            if (t->v[i] == t->v[j])
                return false;
    }
    for (unsigned i = 0; i < 9; ++i)
        if (!isfinite(t->inv_rest[i]))
            return false;
    return isfinite(t->rest_vol) && t->rest_vol > 0 &&
        nonnegative(t->dev_compliance) && nonnegative(t->vol_compliance);
}

bool zcl__nh_valid(const Cloth *c, const struct zcl_nh_tet *tets, uint32_t n)
{
    if ((n && !tets) || !fits(n, sizeof(*tets)))
        return false;
    for (uint32_t i = 0; i < n; ++i)
        if (!valid_nh(&tets[i], c->vert_count))
            return false;
    return true;
}

bool zcl_cloth_nh_tet_init(struct zcl_nh_tet *tet, const Vec *rest, uint32_t n,
    const uint32_t v[4], float dev_compliance, float vol_compliance)
{
    if (!tet || !rest || !v || v[0] >= n || v[1] >= n || v[2] >= n || v[3] >= n)
        return false;
    D3 m[3];
    for (unsigned k = 0; k < 3; ++k)
        m[k] = sub(wide(rest[v[k+1]]), wide(rest[v[0]]));
    D3 rows[3] = {cross(m[1], m[2]), cross(m[2], m[0]), cross(m[0], m[1])};
    double det = dot(m[0], rows[0]);
    if (!(det > 1e-6*length(m[0])*length(m[1])*length(m[2])) || det/6 > FLT_MAX)
        return false;
    struct zcl_nh_tet t = {.v={v[0], v[1], v[2], v[3]}, .rest_vol=(float)(det/6),
        .dev_compliance=dev_compliance, .vol_compliance=vol_compliance};
    for (unsigned k = 0; k < 3; ++k) {
        Vec row;
        if (!store(&row, scale(rows[k], 1/det)))
            return false;
        t.inv_rest[3*k] = row.x;
        t.inv_rest[3*k+1] = row.y;
        t.inv_rest[3*k+2] = row.z;
    }
    if (!valid_nh(&t, n))
        return false;
    *tet = t;
    return true;
}
