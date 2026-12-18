// SPDX-License-Identifier: Apache-2.0
#include "zfem_internal.h"
#include <float.h>

static mat edges(const vec x[4])
{
    return (mat){{sub(x[1],x[0]), sub(x[2],x[0]), sub(x[3],x[0])}};
}

mat fem_cofactor(mat a)
{
    return (mat){{cross(a.col[1], a.col[2]), cross(a.col[2], a.col[0]),
                  cross(a.col[0], a.col[1])}};
}

static mat transpose(mat a)
{
    vec x = a.col[0], y = a.col[1], z = a.col[2];
    return (mat){{{x.x,y.x,z.x}, {x.y,y.y,z.y}, {x.z,y.z,z.z}}};
}

double fem_norm2(mat a)
{
    double sum = 0;
    for (int i = 0; i < 3; ++i)
        sum += dot(a.col[i], a.col[i]);
    return sum;
}

bool zfem_prepare(zfem_tet *out, const vec *rest, size_t count, const size_t id[4])
{
    if (!out || !rest || !id)
        return false;
    vec x[4];
    zfem_tet t = {0};
    for (int i = 0; i < 4; ++i) {
        if (id[i] >= count || !valid(rest[id[i]]))
            return false;
        t.id[i] = id[i];
        x[i] = rest[id[i]];
    }
    t.edges = edges(x);
    mat c = fem_cofactor(t.edges);
    double d = dot(t.edges.col[0], c.col[0]);
    double h = sqrt(fem_norm2(t.edges));
    t.volume = d / 6;
    if (!isfinite(d) || !(d > 32*DBL_EPSILON*h*h*h) || t.volume <= 0)
        return false;
    t.inverse = transpose(c);
    for (int i = 0; i < 3; ++i) {
        t.inverse.col[i] = scale(t.inverse.col[i], 1/d);
        if (!valid(t.inverse.col[i]))
            return false;
    }
    *out = t;
    return true;
}

mat fem_gradient(const zfem_tet *t, const vec x[4])
{
    mat ds = edges(x), f;
    for (int i = 0; i < 3; ++i)
        f.col[i] = mul(ds, t->inverse.col[i]);
    return f;
}

// Chain rule through Ds * inverse, including the shared edge origin.
void fem_nodal(const zfem_tet *t, mat derivative, double factor, vec g[4])
{
    mat rows = transpose(t->inverse);
    g[0] = (vec){0};
    for (int i = 0; i < 3; ++i) {
        g[i+1] = scale(mul(derivative, rows.col[i]), factor);
        g[0] = sub(g[0], g[i+1]);
    }
}

bool zfem_evaluate(zfem_response *out, const zfem_tet *t,
                   const vec x[4], zfem_material m)
{
    moduli k;
    if (!out || !t || !x || !(t->volume > 0) || !fem_moduli(m, &k))
        return false;
    zfem_response r = {.F = fem_gradient(t, x)};
    mat c = fem_cofactor(r.F);
    r.J = dot(r.F.col[0], c.col[0]);
    double j = r.J - 1;
    r.energy = k.mu*(0.5*(fem_norm2(r.F)-3)-j) + 0.5*k.lambda*j*j;
    if (!isfinite(r.energy))
        return false;
    for (int i = 0; i < 3; ++i)
        r.P.col[i] = add(scale(r.F.col[i], k.mu), scale(c.col[i], k.lambda*j-k.mu));
    fem_nodal(t, r.P, -t->volume, r.force);
    for (int i = 0; i < 4; ++i)
        if (!valid(r.force[i]))
            return false;
    *out = r;
    return true;
}
