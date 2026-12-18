/* SPDX-License-Identifier: Apache-2.0 */
#include "zdec_internal.h"

static zd_vec cross(zd_vec a, zd_vec b)
{
    zd_vec v;
    for (int i = 0; i < 3; ++i) {
        int j = (i + 1) % 3, k = (i + 2) % 3;
        v.c[i] = a.c[j]*b.c[k] - a.c[k]*b.c[j];
    }
    return v;
}

static bool face(const zdec_vec *tri, zd_vec *normal)
{
    for (int i = 0; i < 3; ++i)
        if (!zd_finite(tri[i])) return false;
    zd_vec origin = zd_from(tri[0]);
    *normal = cross(zd_sub(zd_from(tri[1]), origin), zd_sub(zd_from(tri[2]), origin));
    return zd_unit(normal);
}

static zd_vec intersection(zd_vec a, zd_vec b, int axis, double limit)
{
    double t = (limit - a.c[axis]) / (b.c[axis] - a.c[axis]);
    for (int i = 0; i < 3; ++i)
        a.c[i] += t * (b.c[i] - a.c[i]);
    a.c[axis] = limit;
    return a;
}

/* Each half-space adds at most one vertex to a convex polygon. Emit
   vertices on the plane once, only interpolating strict crossings. */
static size_t cut(const zd_vec *in, size_t count, zd_vec *out,
                  int axis, double limit)
{
    size_t n = 0;
    zd_vec a = in[count - 1];
    double sign = limit > 0 ? 1 : -1;
    double da = sign * (a.c[axis] - limit);
    for (size_t i = 0; i < count; ++i) {
        zd_vec b = in[i];
        double db = sign * (b.c[axis] - limit);
        if (da * db < 0) {
            if (n == ZDEC_VERTICES) return 0;
            out[n++] = intersection(a, b, axis, limit);
        }
        if (db <= 0) {
            if (n == ZDEC_VERTICES) return 0;
            out[n++] = b;
        }
        a = b;
        da = db;
    }
    return n;
}

static bool has_area(const zd_vec *v, size_t n)
{
    for (size_t i = 2; i < n; ++i) {
        zd_vec c = cross(zd_sub(v[i-1], v[0]), zd_sub(v[i], v[0]));
        if (zd_dot(c, c) > 0) return true;
    }
    return false;
}

static zdec_vertex vertex(const zdec_decal *d, const zd_box *box, zd_vec v,
                          zd_vec normal, float eps, uint64_t age)
{
    zdec_vertex out;
    zd_vec world = zd_from(d->center);
    for (int i = 0; i < 3; ++i) {
        out.local[i] = v.c[i];
        for (int j = 0; j < 3; ++j)
            world.c[j] += box->axis[i].c[j] * v.c[i];
    }
    for (int j = 0; j < 3; ++j)
        out.position[j] = world.c[j] + eps * normal.c[j];
    out.hit = zd_sample(d, box, v, normal, age);
    return out;
}

bool zdec_clip(const zdec_decal *d, const zdec_vec tri[3], float eps,
               uint64_t age, zdec_polygon *out)
{
    if (!out) return false;
    out->count = 0;
    zd_vec normal;
    if (!zdec_valid(d) || !tri || !isfinite(eps) || eps < 0 || !face(tri, &normal))
        return false;
    zd_box box = zd_basis(d);
    zd_vec buf[2][ZDEC_VERTICES];
    for (int i = 0; i < 3; ++i) buf[0][i] = zd_local(d, &box, tri[i]);
    size_t n = 3;
    for (int i = 0; i < 3; ++i) {
        n = cut(buf[0], n, buf[1], i, -box.h[i]);
        if (n < 3) return false;
        n = cut(buf[1], n, buf[0], i, box.h[i]);
        if (n < 3) return false;
    }
    for (size_t i = 0; i < n; ++i)
        for (int j = 0; j < 3; ++j)
            buf[0][i].c[j] = fmax(-box.h[j], fmin(box.h[j], buf[0][i].c[j]));
    if (!has_area(buf[0], n)) return false;
    for (size_t i = 0; i < n; ++i)
        out->vertices[i] = vertex(d, &box, buf[0][i], normal, eps, age);
    out->count = n;
    return true;
}
