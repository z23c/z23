/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

void zw_outer(zw_matrix *m, zw_point a, zw_point b, double w)
{
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            m->a[i][j] += w * a.v[i] * b.v[j];
}

zw_point zw_apply(zw_matrix m, zw_point p)
{
    zw_point q = {};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            q.v[i] += m.a[i][j] * p.v[j];
    return q;
}

static const zw_point axes[] = {{{1,0,0}}, {{0,1,0}}, {{0,0,1}}};

static void turn(zw_point *x, zw_point *y, double c, double s)
{
    zw_point old = *x;
    *x = add(scale(old, c), -s, *y);
    *y = add(scale(*y, c), s, old);
}

/* One-sided Jacobi: orthogonalize columns while accumulating right vectors. */
static bool pair(zw_point u[], zw_point v[], int i, int j)
{
    double a = dot(u[i],u[i]), b = dot(u[j],u[j]), h = dot(u[i],u[j]);
    if (fabs(h) <= DBL_EPSILON * sqrt(a) * sqrt(b)) return false;
    double z = (b-a) / (2*h);
    double t = copysign(1.0, z) / (fabs(z) + hypot(1,z));
    double c = 1 / hypot(1,t);
    turn(&u[i], &u[j], c, t*c);
    turn(&v[i], &v[j], c, t*c);
    return true;
}

static void frame(zw_point a[], int d)
{
    a[0] = scale(a[0], 1/sqrt(dot(a[0],a[0])));
    if (d == 2) {
        a[1] = cross(axes[2], a[0]);
        a[2] = axes[2];
        return;
    }
    zw_point n = cross(a[0],a[1]);
    if (dot(n,n) < DBL_MIN)
        n = cross(a[0], axes[fabs(a[0].v[0]) > 0.7 ? 1 : 0]);
    a[2] = scale(n, 1/sqrt(dot(n,n)));
    a[1] = cross(a[2], a[0]);
}

zw_matrix zw_polar(zw_matrix m, int d)
{
    zw_matrix identity = {{{1,0,0},{0,1,0},{0,0,1}}};
    zw_point u[3], v[3];
    double peak = 0;
    for (int i = 0; i < d; ++i) {
        v[i] = axes[i];
        u[i] = zw_apply(m,v[i]);
        for (int j = 0; j < d; ++j) peak = fmax(peak, fabs(u[i].v[j]));
    }
    if (!peak) return identity;
    for (int i = 0; i < d; ++i)
        for (int j = 0; j < d; ++j) u[i].v[j] /= peak;
    for (int sweep = 0; sweep < 24; ++sweep) {
        bool changed = false;
        for (int i = 0; i < d; ++i)
            for (int j = i+1; j < d; ++j) changed |= pair(u,v,i,j);
        if (!changed) break;
    }
    /* Complete both bases with the same handedness on the weakest axis. */
    for (int i = 0; i < d; ++i)
        for (int j = i+1; j < d; ++j)
            if (dot(u[j],u[j]) > dot(u[i],u[i])) {
                turn(&u[i],&u[j],0,1);
                turn(&v[i],&v[j],0,1);
            }
    frame(u,d);
    frame(v,d);
    zw_matrix r = {};
    for (int i = 0; i < 3; ++i) zw_outer(&r,u[i],v[i],1);
    return r;
}
