/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfeather/zfeather.h"

static void accumulate(double *r, const double *a, const double *b)
{
    for (int i = 0; i < 3; ++i) {
        int j = (i + 1) % 3, k = (i + 2) % 3;
        r[i] += a[j]*b[k] - a[k]*b[j];
    }
}

zf_spatial zf_cross(zf_spatial v, zf_spatial m)
{
    zf_spatial r = {0};
    accumulate(r.v, v.v, m.v);
    accumulate(r.v+3, v.v, m.v+3);
    accumulate(r.v+3, v.v+3, m.v);
    return r;
}

zf_spatial zf_cross_force(zf_spatial v, zf_spatial f)
{
    zf_spatial r = {0};
    accumulate(r.v, v.v, f.v);
    accumulate(r.v, v.v+3, f.v+3);
    accumulate(r.v+3, v.v, f.v+3);
    return r;
}

static zf_mat skew(zf_vec c)
{
    double x = c.v[0], y = c.v[1], z = c.v[2];
    return (zf_mat){{{0,-z,y},{z,0,-x},{-y,x,0}}};
}

zf_matrix zf_transform(zf_mat e, zf_vec offset)
{
    zf_matrix x = {0};
    zf_mat r = skew(offset);
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j) {
            x.a[i][j] = x.a[i+3][j+3] = e.a[i][j];
            for (int k = 0; k < 3; ++k)
                x.a[i+3][j] -= e.a[i][k]*r.a[k][j];
        }
    return x;
}

zf_matrix zf_inertia(double mass, zf_vec center, zf_mat inertia)
{
    zf_matrix h = {0};
    zf_mat c = skew(center);
    for (int i = 0; i < 3; ++i) {
        h.a[i+3][i+3] = mass;
        for (int j = 0; j < 3; ++j) {
            h.a[i][j+3] = h.a[j+3][i] = mass*c.a[i][j];
            h.a[i][j] = inertia.a[i][j];
            for (int k = 0; k < 3; ++k)
                h.a[i][j] += mass*(c.a[i][k]*c.a[j][k]);
        }
    }
    return h;
}

zf_spatial zf_apply(zf_matrix x, zf_spatial v)
{
    zf_spatial r = {0};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            r.v[i] += x.a[i][j]*v.v[j];
    return r;
}

zf_spatial zf_pull(zf_matrix x, zf_spatial f)
{
    zf_spatial r = {0};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            r.v[i] += x.a[j][i]*f.v[j];
    return r;
}

zf_matrix zf_congruence(zf_matrix x, zf_matrix h)
{
    zf_matrix r, t = {0};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            for (int k = 0; k < 6; ++k)
                t.a[i][j] += h.a[i][k]*x.a[k][j];
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j <= i; ++j) {
            double sum = 0;
            for (int k = 0; k < 6; ++k)
                sum += x.a[k][i]*t.a[k][j];
            r.a[i][j] = r.a[j][i] = sum;
        }
    return r;
}
