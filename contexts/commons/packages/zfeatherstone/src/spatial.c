/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfeatherstone/zfeatherstone.h"
#include <math.h>

static zf_vec cross(zf_vec a, zf_vec b)
{
    zf_vec r;
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        r.x[i] = a.x[j]*b.x[k] - a.x[k]*b.x[j];
    }
    return r;
}

static zf_vec part(zf_spatial v, int i)
{
    return (zf_vec){{v.x[i], v.x[i+1], v.x[i+2]}};
}

static zf_vec sum(zf_vec a, zf_vec b)
{
    for (int i = 0; i < 3; ++i) a.x[i] += b.x[i];
    return a;
}

static zf_spatial pair(zf_vec a, zf_vec b)
{
    return (zf_spatial){{a.x[0], a.x[1], a.x[2], b.x[0], b.x[1], b.x[2]}};
}

zf_spatial zf_motion_cross(zf_spatial v, zf_spatial w)
{
    zf_vec a = part(v,0), b = part(v,3), c = part(w,0), d = part(w,3);
    return pair(cross(a,c), sum(cross(a,d), cross(b,c)));
}

zf_spatial zf_force_cross(zf_spatial v, zf_spatial f)
{
    zf_vec a = part(v,0), b = part(v,3), n = part(f,0), p = part(f,3);
    return pair(sum(cross(a,n), cross(b,p)), cross(a,p));
}

zf_spatial zf_apply(zf_matrix m, zf_spatial v)
{
    zf_spatial r = {};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j) r.x[i] += m.a[i][j]*v.x[j];
    return r;
}

zf_spatial zf_transpose_apply(zf_matrix m, zf_spatial f)
{
    zf_spatial r = {};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j) r.x[i] += m.a[j][i]*f.x[j];
    return r;
}

zf_matrix zf_transform(zf_vec offset, zf_vec axis, double angle)
{
    double c = cos(angle), s = sin(angle);
    zf_matrix m = {};
    for (int j = 0; j < 3; ++j) {
        zf_vec e = {};
        e.x[j] = 1;
        zf_vec k = cross(axis,e);
        for (int i = 0; i < 3; ++i) {
            double r = c*e.x[i] + (1-c)*axis.x[i]*axis.x[j] - s*k.x[i];
            m.a[i][j] = m.a[i+3][j+3] = r;
        }
    }
    for (int j = 0; j < 3; ++j) {
        zf_vec e = {};
        e.x[j] = 1;
        zf_spatial t = zf_apply(m, pair(cross(e,offset), (zf_vec){}));
        for (int i = 0; i < 3; ++i) m.a[i+3][j] = t.x[i];
    }
    return m;
}

zf_matrix zf_inertia(double mass, zf_vec com, zf_vec moments)
{
    zf_matrix m = {};
    for (int j = 0; j < 6; ++j) {
        zf_spatial e = {};
        e.x[j] = 1;
        zf_vec w = part(e,0), p = sum(part(e,3), cross(w,com));
        for (int i = 0; i < 3; ++i) p.x[i] *= mass;
        zf_vec n = cross(com,p);
        for (int i = 0; i < 3; ++i) {
            m.a[i][j] = n.x[i] + moments.x[i]*w.x[i];
            m.a[i+3][j] = p.x[i];
        }
    }
    return m;
}
