/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"
#include <stdint.h>

zltc_lobe zltc_diffuse(void)
{
    return (zltc_lobe){.inverse={{1,0,0},{0,1,0},{0,0,1}}, .amplitude=1};
}

static double edge(vec a, vec b)
{
    double la = length(a), lb = length(b);
    if (la < 1e-150 || lb < 1e-150) return 0;
    a = mul(a, 1/la);
    b = mul(b, 1/lb);
    vec c = cross(a, b);
    double s = length(c);
    return s > 0 ? atan2(s, dot(a,b)) * (c.z/s) : 0;
}

static size_t clip(vec *out, const vec *p, size_t n)
{
    size_t k = 0;
    vec a = p[n-1];
    for (size_t i=0; i<n; ++i) {
        vec b = p[i];
        if ((a.z < 0 && b.z > 0) || (a.z > 0 && b.z < 0)) {
            double t = a.z/(a.z-b.z);
            vec q = add(mul(a,1-t), mul(b,t));
            q.z = 0;
            out[k++] = q;
        }
        if (b.z >= 0) out[k++] = b;
        a = b;
    }
    return k;
}

static bool encloses(const vec *p, size_t n, double orientation)
{
    for (size_t i=0; i<n; ++i) {
        if (p[i].z != 0) return false;
        double turn = cross(p[i],p[(i+1)%n]).z;
        if (turn == 0 || (turn < 0) != (orientation < 0)) return false;
    }
    return true;
}

static bool visible(const vec *p, size_t n, zltc_side side)
{
    vec normal = {};
    for (size_t i=2; i<n; ++i) {
        vec a = add(p[i-1],mul(p[0],-1));
        vec b = add(p[i],mul(p[0],-1));
        normal = add(normal,cross(a,b));
    }
    if (!(length(normal) > 0)) return false;
    double facing = dot(normal,p[0]);
    if (facing == 0) {
        if (!encloses(p,n,normal.z)) return false;
        facing = normal.z;
    }
    return side == ZLTC_BOTH || facing < 0;
}

double zltc_polygon(const zltc_lobe *l, const vec *p, size_t n, zltc_side side)
{
    if (!usable(l,side) || !p || n < 3 || n > ZLTC_MAX) return 0;
    uintptr_t a0 = (uintptr_t)l, b0 = (uintptr_t)p;
    if (a0 <= b0 ? b0-a0 < sizeof *l : a0-b0 < n*sizeof *p) return 0;
    for (size_t i=0; i<n; ++i)
        if (!valid(p[i])) return 0;
    if (!visible(p,n,side)) return 0;
    vec q[2*ZLTC_MAX];
    size_t k = clip(q,p,n);
    if (k < 3) return 0;
    double sum = 0;
    vec a = transform(l,q[k-1]);
    for (size_t i=0; i<k; ++i) {
        vec b = transform(l,q[i]);
        sum += edge(a,b);
        a = b;
    }
    return result(sum,l->amplitude);
}
