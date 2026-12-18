/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zs_vec unit(zs_vec v)
{
    double h = norm(v);
    if (!(h>0) || !isfinite(h)) return (zs_vec){NAN,NAN,NAN};
    return (zs_vec){v.x/h,v.y/h,v.z/h};
}

zs_frame zs_start(zs_vec tangent, zs_vec up)
{
    zs_vec t = unit(tangent);
    zs_vec b = unit(cross(t,unit(up)));
    zs_vec n = unit(cross(b,t));
    return (zs_frame){t,n,b,valid(t)&&valid(n)&&valid(b)};
}

zs_frame zs_transport(zs_frame f, zs_vec tangent)
{
    if (!f.ok) return (zs_frame){0};
    zs_vec t = unit(tangent), axis = cross(f.tangent,t);
    double sine = norm(axis), cosine = dot(f.tangent,t);
    if (!sine) {
        if (cosine<0) return (zs_frame){0};
        return zs_start(t,f.normal);
    }
    zs_vec k = unit(axis);
    zs_vec n = add(mul(f.normal,cosine),mul(cross(k,f.normal),sine));
    return zs_start(t,add(n,mul(k,dot(k,f.normal)*(1-cosine))));
}

static double gradient(zs_sample a, zs_vec target)
{
    return dot(sub(a.p,target),a.d1);
}

static double refine(zs_curve c, zs_vec target, size_t i, double lo, double hi)
{
    double t = (lo+hi)/2;
    for (int k=0; k<64; ++k) {
        zs_sample a = zs_local(c,i,t);
        double g = gradient(a,target);
        double h = dot(a.d1,a.d1)+dot(sub(a.p,target),a.d2);
        if (!a.ok || !isfinite(g) || !isfinite(h)) return NAN;
        if (g==0) return t;
        if (g>0) hi=t;
        else lo=t;
        double next = h>0 ? t-g/h : NAN;
        if (next==t) break;
        t = next>lo && next<hi ? next : (lo+hi)/2;
    }
    return t;
}

typedef struct { double distance, u; } nearest;

static bool consider(nearest *best, zs_sample a, zs_vec target, double u)
{
    double distance = norm(sub(a.p,target));
    if (!a.ok || !isfinite(distance)) return false;
    if (distance<best->distance) *best = (nearest){distance,u};
    return true;
}

static bool search(nearest *best, zs_curve c, zs_vec target, size_t i, size_t steps)
{
    zs_sample a = zs_local(c,i,0);
    if (!consider(best,a,target,i)) return false;
    double last = gradient(a,target);
    if (!isfinite(last)) return false;
    for (size_t j=1; j<=steps; ++j) {
        double t = (double)j/steps;
        a = zs_local(c,i,t);
        double g = gradient(a,target);
        if (!a.ok || !isfinite(g)) return false;
        if (last<0 && g>=0) {
            double root = g==0 ? t : refine(c,target,i,(double)(j-1)/steps,t);
            if (!isfinite(root) || !consider(best,zs_local(c,i,root),target,i+root))
                return false;
        }
        last = g;
    }
    return consider(best,a,target,i+1);
}

double zs_project(zs_curve c, zs_vec target, size_t steps)
{
    size_t n = zs_spans(c);
    if (!n || !steps || steps>=SIZE_MAX/n || !valid(target)) return NAN;
    if (steps>2147483647) return NAN;
    if (steps<16) steps=16;
    nearest best = {INFINITY,NAN};
    for (size_t i=0; i<n; ++i)
        if (!search(&best,c,target,i,steps)) return NAN;
    return best.u;
}
