/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Feasible velocities satisfy n.v >= b. Clip an intersection line
   to the speed ball and all constraints preceding the second plane. */
static bool lp1(const zf_plane *p, size_t j, zf_vec origin, zf_vec axis,
                double speed, zf_vec goal, bool directional, zf_vec *v)
{
    double d = speed*speed - dot(origin,origin);
    if (d < -1e-12) return false;
    double hi = sqrt(fmax(0,d)), lo = -hi;
    for (size_t k=0; k<j; ++k) {
        double slope = dot(p[k].normal,axis);
        double gap = p[k].bound - dot(p[k].normal,origin);
        if (fabs(slope) < 1e-14) {
            if (gap > 1e-12) return false;
        } else if (slope > 0) lo = fmax(lo,gap/slope);
        else hi = fmin(hi,gap/slope);
        if (lo > hi + 1e-12) return false;
    }
    double t = dot(goal,axis);
    if (directional && t != 0) t = t > 0 ? hi : lo;
    *v = add(origin,mul(axis,fmin(hi,fmax(lo,t))));
    return true;
}

/* In the plane of motion the intersection is a single point.
   In space the same calculation leaves one coordinate for LP1. */
static bool lp2(const zf_plane *p, size_t i, double speed, zf_vec goal,
                bool directional, zf_vec *v)
{
    zf_vec n = p[i].normal;
    double b = p[i].bound;
    if (fabs(b) > speed) return false;
    zf_vec center = mul(n,b);
    double r = sqrt(fmax(0,speed*speed-b*b));
    zf_vec tangent = sub(goal,mul(n,dot(n,goal)));
    *v = add(center,directional ? mul(unit(tangent,(zf_vec){0}),r) : limit(tangent,r));
    for (size_t j=0; j<i; ++j) {
        zf_vec m = p[j].normal;
        if (dot(m,*v) >= p[j].bound-1e-12) continue;
        zf_vec axis = cross(n,m);
        double d = dot(axis,axis);
        if (d < 1e-28) return false;
        double t = (p[j].bound-dot(m,center))/d;
        zf_vec point = add(center,mul(cross(axis,n),t));
        if (!lp1(p,j,point,mul(axis,1/sqrt(d)),speed,goal,directional,v))
            return false;
    }
    return true;
}

static size_t program(const zf_plane *p, size_t count, double speed, zf_vec goal,
                      bool directional, zf_vec *v)
{
    *v = directional ? mul(goal,speed) : limit(goal,speed);
    for (size_t i=0; i<count; ++i) {
        if (dot(p[i].normal,*v) >= p[i].bound-1e-12) continue;
        zf_vec candidate;
        if (!lp2(p,i,speed,goal,directional,&candidate)) return i;
        *v = candidate;
    }
    return count;
}

/* LP3 minimizes the largest shortfall. On a newly active constraint,
   earlier shortfalls must be no larger than this one. */
static void lp3(zf_workspace *w, size_t first, size_t count, size_t fixed,
                double speed, zf_vec *v)
{
    zf_plane *p = w->planes, *q = w->projected;
    double worst = 0;
    for (size_t j=0; j<fixed; ++j) q[j] = p[j];
    for (size_t i=first; i<count; ++i) {
        if (p[i].bound-dot(p[i].normal,*v) <= worst+1e-12) continue;
        size_t used = fixed;
        for (size_t j=fixed; j<i; ++j) {
            zf_vec delta = sub(p[j].normal,p[i].normal);
            double d = length(delta);
            if (d > 1e-14)
                q[used++] = (zf_plane){mul(delta,1/d),(p[j].bound-p[i].bound)/d};
        }
        zf_vec candidate;
        if (program(q,used,speed,p[i].normal,true,&candidate) == used)
            *v = candidate;
        worst = p[i].bound-dot(p[i].normal,*v);
    }
}

zf_vec zf_solve(zf_workspace *w, size_t count, size_t fixed, double speed, zf_vec goal)
{
    zf_vec v;
    size_t first = program(w->planes,count,speed,goal,false,&v);
    if (first != count) {
        ++w->fallbacks;
        lp3(w,first,count,first < fixed ? 0 : fixed,speed,&v);
    }
    return limit(v,speed);
}
