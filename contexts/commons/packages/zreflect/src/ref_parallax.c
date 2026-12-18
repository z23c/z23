// SPDX-License-Identifier: Apache-2.0
#include "zref_internal.h"

static bool valid(const zref_probe *p)
{
    if (!zr_finite(p->origin) || !zr_finite(p->center) ||
        !zr_finite(p->min) || !zr_finite(p->max) ||
        !isfinite(p->fade) || p->fade <= 0) return false;
    if (p->min.x >= p->max.x || p->min.y >= p->max.y || p->min.z >= p->max.z)
        return false;
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j <= i; ++j)
            if (!(fabs(zr_dot(p->axis[i],p->axis[j])-(i == j)) <= 1e-12))
                return false;
    return true;
}

static zref_vec local(const zref_probe *p, zref_vec d)
{
    return (zref_vec){zr_dot(p->axis[0],d),zr_dot(p->axis[1],d),zr_dot(p->axis[2],d)};
}

static double distance_to_edge(const zref_probe *p, zref_vec v)
{
    zref_vec a = zr_sub(v,p->min), b = zr_sub(p->max,v);
    return fmin(fmin(a.x,b.x),fmin(fmin(a.y,b.y),fmin(a.z,b.z)));
}

static double exit_time(double x, double dx, double lo, double hi)
{
    if (dx == 0) return INFINITY;
    return ((dx > 0 ? hi : lo)-x)/dx;
}

static bool zero(zref_vec v)
{
    return v.x == 0 && v.y == 0 && v.z == 0;
}

bool zref_project(const zref_probe *p, zref_vec point, zref_vec ray, zref_vec *out)
{
    if (!p || !out || zr_overlap(p,sizeof(*p),out,sizeof(*out)) ||
        !valid(p) || !zr_finite(point) || !zr_finite(ray)) return false;
    if (zero(ray)) return false;
    ray = zr_normal(ray);
    zref_vec v = local(p,zr_sub(point,p->origin)), d = local(p,ray);
    if (!zr_finite(v) || !zr_finite(d) || distance_to_edge(p,v) < 0) return false;
    double t = fmin(exit_time(v.x,d.x,p->min.x,p->max.x),
                    exit_time(v.y,d.y,p->min.y,p->max.y));
    t = fmin(t,exit_time(v.z,d.z,p->min.z,p->max.z));
    if (!isfinite(t)) return false;
    zref_vec hit = zr_sub(zr_add(point,zr_mul(ray,t)),p->center);
    if (!zr_finite(hit) || zero(hit)) return false;
    *out = hit;
    return true;
}

static double weight(const zref_probe *p, zref_vec v)
{
    double x = fmax(0,fmin(1,distance_to_edge(p,v)/p->fade));
    return x*x*(3-2*x);
}

bool zref_weights(const zref_probe *p, size_t count, zref_vec point,
                  double *out, size_t capacity)
{
    if (!p || !out || !zr_finite(point) || count > capacity ||
        count > SIZE_MAX/sizeof(*p) ||
        zr_overlap(p,count*sizeof(*p),out,count*sizeof(*out))) return false;
    double sum = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!valid(p+i)) return false;
        zref_vec v = local(p+i,zr_sub(point,p[i].origin));
        if (!zr_finite(v)) return false;
        sum += weight(p+i,v);
    }
    if (!(sum > 0)) return false;
    for (size_t i = 0; i < count; ++i)
        out[i] = weight(p+i,local(p+i,zr_sub(point,p[i].origin)))/sum;
    return true;
}
