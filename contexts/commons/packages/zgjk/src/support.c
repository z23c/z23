/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool scalar(double x) { return fabs(x) <= 1e30; }
bool zgjk_bounded(Vec a) { return scalar(a.x) && scalar(a.y) && scalar(a.z); }

static bool overlaps(const void *p, size_t m, const void *q, size_t n)
{
    uintptr_t a = (uintptr_t)p, b = (uintptr_t)q;
    return a <= b ? b-a < m : a-b < n;
}

static bool hull(const Shape *s, const void *out, size_t bytes)
{
    if (!s->points || !s->count || s->count > s->capacity ||
        s->count > ZGJK_MAX_POINTS) return false;
    size_t n = s->count * sizeof(Vec);
    if (overlaps(s->points,n,out,bytes) || overlaps(s->points,n,s,sizeof *s))
        return false;
    for (size_t i=0; i<s->count; ++i)
        if (!zgjk_bounded(s->points[i])) return false;
    return true;
}

static bool dimensions(const Shape *s)
{
    return scalar(s->radius) && s->radius >= 0 &&
           scalar(s->half_height) && s->half_height >= 0 &&
           zgjk_bounded(s->half) && s->half.x >= 0 &&
           s->half.y >= 0 && s->half.z >= 0;
}

bool zgjk_valid(const Shape *s, const void *out, size_t bytes)
{
    if (!s || !out || overlaps(s,sizeof *s,out,bytes)) return false;
    if ((unsigned)s->kind > ZGJK_HULL || !dimensions(s) || !zgjk_bounded(s->center))
        return false;
    zgjk_quat q = s->rotation;
    if (!zgjk_bounded((Vec){q.x,q.y,q.z}) || !scalar(q.w)) return false;
    double n = q.x*q.x+q.y*q.y+q.z*q.z+q.w*q.w;
    if (!(fabs(n-1) <= 32*DBL_EPSILON)) return false;
    return s->kind != ZGJK_HULL || hull(s,out,bytes);
}

Vec zgjk_rotate(zgjk_quat q, Vec v, double sign)
{
    Vec u = {q.x,q.y,q.z};
    Vec t = mul(cross(u,v),2);
    return add(v,add(mul(t,sign*q.w),cross(u,t)));
}

static double side(double d, double h) { return d == 0 ? 0 : d > 0 ? h : -h; }

static Vec cloud(const Shape *s, Vec d)
{
    Vec best = s->points[0];
    for (size_t i=1; i<s->count; ++i)
        if (dot(s->points[i],d) > dot(best,d)) best = s->points[i];
    return best;
}

static Vec local(const Shape *s, Vec d)
{
    Vec h = s->half;
    double z = s->half_height;
    switch (s->kind) {
    case ZGJK_SPHERE: return (Vec){0};
    case ZGJK_CAPSULE: return (Vec){0,0,side(d.z,z)};
    case ZGJK_BOX: return (Vec){side(d.x,h.x),side(d.y,h.y),side(d.z,h.z)};
    case ZGJK_HULL: return cloud(s,d);
    default: break;
    }
    double rho = hypot(d.x,d.y);
    if (s->kind == ZGJK_CONE && 2*z*d.z >= s->radius*rho)
        return (Vec){0,0,z};
    double base = s->kind == ZGJK_CONE ? -z : side(d.z,z);
    if (!rho) return (Vec){0,0,base};
    return (Vec){d.x/rho*s->radius,d.y/rho*s->radius,base};
}

static Vec support(const Shape *s, Vec d)
{
    Vec p = local(s,zgjk_rotate(s->rotation,d,-1));
    return add(s->center,zgjk_rotate(s->rotation,p,1));
}

double zgjk_margin(const Shape *s)
{
    return s->kind == ZGJK_SPHERE || s->kind == ZGJK_CAPSULE ? s->radius : 0;
}

Vertex zgjk_extreme(Pair pair, Vec d)
{
    Vec a = support(pair.a,d), b = support(pair.b,mul(d,-1));
    return (Vertex){a,b,sub(a,b)};
}

zgjk_status zgjk_support(const Shape *s, Vec d, Vec *out)
{
    if (!zgjk_valid(s,out,sizeof *out) || !zgjk_bounded(d)) return ZGJK_INVALID;
    double scale = fmax(fabs(d.x),fmax(fabs(d.y),fabs(d.z)));
    if (!scale) return ZGJK_INVALID;
    d = (Vec){d.x/scale,d.y/scale,d.z/scale};
    *out = add(support(s,d),mul(unit(d),zgjk_margin(s)));
    return ZGJK_OK;
}

Vec zgjk_axis(const Shape *s)
{
    return zgjk_rotate(s->rotation,(Vec){0,0,1},1);
}
