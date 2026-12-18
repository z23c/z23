/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool overlaps(const void *p, size_t size, const Result *out)
{
    uintptr_t x = (uintptr_t)p, y = (uintptr_t)out;
    return x <= y ? y-x < size : x-y < sizeof *out;
}

static bool bounded(Vec v)
{
    return fabs(v.x)<=1e30 && fabs(v.y)<=1e30 && fabs(v.z)<=1e30;
}

static bool positive(double x)
{
    return x>=1e-30 && x<=1e30;
}

static bool hull(Body *b, const Result *out);

static bool geometry(Body *b, const Result *out)
{
    const Shape *s = b->shape;
    switch (s->kind) {
    case ZRIGIDCCD_SPHERE:
    case ZRIGIDCCD_CAPSULE:
        if (!positive(s->radius)) return false;
        b->reach = b->margin = s->radius;
        if (s->kind == ZRIGIDCCD_CAPSULE) {
            if (!positive(s->half_length)) return false;
            b->reach += s->half_length;
        }
        return true;
    case ZRIGIDCCD_OBB:
        if (!bounded(s->half)) return false;
        b->reach = norm(s->half);
        return positive(s->half.x) && positive(s->half.y) && positive(s->half.z);
    case ZRIGIDCCD_HULL:
        break;
    default:
        return false;
    }
    return hull(b,out);
}

static bool hull(Body *b, const Result *out)
{
    const Shape *s = b->shape;
    if (!s->vertices || !s->count || s->count>s->capacity ||
        s->capacity>ZRIGIDCCD_MAX_VERTICES) return false;
    if (overlaps(s->vertices,s->capacity*sizeof(Vec),out)) return false;
    for (size_t i=0; i<s->count; ++i) {
        if (!bounded(s->vertices[i])) return false;
        b->reach = fmax(b->reach,norm(s->vertices[i]));
    }
    return true;
}

static Quat normalized(Quat q)
{
    double scale = fmax(fmax(fabs(q.x),fabs(q.y)),fmax(fabs(q.z),fabs(q.w)));
    q = (Quat){q.x/scale,q.y/scale,q.z/scale,q.w/scale};
    double m = sqrt(q.x*q.x+q.y*q.y+q.z*q.z+q.w*q.w);
    return (Quat){q.x/m,q.y/m,q.z/m,q.w/m};
}

static bool valid_rotation(Quat q)
{
    if (!isfinite(q.x) || !isfinite(q.y) || !isfinite(q.z) || !isfinite(q.w))
        return false;
    return q.x || q.y || q.z || q.w;
}

static bool prepare(Body *b, const Shape *s, double dt, const Result *out)
{
    if (!s || overlaps(s,sizeof *s,out)) return false;
    if (!bounded(s->position) || !bounded(s->velocity) || !bounded(s->omega))
        return false;
    if (!valid_rotation(s->rotation)) return false;
    b->shape = s;
    b->spin = hypot(hypot(s->omega.x,s->omega.y),s->omega.z);
    return b->spin*dt<=ZRIGIDCCD_MAX_SWEEP_RAD && bounded(mul(s->velocity,dt)) && geometry(b,out);
}

static void pose(Body *b, double t)
{
    const Shape *s = b->shape;
    b->center = add(s->position,mul(s->velocity,t));
    Quat q = normalized(s->rotation);
    double angle = 0.5*t*b->spin;
    double c = cos(angle);
    Vec u = mul(s->omega,angle == 0 ? 0 : 0.5*t*(sin(angle)/angle));
    Vec v = {q.x,q.y,q.z};
    Vec w = add(add(mul(v,c),mul(u,q.w)),cross(u,v));
    b->q = normalized((Quat){w.x,w.y,w.z,c*q.w-dot(u,v)});
}

static double sample(Body *a, Body *b, Result *r, double *lower)
{
    pose(a,r->time);
    pose(b,r->time);
    Vec offset = sub(a->shape->position,b->shape->position);
    Vec speed = sub(a->shape->velocity,b->shape->velocity);
    a->relative = add(offset,mul(speed,r->time));
    double scale = a->reach+b->reach+norm(a->relative);
    if (scale>0 && scale<1e-30) return -1;
    double eps = 128*DBL_EPSILON*fmax(scale,DBL_MIN);
    ++r->iterations;
    return zrigidccd_closest(a,b,eps,r,lower) ? eps : -1;
}

static bool valid_time(double t)
{
    return t>=0 && t<=1e30;
}

zrigidccd_status zrigidccd_distance(const Shape *a, const Shape *b, double time, Result *out)
{
    Body x = {0}, y = {0};
    if (!out || !valid_time(time) || !prepare(&x,a,time,out) || !prepare(&y,b,time,out))
        return ZRIGIDCCD_INVALID;
    Result r = {.time=time};
    double lower;
    double eps = sample(&x,&y,&r,&lower);
    if (eps<0) return ZRIGIDCCD_LIMIT;
    r.status = r.distance<=eps ? ZRIGIDCCD_HIT : ZRIGIDCCD_SEPARATED;
    *out = r;
    return r.status;
}

static double angular_rate(const Body *b)
{
    return b->shape->kind == ZRIGIDCCD_SPHERE ? 0 : b->spin*b->reach;
}

static zrigidccd_status advance(Body *a, Body *b, double dt, double tol, Result *r)
{
    Vec velocity = sub(a->shape->velocity,b->shape->velocity);
    double angular = angular_rate(a)+angular_rate(b);
    while (r->iterations < ZRIGIDCCD_MAX_STEPS) {
        double lower;
        double eps = sample(a,b,r,&lower);
        if (eps<0) return ZRIGIDCCD_LIMIT;
        if (r->time==0 && r->distance<=eps) return ZRIGIDCCD_INITIAL_OVERLAP;
        if (r->distance<=tol+4*eps) return ZRIGIDCCD_HIT;
        double rate = fmax(0,dot(velocity,r->normal))+angular;
        double remaining = dt-r->time;
        double gap = lower-tol-eps;
        if (gap<=0) return ZRIGIDCCD_LIMIT;
        if (gap>rate*remaining) return ZRIGIDCCD_MISS;
        double next = fmin(dt,r->time+gap/rate);
        if (next<=r->time) return ZRIGIDCCD_LIMIT;
        r->time = next;
    }
    return ZRIGIDCCD_LIMIT;
}

zrigidccd_status zrigidccd_sweep(const Shape *a, const Shape *b, double dt,
                                  double tolerance, Result *out)
{
    Body x = {0}, y = {0};
    if (!out || !valid_time(dt) || !valid_time(tolerance)) return ZRIGIDCCD_INVALID;
    if (!prepare(&x,a,dt,out) || !prepare(&y,b,dt,out)) return ZRIGIDCCD_INVALID;
    Result r = {0};
    r.status = advance(&x,&y,dt,tolerance,&r);
    if (r.status != ZRIGIDCCD_LIMIT) *out = r;
    return r.status;
}

uint64_t zrigidccd_digest(const Result *r)
{
    if (!r) return 0;
    double fields[] = {r->a.x,r->a.y,r->a.z,r->b.x,r->b.y,r->b.z,
        r->normal.x,r->normal.y,r->normal.z,r->distance,r->time,
        r->point.x,r->point.y,r->point.z,r->status,r->iterations};
    uint64_t h = UINT64_C(14695981039346656037);
    static_assert(sizeof(double) == sizeof(uint64_t));
    for (size_t i=0; i<sizeof fields/sizeof *fields; ++i) {
        uint64_t bits = 0;
        if (!isfinite(fields[i])) return 0;
        if (fields[i]) memcpy(&bits,&fields[i],sizeof bits);
        for (int j=0; j<8; ++j) {
            h = (h ^ (bits & 255))*UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return h;
}
