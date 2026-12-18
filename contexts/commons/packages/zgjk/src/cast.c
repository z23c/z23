/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zgjk_status advance(const Shape *a, const Shape *b, Vec motion, Result *out)
{
    Shape moved = *a;
    double t = 0;
    for (int i=0; i<128; ++i) {
        moved.center = add(a->center,mul(motion,t));
        Result r;
        zgjk_status code = zgjk_solve(&moved,b,&r);
        if (code != ZGJK_OK) return code;
        double tolerance = 128*DBL_EPSILON*norm(sub(moved.center,b->center));
        if (r.distance == 0 || (t > 0 && r.distance <= tolerance)) {
            r.time = t;
            *out = r;
            return ZGJK_OK;
        }
        Pair pair = {&moved,b,0};
        Vertex plane = zgjk_extreme(pair,r.normal);
        double lower = -dot(plane.v,r.normal)-zgjk_margin(a)-zgjk_margin(b);
        if (lower <= 0) return ZGJK_LIMIT;
        double speed = dot(motion,r.normal);
        if (speed <= 0 || lower > speed) return ZGJK_MISS;
        double next = t+lower/speed;
        if (next > 1+64*DBL_EPSILON) return ZGJK_MISS;
        if (next <= t || t == 1) return ZGJK_LIMIT;
        t = fmin(1,next);
    }
    return ZGJK_LIMIT;
}

/* Intersection with the radius neighborhood of an affine feature. */
static double entry(Vec p, Vec motion, double radius)
{
    double d = norm(p), speed = norm(motion);
    if (!speed || d < radius) return 2;
    Vec axis = unit(motion);
    double along = dot(p,axis), offset = norm(cross(p,axis));
    if (along <= 0 || offset > radius) return 2;
    double chord = sqrt((radius-offset)*(radius+offset));
    double travel = (d-radius)*(d+radius)/(along+chord);
    if (travel > speed*(1+8*DBL_EPSILON)) return 2;
    return fmin(1,travel/speed);
}

static double interval(int sign, double half, double x)
{
    return sign ? sign*half-x : 0;
}

static bool within(int sign, double half, double x)
{
    return sign || fabs(x) <= half;
}

static double feature(Vec c, Vec m, Vec h, double radius, int index)
{
    int x = index%3-1, y = index/3%3-1, z = index/9-1;
    Vec p = {interval(x,h.x,c.x),interval(y,h.y,c.y),interval(z,h.z,c.z)};
    Vec motion = {x ? m.x : 0,y ? m.y : 0,z ? m.z : 0};
    double t = entry(p,motion,radius);
    Vec q = add(c,mul(m,t));
    if (!within(x,h.x,q.x) || !within(y,h.y,q.y) || !within(z,h.z,q.z))
        return 2;
    return t;
}

static double box_time(const Shape *s, const Shape *box, Vec motion)
{
    Vec c = zgjk_rotate(box->rotation,sub(s->center,box->center),-1);
    Vec m = zgjk_rotate(box->rotation,motion,-1);
    double t = 2;
    for (int i=0; i<27; ++i)
        if (i != 13) t = fmin(t,feature(c,m,box->half,s->radius,i));
    return t;
}

static zgjk_status rounded_cast(const Shape *a, const Shape *b, Vec motion, Result *out)
{
    Result r;
    zgjk_status code = zgjk_solve(a,b,&r);
    if (code != ZGJK_OK) return code;
    double t = 0;
    if (r.distance > 0) {
        if (a->kind == ZGJK_BOX) t = box_time(b,a,mul(motion,-1));
        else if (b->kind == ZGJK_BOX) t = box_time(a,b,motion);
        else t = entry(sub(b->center,a->center),motion,a->radius+b->radius);
        if (t > 1) return ZGJK_MISS;
        Shape moved = *a;
        moved.center = add(a->center,mul(motion,t));
        code = zgjk_solve(&moved,b,&r);
        if (code != ZGJK_OK) return code;
    }
    r.time = t;
    *out = r;
    return ZGJK_OK;
}

zgjk_status zgjk_cast(const Shape *a, const Shape *b, Vec motion, Result *out)
{
    if (!zgjk_valid(a,out,sizeof *out) || !zgjk_valid(b,out,sizeof *out) ||
        !zgjk_bounded(motion)) return ZGJK_INVALID;
    if ((a->kind == ZGJK_SPHERE && (b->kind == ZGJK_SPHERE || b->kind == ZGJK_BOX)) ||
        (a->kind == ZGJK_BOX && b->kind == ZGJK_SPHERE))
        return rounded_cast(a,b,motion,out);
    return advance(a,b,motion,out);
}
