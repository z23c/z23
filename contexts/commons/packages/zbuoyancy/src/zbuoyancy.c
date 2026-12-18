/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbuoyancy/zbuoyancy.h"
#include <math.h>
#include <stdint.h>

static zb_vec add(zb_vec a, zb_vec b)
{
    return (zb_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zb_vec sub(zb_vec a, zb_vec b)
{
    return (zb_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static zb_vec scale(zb_vec a, double k)
{
    return (zb_vec){a.x*k, a.y*k, a.z*k};
}

static double dot(zb_vec a, zb_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zb_vec cross(zb_vec a, zb_vec b)
{
    return (zb_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double length(zb_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

/* Keep products through the force and moment integrals in range. */
static bool bounded(double x)
{
    return fabs(x) <= 1e20;
}

static bool valid(zb_vec v)
{
    return bounded(v.x) && bounded(v.y) && bounded(v.z);
}

static bool parameters(const zb_body *b)
{
    double values[] = {b->density, b->gravity, b->pressure, b->friction,
                       b->slam_length, b->linear_damping, b->angular_damping};
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i)
        if (!bounded(values[i]) || values[i] < 0) return false;
    return valid(b->center_of_mass) && valid(b->velocity) && valid(b->omega)
        && bounded(b->water_y) && b->density > 0 && b->gravity > 0;
}

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x < n : x-y < m;
}

static zb_status check(const zb_body *b, const zb_triangle *f, size_t n,
                       zb_patch *p, size_t cap, zb_result *r)
{
    if (!b || !f || !n || !p || !r) return ZB_INVALID;
    if (n > PTRDIFF_MAX / sizeof *f || cap > PTRDIFF_MAX / sizeof *p)
        return ZB_RANGE;
    if (!cap) return ZB_CAPACITY;
    size_t nf = n * sizeof *f, np = cap * sizeof *p;
    if (overlap(b,sizeof *b,p,np) || overlap(f,nf,p,np) ||
        overlap(r,sizeof *r,p,np) || overlap(b,sizeof *b,r,sizeof *r) ||
        overlap(f,nf,r,sizeof *r)) return ZB_INVALID;
    return parameters(b) ? ZB_OK : ZB_INVALID;
}

typedef struct {
    zb_vec v[4], entry, exit;
    size_t n;
    bool cut;
} polygon;

static double surface(const zb_body *b, zb_vec v)
{
    return b->height ? b->height(v.x, v.z, b->context) : b->water_y;
}

/* Interpolate from the wet end in both directions for shared edges. */
static bool clip(const zb_body *b, zb_triangle t, polygon *poly)
{
    zb_vec v[] = {t.a, t.b, t.c};
    double d[3];
    for (int i = 0; i < 3; ++i) {
        double h = surface(b, v[i]);
        if (!bounded(h)) return false;
        d[i] = h - v[i].y;
    }
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3;
        bool wet = d[i] > 0;
        if (wet) poly->v[poly->n++] = v[i];
        if (wet == (d[j] > 0)) continue;
        int a = wet ? i : j, c = wet ? j : i;
        double u = d[a] / (d[a]-d[c]);
        zb_vec point = d[c] == 0 ? v[c] : add(v[a],scale(sub(v[c],v[a]),u));
        poly->v[poly->n++] = point;
        if (wet) poly->exit = point;
        else poly->entry = point;
        poly->cut = true;
    }
    return true;
}

typedef struct {
    zb_result r;
    zb_vec first, origin;
    double sx, sz;
} integral;

/* Signed tetrahedron relative to the hull bounds center. */
static void tetra(integral *s, zb_vec a, zb_vec b, zb_vec c)
{
    double volume = dot(a,cross(b,c)) / 6;
    s->r.volume += volume;
    s->first = add(s->first,scale(add(a,add(b,c)),volume/4));
}

static double second(double a, double b)
{
    return (a*a + a*b + b*b)/6;
}

/* Reverse the wet boundary and fan to the surface above the local origin. */
static void cap_face(integral *s, const polygon *poly, zb_vec g, double h)
{
    zb_vec a = sub(poly->entry,g), b = sub(poly->exit,g);
    tetra(s,(zb_vec){0,h-g.y,0},a,b);
    double area = cross(a,b).y/2;
    s->r.water_area += area;
    s->sx += area*(a.x+b.x)/3;
    s->sz += area*(a.z+b.z)/3;
    s->r.ixx += area*second(a.z,b.z);
    s->r.izz += area*second(a.x,b.x);
}

static void loads(const zb_body *b, zb_patch *p, zb_vec arm, zb_vec normal,
                  bool cut, zb_result *r)
{
    zb_vec velocity = add(b->velocity,cross(b->omega,arm));
    double speed = dot(velocity,normal);
    zb_vec tangent = sub(velocity,scale(normal,speed));
    double mass = b->density*p->area;
    p->pressure = scale(normal,-0.5*mass*b->pressure*speed*fabs(speed));
    p->friction = scale(tangent,-0.5*mass*b->friction*length(tangent));
    p->impulse = scale(normal,cut && velocity.y < 0 ? -mass*b->slam_length*fmax(speed,0) : 0);
    zb_vec drag = add(p->pressure,p->friction);
    r->drag = add(r->drag,drag);
    r->drag_torque = add(r->drag_torque,cross(arm,drag));
    r->impulse = add(r->impulse,p->impulse);
    r->angular_impulse = add(r->angular_impulse,cross(arm,p->impulse));
}

static zb_status integrate(integral *s, const zb_body *b, zb_triangle t,
                           size_t index, zb_patch *out, size_t capacity, bool cut)
{
    zb_vec normal = cross(sub(t.b,t.a),sub(t.c,t.a));
    double twice = length(normal);
    if (!twice) return ZB_OK;
    if (s->r.count >= capacity) return ZB_CAPACITY;
    zb_vec g = s->origin;
    zb_vec a = sub(t.a,g), u = sub(t.b,g), v = sub(t.c,g);
    tetra(s,a,u,v);
    zb_vec arm = add(sub(g,b->center_of_mass),scale(add(a,add(u,v)),1.0/3));
    normal = (zb_vec){normal.x/twice, normal.y/twice, normal.z/twice};
    zb_patch *p = &out[s->r.count++];
    *p = (zb_patch){.face=t, .source=index, .area=twice/2};
    loads(b,p,arm,normal,cut,&s->r);
    return ZB_OK;
}

static zb_status finish(integral *s, const zb_body *b)
{
    zb_result *r = &s->r;
    if (r->volume < 0 || r->water_area < 0) return ZB_INVALID;
    if (!r->volume) return ZB_OK;
    zb_vec arm = {s->first.x/r->volume,s->first.y/r->volume,s->first.z/r->volume};
    if (!valid(scale(arm,0.25))) return ZB_RANGE;
    r->center = add(s->origin,arm);
    arm = add(sub(s->origin,b->center_of_mass),arm);
    r->buoyancy.y = b->density*b->gravity*r->volume;
    r->righting = cross(arm,r->buoyancy);
    r->damping = scale(b->velocity,-b->linear_damping);
    r->damping_torque = scale(b->omega,-b->angular_damping);
    if (r->water_area > 0) {
        r->ixx -= s->sz*s->sz/r->water_area;
        r->izz -= s->sx*s->sx/r->water_area;
        r->bm_x = r->ixx/r->volume;
        r->bm_z = r->izz/r->volume;
        if (!isfinite(r->bm_x) || !isfinite(r->bm_z)) return ZB_RANGE;
    }
    r->gm_x = arm.y + r->bm_x;
    r->gm_z = arm.y + r->bm_z;
    return ZB_OK;
}

static bool origin(const zb_triangle *faces, size_t n, zb_vec *out)
{
    zb_vec lo = faces[0].a, hi = lo;
    for (size_t i = 0; i < n; ++i) {
        zb_vec vertices[] = {faces[i].a, faces[i].b, faces[i].c};
        for (int j = 0; j < 3; ++j) {
            zb_vec v = vertices[j];
            if (!valid(v)) return false;
            lo = (zb_vec){fmin(lo.x,v.x), fmin(lo.y,v.y), fmin(lo.z,v.z)};
            hi = (zb_vec){fmax(hi.x,v.x), fmax(hi.y,v.y), fmax(hi.z,v.z)};
        }
    }
    *out = scale(add(lo,hi),0.5);
    return true;
}

zb_status zb_evaluate(const zb_body *b, const zb_triangle *faces, size_t count,
                      zb_patch *patches, size_t capacity, zb_result *result)
{
    zb_status status = check(b,faces,count,patches,capacity,result);
    if (status != ZB_OK) return status;
    integral s = {};
    if (!origin(faces,count,&s.origin)) return ZB_RANGE;
    double h = surface(b,s.origin);
    if (!bounded(h)) return ZB_RANGE;
    for (size_t i = 0; i < count; ++i) {
        polygon poly = {};
        if (!clip(b,faces[i],&poly)) return ZB_RANGE;
        if (poly.cut) cap_face(&s,&poly,s.origin,h);
        for (size_t j = 2; j < poly.n; ++j) {
            zb_triangle t = {poly.v[0],poly.v[j-1],poly.v[j]};
            status = integrate(&s,b,t,i,patches,capacity,poly.cut);
            if (status != ZB_OK) return status;
        }
    }
    status = finish(&s,b);
    if (status == ZB_OK) *result = s.r;
    return status;
}
