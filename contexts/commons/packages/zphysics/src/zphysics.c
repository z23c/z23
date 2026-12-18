/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zphysics/zphysics.h"
#include <math.h>

typedef zphysics_vec3 Vec;
typedef zphysics_body Body;
typedef zphysics_contact Contact;

static const Vec axes[] = {{1,0,0}, {0,1,0}, {0,0,1}};

static Vec add(Vec a, Vec b)
{
    return (Vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static Vec sub(Vec a, Vec b)
{
    return (Vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static Vec scale(Vec a, double s)
{
    return (Vec){a.x*s, a.y*s, a.z*s};
}

static double dot(Vec a, Vec b)
{
    double xy = a.x*b.x + a.y*b.y;
    return xy + a.z*b.z;
}

static double length(Vec a)
{
    return sqrt(dot(a, a));
}

static Vec unit(Vec a, double len)
{
    return len > 0 ? scale(a, 1/len) : axes[0];
}

static double clamp(double x, double h)
{
    return fmax(-h, fmin(x, h));
}

static Vec closest_axis_point(const Body *a, Vec p)
{
    Vec c = a->position;
    if (a->shape == ZPHYSICS_CAPSULE)
        c.y += clamp(p.y - c.y, a->half_height);
    return c;
}

static bool round_pair(const Body *a, const Body *b, Contact *out)
{
    Vec c = closest_axis_point(a, b->position);
    Vec delta = sub(b->position, c);
    double d = length(delta), depth = a->radius + b->radius - d;
    if (depth < 0)
        return false;
    Vec n = unit(delta, d);
    *out = (Contact){add(c, scale(n, a->radius - depth/2)), n, depth};
    return true;
}

/* Minimum translation axis for a point inside a centered box. */
static bool nearest_face(Vec p, Vec h, Contact *out)
{
    double best = INFINITY;
    Vec n = axes[0];
    for (int i = 0; i < 3; ++i) {
        double x = dot(p, axes[i]);
        double gap = dot(h, axes[i]) - fabs(x);
        if (gap < 0)
            return false;
        if (gap < best) {
            best = gap;
            n = scale(axes[i], x < 0 ? -1 : 1);
        }
    }
    *out = (Contact){.normal = n, .penetration = best};
    return true;
}

static double midpoint(double x, double h, double y, double k)
{
    return (fmax(x-h, y-k) + fmin(x+h, y+k))/2;
}

static bool boxes(const Body *a, const Body *b, Contact *out)
{
    Vec p = a->position, q = b->position;
    Vec h = a->half_extents, k = b->half_extents;
    if (!nearest_face(sub(q,p), add(h,k), out))
        return false;
    out->point = (Vec){midpoint(p.x,h.x,q.x,k.x), midpoint(p.y,h.y,q.y,k.y),
                       midpoint(p.z,h.z,q.z,k.z)};
    return true;
}

static bool box_sphere(const Body *a, const Body *b, Contact *out)
{
    Vec p = sub(b->position, a->position), h = a->half_extents;
    Vec q = {clamp(p.x,h.x), clamp(p.y,h.y), clamp(p.z,h.z)};
    Vec delta = sub(p,q);
    double d = length(delta);
    if (d > b->radius)
        return false;
    if (d > 0) {
        *out = (Contact){add(a->position,q), unit(delta,d), b->radius-d};
        return true;
    }
    if (!nearest_face(p,h,out))
        return false;
    out->point = add(b->position, scale(out->normal, out->penetration));
    out->penetration += b->radius;
    return true;
}

bool zphysics_collide_pair(const Body *a, const Body *b, Contact *out)
{
    if (a->shape == ZPHYSICS_AABB && b->shape == ZPHYSICS_AABB)
        return boxes(a,b,out);
    if (a->shape == ZPHYSICS_SPHERE && b->shape != ZPHYSICS_SPHERE) {
        if (!zphysics_collide_pair(b,a,out))
            return false;
        out->normal = scale(out->normal,-1);
        return true;
    }
    if (b->shape != ZPHYSICS_SPHERE)
        return false;
    return a->shape == ZPHYSICS_AABB ? box_sphere(a,b,out) : round_pair(a,b,out);
}

static double weight(const Body *a)
{
    return a->motion == ZPHYSICS_DYNAMIC && a->inv_mass > 0 ? a->inv_mass : 0;
}

static Vec velocity(const Body *a)
{
    return weight(a) && !a->sleeping ? a->velocity : (Vec){0};
}

/* Split a requested relative change in proportion to inverse mass. */
static void apply(Body *a, Body *b, Vec dv, Vec dx)
{
    double wa = weight(a), wb = weight(b), sum = wa + wb;
    if (!sum)
        return;
    if (wa) {
        a->velocity = sub(velocity(a), scale(dv, wa/sum));
        a->position = sub(a->position, scale(dx, wa/sum));
        a->sleeping = false;
    }
    if (wb) {
        b->velocity = add(velocity(b), scale(dv, wb/sum));
        b->position = add(b->position, scale(dx, wb/sum));
        b->sleeping = false;
    }
}

static void solve_pair(Body *a, Body *b, double beta)
{
    Contact c;
    if (!zphysics_collide_pair(a,b,&c))
        return;
    Vec v = sub(velocity(b), velocity(a));
    double speed = dot(v,c.normal);
    if (speed >= 0 && c.penetration == 0)
        return;
    double impulse = fmax(0,-speed) * (1 + fmin(a->restitution,b->restitution));
    Vec tangent = sub(v, scale(c.normal,speed));
    double t = length(tangent);
    double limit = impulse * sqrt(a->friction * b->friction);
    Vec dv = sub(scale(c.normal,impulse), scale(unit(tangent,t), fmin(t,limit)));
    apply(a,b,dv,scale(c.normal,beta*c.penetration));
}

#include "legacy_grid.h"

static void solve_distance(Body *bodies, size_t count, zphysics_constraint c, double beta)
{
    if (c.a >= count || c.b >= count || c.a == c.b || c.distance < 0)
        return;
    Body *a = &bodies[c.a], *b = &bodies[c.b];
    Vec delta = sub(b->position,a->position);
    double d = length(delta);
    Vec n = unit(delta,d);
    Vec v = sub(velocity(b),velocity(a));
    Vec dv = c.distance == 0 ? scale(v,-1) : scale(n,-dot(v,n));
    if (d != c.distance || dot(dv,dv) > 0)
        apply(a,b,dv,scale(n,beta*(c.distance-d)));
}

void zphysics_step(Body *bodies, size_t count,
                   const zphysics_constraint *constraints, size_t constraint_count,
                   zphysics_settings s)
{
    if (s.dt <= 0 || !s.iterations)
        return;
    double drag = 1/(1 + s.damping*s.dt);
    for (size_t i = 0; i < count; ++i) {
        Body *a = &bodies[i];
        if (!weight(a) || a->sleeping)
            continue;
        a->velocity = scale(add(a->velocity,scale(s.gravity,s.dt)),drag);
        a->position = add(a->position,scale(a->velocity,s.dt));
    }
    for (unsigned pass = 0; pass < s.iterations; ++pass) {
        if (count > 32) {
            solve_grid(bodies,count,s.baumgarte);
        } else {
            for (size_t i = 0; i < count; ++i)
                for (size_t j = i+1; j < count; ++j)
                    solve_pair(&bodies[i],&bodies[j],s.baumgarte);
        }
        for (size_t i = 0; i < constraint_count; ++i)
            solve_distance(bodies,count,constraints[i],s.baumgarte);
    }
}

typedef struct { Vec origin, direction; } Ray;

static Vec at(Ray r, double t)
{
    return add(r.origin,scale(r.direction,t));
}

static double ray_box(const Body *a, Ray r, Vec *normal)
{
    Vec p = sub(r.origin,a->position);
    double enter = 0, leave = INFINITY;
    *normal = scale(r.direction,-1);
    for (int i = 0; i < 3; ++i) {
        Vec axis = axes[i];
        double x = dot(p,axis), v = dot(r.direction,axis);
        double h = dot(a->half_extents,axis);
        if (v == 0) {
            if (fabs(x) > h)
                return INFINITY;
            continue;
        }
        double lo = (-h-x)/v, hi = (h-x)/v;
        if (fmin(lo,hi) > enter) {
            enter = fmin(lo,hi);
            *normal = scale(axis,v > 0 ? -1 : 1);
        }
        leave = fmin(leave,fmax(lo,hi));
    }
    return enter <= leave ? enter : INFINITY;
}

/* First entry into a sphere, or a cylinder after projecting onto XZ. */
static double entry(Vec offset, Vec direction, double radius)
{
    double a = dot(direction,direction), b = dot(offset,direction);
    double c = dot(offset,offset) - radius*radius;
    double disc = b*b - a*c;
    if (a == 0 || b >= 0 || c < 0 || disc < 0)
        return INFINITY;
    return c/(-b + sqrt(disc));
}

static double ray_round(const Body *a, Ray r, Vec *normal)
{
    Vec p = sub(r.origin,closest_axis_point(a,r.origin));
    if (length(p) <= a->radius) {
        *normal = scale(r.direction,-1);
        return 0;
    }
    Vec offset = sub(r.origin,a->position);
    double h = a->shape == ZPHYSICS_CAPSULE ? a->half_height : 0;
    Vec top = offset, bottom = offset;
    top.y -= h;
    bottom.y += h;
    double t = entry(top,r.direction,a->radius);
    if (h > 0) {
        t = fmin(t,entry(bottom,r.direction,a->radius));
        Vec v = r.direction;
        v.y = offset.y = 0;
        double side = entry(offset,v,a->radius);
        if (side < t && fabs(at(r,side).y - a->position.y) <= h)
            t = side;
    }
    if (isfinite(t)) {
        Vec point = at(r,t);
        Vec delta = sub(point,closest_axis_point(a,point));
        *normal = unit(delta,length(delta));
    }
    return t;
}

bool zphysics_raycast(const Body *bodies, size_t count, Vec origin, Vec direction,
                      double max_distance, zphysics_hit *out)
{
    double len = length(direction);
    if (!(len > 0))
        return false;
    Ray ray = {origin,unit(direction,len)};
    double best = INFINITY;
    for (size_t i = 0; i < count; ++i) {
        const Body *a = &bodies[i];
        Vec n;
        double t = a->shape == ZPHYSICS_AABB ? ray_box(a,ray,&n) : ray_round(a,ray,&n);
        if (t < best && t <= max_distance) {
            best = t;
            *out = (zphysics_hit){i,t,at(ray,t),n};
        }
    }
    return isfinite(best);
}
