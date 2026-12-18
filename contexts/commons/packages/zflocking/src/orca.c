/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zf_vec perpendicular(zf_vec u)
{
    return unit((zf_vec){-u.y,u.x,0},(zf_vec){u.z<0 ? -1 : 1,0,0});
}

/* Maximize signed distance over supporting planes of the truncated
   velocity cone. Its base is the swept ball at the time horizon. */
static zf_vec sphere_normal(zf_vec p, zf_vec v, double radius, double horizon)
{
    double d = length(p);
    zf_vec axis = mul(p,1/d);
    zf_vec w = sub(v,mul(p,1/horizon));
    zf_vec n = unit(w,mul(axis,-1));
    if (dot(n,p) <= -radius) return n;
    zf_vec side = unit(cross(axis,cross(v,axis)),perpendicular(axis));
    double s = radius/d;
    return sub(mul(side,sqrt(fmax(0,1-s*s))),mul(axis,s));
}

static zf_plane pair(zf_vec p, zf_vec v, zf_vec current, double radius,
                     zf_motion motion, double share, double sign)
{
    double t = motion.horizon;
    zf_vec n;
    if (length(p) <= radius) {
        t = motion.dt;
        zf_vec away = unit(mul(p,-1),(zf_vec){sign,0,0});
        n = unit(sub(v,mul(p,1/t)),away);
    } else {
        n = sphere_normal(p,v,radius,t);
    }
    double correction = (dot(n,p)+radius)/t-dot(n,v);
    return (zf_plane){n,dot(n,current)+share*correction};
}

typedef struct {
    zf_vec a, b, velocity;
    double radius, time, best;
    zf_plane plane;
} capsule;

static void consider(capsule *c, zf_vec n)
{
    double support = fmax(dot(n,c->a),dot(n,c->b))+c->radius;
    if (support > 1e-9) return;
    double bound = fmin(0,support/c->time);
    double gap = dot(n,c->velocity)-bound;
    if (gap > c->best) {
        c->best = gap;
        c->plane = (zf_plane){n,bound};
    }
}

/* A segment contributes two circular caps, their tangent rays and
   the joining straight edge. Only supports facing the origin are visible. */
static void endpoint(capsule *c, zf_vec p)
{
    double d = length(p);
    zf_vec axis = mul(p,1/d);
    double s = c->radius/d;
    zf_vec side = mul(perpendicular(axis),sqrt(fmax(0,1-s*s)));
    zf_vec base = mul(axis,-s);
    consider(c,add(base,side));
    consider(c,sub(base,side));
    consider(c,unit(sub(c->velocity,mul(p,1/c->time)),mul(axis,-1)));
}

static zf_plane obstacle(zf_agent agent, zf_obstacle o, zf_motion m)
{
    zf_vec a = sub(o.a,agent.position), b = sub(o.b,agent.position);
    zf_vec edge = sub(b,a);
    double r = agent.radius+o.radius;
    if (length(edge) < 1e-12)
        return pair(a,agent.velocity,agent.velocity,r,m,1,1);
    double t = -dot(a,edge)/dot(edge,edge);
    zf_vec nearest = add(a,mul(edge,fmax(0,fmin(t,1))));
    zf_vec side = perpendicular(edge);
    if (length(nearest) <= r) {
        zf_vec n = unit(mul(nearest,-1),side);
        return (zf_plane){n,(r-length(nearest))/m.dt};
    }
    capsule c = {a,b,agent.velocity,r,m.horizon,-INFINITY,{{0,0,0},0}};
    consider(&c,side);
    consider(&c,mul(side,-1));
    endpoint(&c,a);
    endpoint(&c,b);
    return c.plane;
}

static bool planar(zf_agent a)
{
    return a.position.z == 0 && a.velocity.z == 0 &&
           a.goal.z == 0 && a.offset.z == 0;
}

static bool valid_obstacles(const zf_obstacle *o, size_t total, unsigned dim)
{
    for (size_t j=0; j<total; ++j) {
        if (!zf_valid(o[j].a) || !zf_valid(o[j].b)) return false;
        if (!(o[j].radius >= 0 && o[j].radius <= 1e6)) return false;
        if (dim == 2 && (o[j].a.z != 0 || o[j].b.z != 0)) return false;
        if (dim == 3 && length(sub(o[j].a,o[j].b)) != 0) return false;
    }
    return true;
}

static zf_vec preferred(zf_agent a, zf_motion m, double urgency)
{
    zf_vec delta = sub(add(a.goal,a.offset),a.position);
    zf_vec aim = mul(delta,1/m.response);
    double drift = m.bias*urgency*fmin(m.speed,length(aim));
    return limit(add(limit(aim,m.speed),mul(perpendicular(delta),drift)),m.speed);
}

static zf_vec steer(zf_workspace *w, const zf_agent *a, size_t n, size_t i,
                    zf_motion m, const zf_obstacle *o, size_t total)
{
    for (size_t j=0; j<total; ++j) w->planes[j] = obstacle(a[i],o[j],m);
    size_t used = total;
    double urgency = 0;
    zf_vec aim = sub(add(a[i].goal,a[i].offset),a[i].position);
    for (size_t j=0; j<n; ++j) {
        if (j == i) continue;
        zf_vec p = sub(a[j].position,a[i].position);
        zf_vec v = sub(a[i].velocity,a[j].velocity);
        double r = a[i].radius+a[j].radius;
        w->planes[used++] = pair(p,v,a[i].velocity,r,m,0.5,i<j ? 1 : -1);
        double ahead = dot(unit(aim,(zf_vec){0}),unit(p,(zf_vec){0}));
        double proximity = 1-length(p)/(r+2*m.speed*m.horizon);
        urgency = fmax(urgency,fmax(0,ahead)*fmax(0,proximity));
    }
    zf_vec target = preferred(a[i],m,urgency);
    size_t previous = w->fallbacks;
    zf_vec v = zf_solve(w,used,total,m.speed,target);
    if (previous != w->fallbacks) return v;
    /* Ease forward pressure in symmetric jams, retaining lateral motion. */
    double forward = dot(unit(aim,(zf_vec){0}),v);
    double demand = fmin(m.speed,length(aim)/m.response);
    if (m.bias*urgency > 0 && forward < .8*demand) {
        double yield = fmin(1,(.8*demand-forward)/(.2*demand));
        target = sub(target,mul(unit(aim,(zf_vec){0}),yield*demand));
        v = zf_solve(w,used,total,m.speed,target);
    }
    return v;
}

bool zf_orca(zf_workspace *w, zf_agent *a, size_t n, zf_motion m, unsigned dim,
             const zf_obstacle *o, size_t total)
{
    if (dim != 2 && dim != 3) return false;
    if (!zf_ready(w,a,n,m) || total > ZF_MAX) return false;
    if (total && !o) return false;
    if (!zf_disjoint(w,sizeof *w,o,total*sizeof *o) ||
        !zf_disjoint(a,n*sizeof *a,o,total*sizeof *o)) return false;
    if (!valid_obstacles(o,total,dim)) return false;
    for (size_t i=0; i<n; ++i)
        if (dim == 2 && !planar(a[i])) return false;
    w->fallbacks = 0;
    for (size_t i=0; i<n; ++i)
        w->next[i].velocity = steer(w,a,n,i,m,o,total);
    return zf_apply(w,a,n,m.dt);
}
