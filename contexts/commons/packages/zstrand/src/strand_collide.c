// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"

static zstr_capsule at_time(zstr_capsule c, double t)
{
    c.a = add(c.a,scale(c.velocity_a,t));
    c.b = add(c.b,scale(c.velocity_b,t));
    return c;
}

static vec offset(vec p, const zstr_capsule *c, double *u)
{
    vec axis = sub(c->b,c->a);
    double n = dot(axis,axis);
    *u = n > 0 ? fmin(1,fmax(0,dot(sub(p,c->a),axis)/n)) : 0;
    return sub(sub(p,c->a),scale(axis,*u));
}

double zstr_clearance(vec p, double radius, const zstr_capsule *c)
{
    double u;
    if (!c || !finite_vec(p) || !finite_vec(c->a) || !finite_vec(c->b)
        || !(radius >= 0) || !(c->radius >= 0) || !isfinite(radius+c->radius))
        return NAN;
    vec v = offset(p,c,&u);
    return sqrt(dot(v,v)) - (radius+c->radius);
}

static vec perpendicular(vec axis)
{
    double n = dot(axis,axis);
    if (n == 0)
        return (vec){1,0,0};
    vec e = axis.x*axis.x < n/2 ? (vec){1,0,0} : (vec){0,1,0};
    vec v = cross(axis,e);
    return scale(v,1/sqrt(dot(v,v)));
}

static void project(zstr_particle *p, double radius, zstr_capsule c, double h)
{
    double u;
    vec v = offset(p->pos,&c,&u);
    double dist = sqrt(dot(v,v));
    double depth = radius+c.radius-dist;
    if (depth <= 0)
        return;
    vec n = dist > 0 ? scale(v,1/dist) : perpendicular(sub(c.b,c.a));
    vec velocity = add(scale(c.velocity_a,1-u),scale(c.velocity_b,u));
    vec slip = sub(sub(p->pos,p->previous),scale(velocity,h));
    vec tangent = sub(slip,scale(n,dot(n,slip)));
    double length = sqrt(dot(tangent,tangent));
    p->pos = add(p->pos,scale(n,depth));
    if (length > 0)
        p->pos = sub(p->pos,scale(tangent,fmin(1,c.friction*depth/length)));
}

void zstr_contacts(zstr_rod *r, const zstr_scene *s, double time, double h)
{
    for (size_t j=0; j<s->capsule_count; ++j) {
        zstr_capsule c = at_time(s->capsules[j],time);
        for (size_t i=s->attach; i<r->count; ++i)
            if (r->particles[i].inv_mass > 0)
                project(&r->particles[i],r->radius,c,h);
    }
}

bool zstr_clear(const zstr_rod *r, const zstr_scene *s)
{
    for (size_t j=0; j<s->capsule_count; ++j) {
        zstr_capsule c = at_time(s->capsules[j],s->dt);
        for (size_t i=0; i<r->count; ++i)
            if (!(zstr_clearance(r->particles[i].pos,r->radius,&c) >= -1e-9))
                return false;
    }
    return true;
}
