// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"

static quat interpolate(quat from, quat to, double t)
{
    if (from.w*to.w + dot(from.v,to.v) < 0)
        to = (quat){-to.w,scale(to.v,-1)};
    return unit((quat){from.w*(1-t)+to.w*t,add(scale(from.v,1-t),scale(to.v,t))});
}

static void predict_frames(zstr_rod *r, const zstr_scene *s, double h, quat root)
{
    for (size_t i=0; i+1<r->count; ++i) {
        zstr_frame *f = &r->frames[i];
        f->previous = f->q;
        f->stretch_lambda = f->bend_lambda = (vec){0};
        if (i==0 && s->attach)
            f->q = root;
        else if (f->inv_inertia > 0)
            f->q = unit(mul(f->q,increment(scale(f->angular_velocity,h))));
    }
}

static void predict(zstr_rod *r, const zstr_scene *s, double h, vec root)
{
    for (size_t i=0; i<r->count; ++i) {
        zstr_particle *p = &r->particles[i];
        p->previous = p->pos;
        if (i==0 && s->attach) {
            p->pos = root;
            continue;
        }
        if (p->inv_mass == 0)
            continue;
        vec d = director(r->frames[i ? i-1 : 0].q);
        vec wind = s->wind;
        if (s->wind_offsets)
            wind = add(wind,s->wind_offsets[i]);
        vec relative = sub(add(p->vel,scale(s->gravity,h)),wind);
        vec tangent = scale(d,dot(d,relative));
        vec normal = sub(relative,tangent);
        vec v = add(wind,add(scale(normal,1/(1+h*s->normal_drag)),
                             scale(tangent,1/(1+h*s->tangent_drag))));
        p->pos = add(p->pos,scale(v,h));
    }
}

static void velocities(zstr_rod *r, double h)
{
    for (size_t i=0; i<r->count; ++i) {
        zstr_particle *p = &r->particles[i];
        p->vel = scale(sub(p->pos,p->previous),1/h);
        if (i+1 == r->count)
            break;
        zstr_frame *f = &r->frames[i];
        quat delta = shortest(mul(conjugate(f->previous),f->q));
        double n = sqrt(dot(delta.v,delta.v));
        double angle = 2*atan2(n,delta.w);
        f->angular_velocity = scale(delta.v,n > 0 ? angle/n/h : 0);
    }
}

static bool advance(zstr_rod *r, const zstr_scene *s)
{
    double h = s->dt/s->substeps;
    vec start = r->particles[0].pos;
    quat initial = r->frames[0].q;
    for (unsigned k=0; k<s->substeps; ++k) {
        double t = (k+1.0)/s->substeps;
        vec root = add(scale(start,1-t),scale(s->root,t));
        quat q = s->attach ? interpolate(initial,s->orientation,t) : initial;
        predict_frames(r,s,h,q);
        predict(r,s,h,root);
        for (unsigned j=0; j<s->iterations; ++j) {
            zstr_solve(r,s->attach,h);
            zstr_contacts(r,s,t*s->dt,h);
        }
        velocities(r,h);
        if (!zstr_valid(r,s))
            return false;
    }
    return zstr_clear(r,s);
}

bool zstr_step(zstr_rod *r, const zstr_scene *s)
{
    if (!zstr_valid(r,s))
        return false;
    for (size_t i=0; i<r->count; ++i) {
        zstr_particle *p = &r->particles[i];
        p->saved_pos = p->pos;
        p->saved_vel = p->vel;
        if (i+1 < r->count) {
            zstr_frame *f = &r->frames[i];
            f->saved_q = f->q;
            f->saved_velocity = f->angular_velocity;
        }
    }
    if (advance(r,s))
        return true;
    for (size_t i=0; i<r->count; ++i) {
        zstr_particle *p = &r->particles[i];
        p->pos = p->saved_pos;
        p->vel = p->saved_vel;
        if (i+1 < r->count) {
            zstr_frame *f = &r->frames[i];
            f->q = f->saved_q;
            f->angular_velocity = f->saved_velocity;
        }
    }
    return false;
}
