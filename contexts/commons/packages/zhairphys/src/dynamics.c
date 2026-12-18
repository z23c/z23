/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static double weight(const zh_rod *r, size_t i)
{
    if (r->node[i].pinned) return 0;
    double l = i ? r->edge[i-1].length : 0;
    if (i+1<r->n) l += r->edge[i].length;
    return 2/(l*r->density);
}

static bool project(zh_rod *r, const zh_step_config *c)
{
    double lambda[ZH_CAP] = {0};
    double alpha = c->compliance/(c->dt*c->dt);
    for (unsigned pass=0; pass<c->iterations; ++pass) {
        for (size_t i=0; i+1<r->n; ++i) {
            double a = weight(r,i), b = weight(r,i+1);
            if (a+b == 0) continue;
            V *x = &r->node[i].x, *y = &r->node[i+1].x;
            V e = sub(*y,*x);
            double l = norm(e);
            if (!positive(l)) return false;
            double dl = (r->edge[i].length-l-alpha*lambda[i])/(a+b+alpha);
            lambda[i] += dl;
            V correction = mul(e,dl/l);
            *x = sub(*x,mul(correction,a));
            *y = add(*y,mul(correction,b));
        }
    }
    return true;
}

static void predict(zh_rod *r, const zh_step_config *c, const zh_result *s)
{
    double dt = c->dt;
    for (size_t i=0; i<r->n; ++i) {
        zh_node *n = &r->node[i];
        const zh_sample *q = &s->at[i];
        if (!n->pinned) {
            V acc = add(c->gravity,mul(add(q->force,n->load),weight(r,i)));
            V v = add(n->velocity,mul(add(acc,mul(c->wind,c->drag)),dt));
            n->x = add(n->x,mul(v,dt/(1+dt*(c->damping+c->drag))));
        }
        if (i+1 == r->n) break;
        zh_edge *e = &r->edge[i];
        if (e->locked) e->omega = 0;
        else {
            double inertia = r->density*e->length;
            e->omega = (e->omega+dt*q->torque/inertia)/(1+dt*c->damping);
            e->theta += dt*e->omega;
        }
    }
}

static bool config_ok(const zh_step_config *c)
{
    return positive(c->dt) && valid(c->gravity) && valid(c->wind)
        && scalar(c->compliance) && c->compliance>=0
        && scalar(c->drag) && c->drag>=0 && scalar(c->damping)
        && c->damping>=0 && c->iterations>0 && c->iterations<=10000;
}

bool zh_step(zh_rod *r, const zh_step_config *c)
{
    zh_result s;
    if (!r || !c || !separate(r,sizeof *r,c,sizeof *c)
        || !config_ok(c) || !zh_evaluate(r,&s)) return false;
    zh_rod next = *r;
    predict(&next,c,&s);
    if (!project(&next,c)) return false;
    for (size_t i=0; i<r->n; ++i)
        next.node[i].velocity = mul(sub(next.node[i].x,r->node[i].x),1/c->dt);
    if (!zh_evaluate(&next,&s)) return false;
    for (size_t i=0; i+1<r->n; ++i) {
        next.edge[i].reference_t = s.at[i].t;
        next.edge[i].reference_u = s.at[i].u;
        next.edge[i].reference_twist = s.at[i].ref_twist;
    }
    *r = next;
    return true;
}

static uint64_t mix(uint64_t h, double x)
{
    static_assert(sizeof(double)==sizeof(uint64_t));
    uint64_t u = 0;
    if (x != 0) memcpy(&u,&x,sizeof u);
    for (unsigned i=0; i<8; ++i) {
        h = (h^(u&255))*UINT64_C(1099511628211);
        u >>= 8;
    }
    return h;
}

static uint64_t vector_hash(uint64_t h, V a)
{
    return mix(mix(mix(h,a.x),a.y),a.z);
}

bool zh_digest(const zh_rod *r, uint64_t *out)
{
    zh_result s;
    if (!r || !out || !separate(r,sizeof *r,out,sizeof *out)
        || !zh_evaluate(r,&s)) return false;
    uint64_t h = mix(UINT64_C(14695981039346656037),r->n);
    h = mix(mix(mix(h,r->bend),r->twist),r->density);
    for (size_t i=0; i<r->n; ++i) {
        const zh_node *n = &r->node[i];
        h = vector_hash(vector_hash(h,n->x),n->velocity);
        h = mix(mix(vector_hash(h,n->load),n->k1_bar),n->k2_bar);
        h = mix(mix(h,n->m_bar),n->pinned);
        if (i+1 == r->n) break;
        const zh_edge *e = &r->edge[i];
        h = mix(mix(mix(h,e->length),e->theta),e->omega);
        h = mix(mix(h,e->locked),e->reference_twist);
        h = vector_hash(vector_hash(h,e->reference_t),e->reference_u);
    }
    *out = h;
    return true;
}
