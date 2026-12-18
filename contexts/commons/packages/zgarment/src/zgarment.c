// SPDX-License-Identifier: Apache-2.0
#include "zgrm_internal.h"
#include <string.h>

static bool bounded(vec v)
{
    return dot(v,v) <= 1e12;
}

static bool coefficient(double x)
{
    return x >= 0 && x <= 1e6;
}

static bool valid_bend(const zgrm_world *w, const zgrm_link *c)
{
    unsigned i=c->i, j=c->j, k=c->k, l=c->l;
    return k<w->count && l<w->count && k!=l && k!=i && k!=j &&
           l!=i && l!=j && fabs(c->rest)<=acos(-1.0);
}

static bool valid_link(const zgrm_world *w, const zgrm_link *c)
{
    unsigned i=c->i, j=c->j;
    if (i>=w->count || j>=w->count || i==j || !coefficient(c->compliance))
        return false;
    if (c->kind == ZGRM_BEND)
        return valid_bend(w,c);
    if (!(c->rest>0 && c->rest<=1e6))
        return false;
    if (c->kind == ZGRM_TETHER)
        return w->point[i].pinned && !w->point[j].pinned;
    return c->kind == ZGRM_EDGE;
}

static bool valid_geometry(const zgrm_world *w)
{
    for (unsigned i=0; i<w->count; ++i) {
        const zgrm_point *p = w->point+i;
        if (!bounded(p->x) || !bounded(p->v) || !bounded(p->target) ||
            !(p->mass>=1e-9 && p->mass<=1e6))
            return false;
    }
    for (unsigned i=0; i<w->faces; ++i) {
        zgrm_face f = w->face[i];
        if (f.i>=w->count || f.j>=w->count || f.k>=w->count ||
            f.i==f.j || f.i==f.k || f.j==f.k)
            return false;
    }
    return true;
}

static bool valid_topology(const zgrm_world *w)
{
    if (!w->count || w->count>ZGRM_POINTS || w->links>ZGRM_LINKS ||
        w->faces>ZGRM_FACES || w->capsules>w->max_capsules ||
        w->max_capsules>ZGRM_CAPSULES)
        return false;
    for (unsigned i=0; i<w->links; ++i)
        if (!valid_link(w,w->link+i))
            return false;
    return valid_geometry(w);
}

static bool valid_body(const zgrm_capsule *c)
{
    return bounded(c->a) && bounded(c->b) && bounded(c->next_a) &&
           bounded(c->next_b) && c->radius>0 && coefficient(c->radius) &&
           coefficient(c->friction);
}

static bool valid_settings(const zgrm_world *w)
{
    return w->iterations>0 && w->iterations<=128 && w->substeps>0 &&
           w->substeps<=128 && bounded(w->gravity) && bounded(w->wind) &&
           bounded(w->gust) && coefficient(w->frequency) && coefficient(w->damping) &&
           coefficient(w->drag) && coefficient(w->lift) && coefficient(w->strand_drag);
}

static bool predict(const zgrm_world *w, zgrm_work *s, double h, unsigned step)
{
    double decay = exp(-w->damping*h);
    zgrm_forces(w,s,w->time+(step-1)*h);
    for (unsigned i=0; i<w->count; ++i) {
        zgrm_point *p = s->point+i;
        s->old[i] = p->x;
        if (p->pinned)
            p->x = mix(w->point[i].x,p->target,(double)step/w->substeps);
        else {
            vec acc = add(w->gravity,scale(s->force[i],1/p->mass));
            p->x = add(p->x,scale(add(scale(p->v,decay),scale(acc,h)),h));
        }
        if (!bounded(p->x))
            return false;
    }
    return true;
}

static bool advance(const zgrm_world *w, zgrm_work *s, double h, unsigned step)
{
    if (!predict(w,s,h,step))
        return false;
    zgrm_solve(w,s,h);
    if (!zgrm_contacts(w,s,step))
        return false;
    for (unsigned i=0; i<w->count; ++i) {
        zgrm_point *p = s->point+i;
        p->v = scale(sub(p->x,s->old[i]),1/h);
        if (!bounded(p->x) || !bounded(p->v))
            return false;
    }
    return true;
}

static bool separate_storage(const zgrm_world *w, const zgrm_work *s)
{
    uintptr_t a = (uintptr_t)w, b = (uintptr_t)s;
    return w && s && (a<=b ? b-a>=sizeof *w : a-b>=sizeof *s);
}

bool zgrm_step(zgrm_world *w, zgrm_work *s, double dt)
{
    if (!separate_storage(w,s))
        return false;
    if (!(dt>=1e-7 && dt<=1) || !isfinite(w->time) || !(w->time+dt>w->time) ||
        !valid_settings(w) || !valid_topology(w))
        return false;
    for (unsigned i=0; i<w->capsules; ++i)
        if (!valid_body(w->capsule+i))
            return false;
    size_t bytes = w->count*sizeof *w->point;
    memcpy(s->point,w->point,bytes);
    for (unsigned k=1; k<=w->substeps; ++k)
        if (!advance(w,s,dt/w->substeps,k))
            return false;
    memcpy(w->point,s->point,bytes);
    for (unsigned i=0; i<w->capsules; ++i) {
        w->capsule[i].a = w->capsule[i].next_a;
        w->capsule[i].b = w->capsule[i].next_b;
    }
    w->time += dt;
    return true;
}

// CRC-64/ECMA over scalar representations only, excluding struct padding.
static uint64_t sample(uint64_t crc, double value)
{
    unsigned char bytes[sizeof value];
    memcpy(bytes,&value,sizeof value);
    for (size_t i=0; i<sizeof value; ++i) {
        crc ^= (uint64_t)bytes[i]<<56;
        for (unsigned j=0; j<8; ++j)
            crc = (crc<<1) ^ ((crc>>63) ? UINT64_C(0x42f0e1eba9ea3693) : 0);
    }
    return crc;
}

uint64_t zgrm_digest(const zgrm_world *w)
{
    if (!w || w->count>ZGRM_POINTS)
        return 0;
    uint64_t crc = sample(w->count,w->time);
    for (unsigned i=0; i<w->count; ++i) {
        vec x = w->point[i].x, v = w->point[i].v;
        crc = sample(sample(sample(crc,x.x),x.y),x.z);
        crc = sample(sample(sample(crc,v.x),v.y),v.z);
    }
    return crc;
}
