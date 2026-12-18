/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspringnet/zspringnet.h"
#include <math.h>
#include <float.h>
#include <string.h>

typedef zsn_vec vec;
typedef zsn_row row;

static vec add(vec a, vec b) { return (vec){a.x+b.x, a.y+b.y, a.z+b.z}; }
static vec sub(vec a, vec b) { return (vec){a.x-b.x, a.y-b.y, a.z-b.z}; }
static vec mul(vec a, double b) { return (vec){a.x*b, a.y*b, a.z*b}; }
static vec divide(vec a, double b) { return (vec){a.x/b, a.y/b, a.z/b}; }
static double norm(vec a) { return hypot(hypot(a.x,a.y),a.z); }
static double dot(vec a, vec b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static bool valid(vec a) { return isfinite(a.x) && isfinite(a.y) && isfinite(a.z); }
static bool nonnegative(double a) { return isfinite(a) && a >= 0; }

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x < n : x-y < m;
}

static bool derivatives(zsn_response *r, vec axis, double k, double t, double beta)
{
    double u[] = {axis.x, axis.y, axis.z};
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j) {
            double axial = u[i]*u[j], transverse = (i == j) - axial;
            double exact = -k*axial - t*transverse;
            double safe = t < 0 ? -k*axial : exact;
            double damping = beta*safe;
            if (!isfinite(exact) || !isfinite(damping)) return false;
            r->dx.a[i][j] = exact;
            r->projected_dx.a[i][j] = safe;
            r->dv.a[i][j] = damping;
        }
    }
    return true;
}

bool zsn_spring(vec d, double rest, double k, double beta, zsn_response *out)
{
    double length = norm(d);
    if (!out || !nonnegative(rest) || !nonnegative(k) || !nonnegative(beta) ||
        !isfinite(length) || length < DBL_MIN) return false;
    vec axis = divide(d,length);
    double stretch = length-rest, tension = k*stretch;
    zsn_response r = {.force = mul(axis, -tension), .potential = 0.5*tension*stretch};
    if (!valid(r.force) || !isfinite(r.potential) ||
        !derivatives(&r, axis, k, tension/length, beta)) return false;
    *out = r;
    return true;
}

static vec filter(const row *a, vec v)
{
    if (a->inertia == 0) return (vec){0};
    return sub(v, mul(a->normal, dot(v,a->normal)));
}

static bool init_row(const zsn_node *n, row *a, vec g, double drag)
{
    if (!valid(n->x) || !valid(n->v) || !nonnegative(n->mass)) return false;
    *a = (row){.force = mul(g,n->mass)};
    if (n->mode == ZSN_PIN) return valid(a->force);
    if (n->mode == ZSN_PLANE) {
        double length = norm(n->normal);
        if (!isfinite(length) || length < DBL_MIN) return false;
        a->normal = divide(n->normal,length);
    } else if (n->mode != ZSN_FREE) return false;
    double m = n->mass*drag;
    a->inertia = m;
    a->diag = (vec){m,m,m};
    return m > 0 && isfinite(m) && valid(a->force);
}

static bool assemble(zsn_work *w, size_t index, zsn_edge e,
                     const zsn_response *r, double h)
{
    row *a = &w->row[e.i], *b = &w->row[e.j];
    a->force = add(a->force,r->force);
    b->force = sub(b->force,r->force);
    zsn_matrix *block = &w->block[index];
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j) {
            double entry = -h*(r->dv.a[i][j] + h*r->projected_dx.a[i][j]);
            if (!isfinite(entry)) return false;
            block->a[i][j] = entry;
        }
    }
    vec diag = {block->a[0][0], block->a[1][1], block->a[2][2]};
    a->diag = add(a->diag,diag);
    b->diag = add(b->diag,diag);
    return valid(a->diag) && valid(b->diag) && valid(a->force) && valid(b->force);
}

static bool valid_inputs(const zsn_net *s, const zsn_work *w)
{
    return s && w && !overlaps(s,sizeof *s,w,sizeof *w) &&
           s->count && s->count <= ZSN_NODES && s->edges <= ZSN_EDGES &&
           valid(s->gravity) && nonnegative(s->alpha);
}

static bool prepare(const zsn_net *s, zsn_work *w, double h, double *energy)
{
    if (!valid_inputs(s,w)) return false;
    *energy = 0;
    for (size_t i = 0; i < s->count; ++i) {
        const zsn_node *n = &s->node[i];
        if (!init_row(n,&w->row[i],s->gravity,1+h*s->alpha)) return false;
        *energy += n->mass*(0.5*dot(n->v,n->v) - dot(s->gravity,n->x));
    }
    for (size_t i = 0; i < s->edges; ++i) {
        zsn_edge e = s->edge[i];
        if (e.i >= s->count || e.j >= s->count) return false;
        vec d = sub(s->node[e.i].x,s->node[e.j].x);
        zsn_response r;
        if (!zsn_spring(d,e.rest,e.stiffness,e.beta,&r)) return false;
        if (!assemble(w,i,e,&r,h)) return false;
        *energy += r.potential;
    }
    return isfinite(*energy);
}

static vec apply(const zsn_matrix *m, vec d)
{
    double y[3];
    for (int i = 0; i < 3; ++i)
        y[i] = m->a[i][0]*d.x + m->a[i][1]*d.y + m->a[i][2]*d.z;
    return (vec){y[0],y[1],y[2]};
}

/* Scatter each edge once, then remove constraint reactions. */
static double product(const zsn_net *s, zsn_work *w)
{
    for (size_t i = 0; i < s->count; ++i) {
        row *a = &w->row[i];
        a->q = mul(a->p,a->inertia);
    }
    for (size_t i = 0; i < s->edges; ++i) {
        zsn_edge e = s->edge[i];
        row *a = &w->row[e.i], *b = &w->row[e.j];
        vec f = apply(&w->block[i],sub(a->p,b->p));
        a->q = add(a->q,f);
        b->q = sub(b->q,f);
    }
    double sum = 0;
    for (size_t i = 0; i < s->count; ++i) {
        row *a = &w->row[i];
        a->q = filter(a,a->q);
        sum += dot(a->p,a->q);
    }
    return sum;
}

static double precondition(zsn_work *w, size_t count)
{
    double sum = 0;
    for (size_t i = 0; i < count; ++i) {
        row *a = &w->row[i];
        if (!a->inertia) continue;
        vec z = {a->r.x/a->diag.x,a->r.y/a->diag.y,a->r.z/a->diag.z};
        a->z = filter(a,z);
        double term = dot(a->r,a->z);
        if (term == 0 && norm(a->r) > 0) return NAN;
        sum += term;
    }
    return sum;
}

static bool impulse(vec v, double scale, vec *out)
{
    *out = mul(v,scale);
    return valid(*out) && (v.x == 0 || out->x != 0) &&
           (v.y == 0 || out->y != 0) && (v.z == 0 || out->z != 0);
}

/* Solve directly for next velocity, starting at zero. */
static bool solve(const zsn_net *s, zsn_work *w, double h)
{
    for (size_t i = 0; i < s->count; ++i) {
        row *a = &w->row[i];
        if (!a->inertia) continue;
        vec momentum, load;
        if (!impulse(s->node[i].v,s->node[i].mass,&momentum) ||
            !impulse(a->force,h,&load)) return false;
        a->r = filter(a,add(momentum,load));
    }
    double rho = precondition(w,s->count), target = rho*1e-26;
    double ratio = 0;
    for (size_t step = 0; step < 12*s->count; ++step) {
        if (!nonnegative(rho)) return false;
        if (rho <= target) return true;
        for (size_t i = 0; i < s->count; ++i) {
            row *a = &w->row[i];
            a->p = filter(a,add(a->z,mul(a->p,ratio)));
        }
        double den = product(s,w);
        if (!isfinite(den) || den <= 0) return false;
        double scale = rho/den;
        for (size_t i = 0; i < s->count; ++i) {
            row *a = &w->row[i];
            a->v = filter(a,add(a->v,mul(a->p,scale)));
            a->r = filter(a,sub(a->r,mul(a->q,scale)));
        }
        double next = precondition(w,s->count);
        ratio = next/rho;
        rho = next;
    }
    return nonnegative(rho) && rho <= target;
}

bool zsn_step(zsn_net *s, zsn_work *w, double h)
{
    double energy;
    if (!isfinite(h) || h <= 0 || !prepare(s,w,h,&energy) || !solve(s,w,h))
        return false;
    for (size_t i = 0; i < s->count; ++i) {
        row *a = &w->row[i];
        a->x = add(s->node[i].x,mul(a->v,h));
        if (!valid(a->x) || !valid(a->v)) return false;
    }
    for (size_t i = 0; i < s->edges; ++i) {
        zsn_edge e = s->edge[i];
        vec d = sub(w->row[e.i].x,w->row[e.j].x);
        zsn_response r;
        if (!zsn_spring(d,e.rest,e.stiffness,e.beta,&r)) return false;
    }
    for (size_t i = 0; i < s->count; ++i) {
        s->node[i].x = w->row[i].x;
        s->node[i].v = w->row[i].v;
    }
    return true;
}

static uint64_t mix(uint64_t hash, double value)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits = 0;
    if (value != 0) memcpy(&bits,&value,sizeof bits);
    for (int i = 0; i < 8; ++i) {
        hash = (hash ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return hash;
}

bool zsn_measure(const zsn_net *s, zsn_work *w, zsn_report *out)
{
    double energy;
    if (!out || overlaps(out,sizeof *out,s,sizeof *s) ||
        overlaps(out,sizeof *out,w,sizeof *w) || !prepare(s,w,0,&energy)) return false;
    uint64_t hash = mix(UINT64_C(14695981039346656037),energy);
    double sum = 0;
    for (size_t i = 0; i < s->count; ++i) {
        const row *a = &w->row[i];
        vec f = filter(a,a->force), x = s->node[i].x;
        sum = hypot(sum,norm(f));
        hash = mix(mix(mix(hash,x.x),x.y),x.z);
    }
    if (!isfinite(sum)) return false;
    *out = (zsn_report){energy,sum,hash};
    return true;
}
