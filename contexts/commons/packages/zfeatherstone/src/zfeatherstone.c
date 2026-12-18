/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double dot(zf_spatial a, zf_spatial b)
{
    double r = 0;
    for (int i = 0; i < 6; ++i) r += a.x[i]*b.x[i];
    return r;
}

static double drive(const zf_body *b, const zf_state *s, int j)
{
    double q = s->q.x[j], v = s->qd.x[j];
    double force = b->kp*(b->target-q) - b->kd*v;
    if (q < b->lower)
        force += b->stiffness*(b->lower-q) - b->damping*fmin(v,0);
    if (q > b->upper)
        force += b->stiffness*(b->upper-q) - b->damping*fmax(v,0);
    return force;
}

static zf_link *parent(const zf_model *m, zf_work *w, int i)
{
    int p = m->body[i].parent;
    return p < 0 ? NULL : &w->link[p];
}

/* Accumulate X transpose I X one basis vector at a time. */
static bool merge(zf_link *p, const zf_link *l)
{
    for (int j = 0; j < 6; ++j) {
        zf_spatial x;
        for (int i = 0; i < 6; ++i) x.x[i] = l->up.a[i][j];
        zf_spatial f = zf_transpose_apply(l->up,zf_apply(l->inertia,x));
        for (int i = 0; i < 6; ++i) p->inertia.a[i][j] += f.x[i];
    }
    return zf_matrix_ok(&p->inertia);
}

static bool eliminate(zf_link *l, double torque)
{
    l->column = zf_apply(l->inertia,l->s);
    l->pivot = dot(l->column,l->s);
    l->residual = torque - dot(l->s,l->bias);
    if (!(l->pivot > 0) || !isfinite(l->pivot) || !isfinite(l->residual)) return false;
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            l->inertia.a[i][j] -= (l->column.x[i]/l->pivot)*l->column.x[j];
    return zf_matrix_ok(&l->inertia);
}

static bool backward(const zf_model *m, const zf_state *s,
                     const zf_joints *tau, zf_work *w)
{
    for (int i = (int)m->count-1; i >= 0; --i) {
        zf_link *l = &w->link[i], *p = parent(m,w,i);
        int j = l->joint;
        if (j >= 0 && !eliminate(l,tau->x[j]+drive(&m->body[i],s,j))) return false;
        if (!p) continue;
        if (!merge(p,l)) return false;
        zf_spatial f = zf_add(l->bias,1,zf_apply(l->inertia,l->c));
        if (j >= 0) f = zf_add(f,l->residual/l->pivot,l->column);
        p->bias = zf_add(p->bias,1,zf_transpose_apply(l->up,f));
        if (!zf_finite(p->bias)) return false;
    }
    return true;
}

static zf_spatial base_accel(const zf_model *m, const zf_link *p, const zf_link *l)
{
    zf_spatial a = {};
    for (int k = 0; k < 3; ++k) a.x[k+3] = -m->gravity.x[k];
    return zf_add(l->c,1,zf_apply(l->up,p ? p->a : a));
}

bool zf_aba(const zf_model *m, const zf_state *s, const zf_joints *tau,
            zf_work *w, zf_joints *qdd)
{
    if (!zf_prepare(m,s,w,tau,qdd,sizeof *qdd) || !backward(m,s,tau,w)) return false;
    zf_joints r = {};
    for (int i = 0; i < (int)m->count; ++i) {
        zf_link *l = &w->link[i];
        l->a = base_accel(m,parent(m,w,i),l);
        if (l->joint >= 0) {
            double a = (l->residual-dot(l->column,l->a))/l->pivot;
            r.x[l->joint] = a;
            l->a = zf_add(l->a,a,l->s);
        }
        if (!zf_finite(l->a)) return false;
    }
    *qdd = r;
    return true;
}

bool zf_rnea(const zf_model *m, const zf_state *s, const zf_joints *qdd,
             zf_work *w, zf_joints *tau)
{
    if (!zf_prepare(m,s,w,qdd,tau,sizeof *tau)) return false;
    zf_joints r = {};
    for (int i = 0; i < (int)m->count; ++i) {
        zf_link *l = &w->link[i];
        l->a = base_accel(m,parent(m,w,i),l);
        if (l->joint >= 0) l->a = zf_add(l->a,qdd->x[l->joint],l->s);
        l->bias = zf_add(l->bias,1,zf_apply(l->inertia,l->a));
        if (!zf_finite(l->bias)) return false;
    }
    for (int i = (int)m->count-1; i >= 0; --i) {
        zf_link *l = &w->link[i], *p = parent(m,w,i);
        int j = l->joint;
        if (j >= 0) {
            r.x[j] = dot(l->s,l->bias)-drive(&m->body[i],s,j);
            if (!isfinite(r.x[j])) return false;
        }
        if (p) {
            p->bias = zf_add(p->bias,1,zf_transpose_apply(l->up,l->bias));
            if (!zf_finite(p->bias)) return false;
        }
    }
    *tau = r;
    return true;
}

static bool mass_column(const zf_model *m, zf_work *w, int i, zf_mass *r)
{
    const zf_link *l = &w->link[i];
    int j = l->joint;
    zf_spatial f = zf_apply(l->inertia,l->s);
    while (i >= 0) {
        l = &w->link[i];
        int k = l->joint;
        if (k >= 0) {
            double h = dot(l->s,f);
            if (!isfinite(h) || (k == j && h <= 0)) return false;
            r->h[k][j] = r->h[j][k] = h;
        }
        i = m->body[i].parent;
        if (i >= 0) f = zf_transpose_apply(l->up,f);
    }
    return true;
}

bool zf_crba(const zf_model *m, const zf_state *s, zf_work *w, zf_mass *out)
{
    zf_joints zero = {};
    if (!zf_prepare(m,s,w,&zero,out,sizeof *out)) return false;
    zf_mass r = {};
    for (int i = (int)m->count-1; i >= 0; --i) {
        zf_link *l = &w->link[i], *p = parent(m,w,i);
        if (l->joint >= 0 && !mass_column(m,w,i,&r)) return false;
        if (p && !merge(p,l)) return false;
    }
    *out = r;
    return true;
}

bool zf_rk4(const zf_model *m, const zf_state *s, const zf_joints *tau,
            double dt, zf_work *w, zf_state *next)
{
    if (!(dt > 0) || !isfinite(dt)) return false;
    if (!zf_prepare(m,s,w,tau,next,sizeof *next)) return false;
    const double weight[] = {1,2,2,1}, shift[] = {0.5,0.5,1,0};
    zf_state stage = *s, r = *s;
    for (int k = 0; k < 4; ++k) {
        zf_joints acc;
        if (!zf_aba(m,&stage,tau,w,&acc)) return false;
        for (size_t i = 0; i < m->count; ++i) {
            int j = w->link[i].joint;
            if (j < 0) continue;
            double v = stage.qd.x[j], a = acc.x[j];
            r.q.x[j] += (dt/6)*weight[k]*v;
            r.qd.x[j] += (dt/6)*weight[k]*a;
            stage.q.x[j] = s->q.x[j] + dt*shift[k]*v;
            stage.qd.x[j] = s->qd.x[j] + dt*shift[k]*a;
            if (!isfinite(r.q.x[j]) || !isfinite(r.qd.x[j])) return false;
        }
    }
    *next = r;
    return true;
}
