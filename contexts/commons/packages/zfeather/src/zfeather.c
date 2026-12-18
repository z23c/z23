/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "prepare.h"
#include <math.h>

static double dot(zf_spatial a, zf_spatial b)
{
    double sum = 0;
    for (int i = 0; i < 6; ++i) sum += a.v[i]*b.v[i];
    return sum;
}

static zf_spatial add(zf_spatial a, zf_spatial b, double factor)
{
    for (int i = 0; i < 6; ++i) a.v[i] += factor*b.v[i];
    return a;
}

static bool finite6(zf_spatial v)
{
    for (int i = 0; i < 6; ++i)
        if (!isfinite(v.v[i])) return false;
    return true;
}

static bool merge(zf_work *p, zf_matrix x, zf_matrix inertia)
{
    zf_matrix h = zf_congruence(x,inertia);
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            p->ia.a[i][j] += h.a[i][j];
    return zf_finite_matrix(&p->ia);
}

static zf_spatial base(zf_vec g)
{
    return (zf_spatial){{0,0,0,-g.v[0],-g.v[1],-g.v[2]}};
}

static void velocity(const zf_model *m, const double *qd)
{
    zf_work *w = m->work;
    for (size_t k = 0; k < m->n; ++k) {
        size_t i = w[k].order;
        int p = m->body[i].parent;
        zf_work *b = w+i;
        zf_spatial joint = add((zf_spatial){0},b->s,qd[i]);
        b->v = joint;
        if (p >= 0) b->v = add(joint,zf_apply(b->x,w[p].v),1);
        b->c = zf_cross(b->v,joint);
        b->f = zf_cross_force(b->v,zf_apply(b->ia,b->v));
    }
}

static bool accelerations(const zf_model *m, const double *qdd)
{
    zf_work *w = m->work;
    for (size_t k = 0; k < m->n; ++k) {
        size_t i = w[k].order;
        int p = m->body[i].parent;
        zf_work *b = w+i;
        zf_spatial parent = p < 0 ? base(m->gravity) : w[p].a;
        b->a = add(zf_apply(b->x,parent),b->c,1);
        b->result = qdd ? qdd[i] : (b->drive-dot(b->u,b->a))/b->pivot;
        b->a = add(b->a,b->s,b->result);
        if (!finite6(b->a)) return false;
    }
    return true;
}

bool zf_rnea(const zf_model *m, const double *q, const double *qd,
             const double *qdd, double *tau, size_t count)
{
    if (!zf_prepare(m,q,qd,qdd,tau,count,false)) return false;
    velocity(m,qd);
    if (!accelerations(m,qdd)) return false;
    zf_work *w = m->work;
    for (size_t k = m->n; k-- > 0;) {
        size_t i = w[k].order;
        zf_work *b = w+i;
        b->f = add(b->f,zf_apply(b->ia,b->a),1);
        b->result = dot(b->s,b->f);
        if (!isfinite(b->result)) return false;
        int p = m->body[i].parent;
        if (p >= 0) w[p].f = add(w[p].f,zf_pull(b->x,b->f),1);
    }
    for (size_t i = 0; i < m->n; ++i) tau[i] = w[i].result;
    return true;
}

static bool eliminate(zf_work *b, zf_work *parent, double torque)
{
    b->u = zf_apply(b->ia,b->s);
    b->pivot = dot(b->s,b->u);
    b->drive = torque-dot(b->s,b->f);
    if (!isfinite(b->pivot) || b->pivot <= 0 || !isfinite(b->drive)) return false;
    if (!parent) return true;

    /* Remove the joint direction before passing inertia to the parent. */
    zf_matrix reduced = b->ia;
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            reduced.a[i][j] -= (b->u.v[i]/b->pivot)*b->u.v[j];
    zf_spatial bias = add(b->f,zf_apply(reduced,b->c),1);
    bias = add(bias,b->u,b->drive/b->pivot);
    parent->f = add(parent->f,zf_pull(b->x,bias),1);
    return merge(parent,b->x,reduced);
}

bool zf_aba(const zf_model *m, const double *q, const double *qd,
            const double *tau, double *qdd, size_t count)
{
    if (!zf_prepare(m,q,qd,tau,qdd,count,false)) return false;
    velocity(m,qd);
    zf_work *w = m->work;
    for (size_t k = m->n; k-- > 0;) {
        size_t i = w[k].order;
        int p = m->body[i].parent;
        if (!eliminate(w+i,p < 0 ? NULL : w+p,tau[i])) return false;
    }
    if (!accelerations(m,NULL)) return false;
    for (size_t i = 0; i < m->n; ++i) qdd[i] = w[i].result;
    return true;
}

bool zf_crba(const zf_model *m, const double *q, double *matrix, size_t count)
{
    if (!zf_prepare(m,q,NULL,NULL,matrix,count,true)) return false;
    size_t n = m->n;
    zf_work *w = m->work;
    for (size_t i = 0; i < n*n; ++i) matrix[i] = 0;
    for (size_t k = n; k-- > 0;) {
        size_t i = w[k].order, j = i;
        int p = m->body[i].parent;
        if (p >= 0 && !merge(w+p,w[i].x,w[i].ia)) return false;
        zf_spatial f = zf_apply(w[i].ia,w[i].s);
        for (;;) {
            double entry = dot(w[j].s,f);
            if (!isfinite(entry) || (i == j && entry <= 0)) return false;
            matrix[i*n+j] = matrix[j*n+i] = entry;
            if (m->body[j].parent < 0) break;
            f = zf_pull(w[j].x,f);
            j = (size_t)m->body[j].parent;
        }
    }
    return true;
}
