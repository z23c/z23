/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <stdint.h>

zf_spatial zf_add(zf_spatial a, double scale, zf_spatial b)
{
    for (int i = 0; i < 6; ++i) a.x[i] += scale*b.x[i];
    return a;
}

static bool finite_array(const double *x, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!isfinite(x[i])) return false;
    return true;
}

bool zf_finite(zf_spatial v)
{
    return finite_array(v.x,6);
}

bool zf_matrix_ok(const zf_matrix *m)
{
    for (int i = 0; i < 6; ++i)
        if (!finite_array(m->a[i],6)) return false;
    return true;
}

static bool valid_drive(const zf_body *b)
{
    double v[] = {b->target,b->kp,b->kd,b->lower,b->upper,b->stiffness,b->damping};
    return finite_array(v,7) && b->kp >= 0 && b->kd >= 0 &&
           b->lower <= b->upper && b->stiffness >= 0 && b->damping >= 0;
}

static bool valid_body(const zf_body *b, int i)
{
    if (b->parent < -1 || b->parent >= i || !valid_drive(b)) return false;
    if (!(b->mass > 0) || !isfinite(b->mass)) return false;
    if (!finite_array(b->offset.x,3) || !finite_array(b->com.x,3)) return false;
    double norm = 0;
    for (int j = 0; j < 3; ++j) {
        if (!(b->moments.x[j] > 0) || !isfinite(b->moments.x[j])) return false;
        norm += b->axis.x[j]*b->axis.x[j];
    }
    if (b->kind == ZF_FIXED) return isfinite(norm);
    return (b->kind == ZF_REVOLUTE || b->kind == ZF_PRISMATIC) &&
           fabs(norm-1) <= 1e-12;
}

static zf_matrix compose(zf_matrix a, zf_matrix b)
{
    zf_matrix r = {};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            for (int k = 0; k < 6; ++k) r.a[i][j] += a.a[i][k]*b.a[k][j];
    return r;
}

static bool setup(zf_link *l, const zf_body *b, const zf_link *p,
                  int j, double q, double speed)
{
    *l = (zf_link){.joint = j};
    zf_vec r = b->offset;
    for (int i = 0; i < 3; ++i) {
        if (b->kind == ZF_PRISMATIC) r.x[i] += q*b->axis.x[i];
        if (j >= 0) l->s.x[i + (b->kind == ZF_PRISMATIC ? 3 : 0)] = b->axis.x[i];
    }
    l->up = zf_transform(r,b->axis,b->kind == ZF_REVOLUTE ? q : 0);
    l->world = p ? compose(l->up,p->world) : l->up;
    l->inertia = zf_inertia(b->mass,b->com,b->moments);
    zf_spatial vj = zf_add((zf_spatial){},speed,l->s);
    l->v = p ? zf_add(vj,1,zf_apply(l->up,p->v)) : vj;
    l->c = zf_motion_cross(l->v,vj);
    l->bias = zf_force_cross(l->v,zf_apply(l->inertia,l->v));
    return zf_matrix_ok(&l->world) && zf_matrix_ok(&l->inertia) &&
           zf_finite(l->v) && zf_finite(l->c) && zf_finite(l->bias);
}

static bool disjoint(const zf_model *m, const zf_state *s, zf_work *w,
                     const zf_joints *u, void *out, size_t bytes)
{
    const void *ptr[] = {m,s,w,u,out};
    size_t sizes[] = {sizeof *m,sizeof *s,sizeof *w,sizeof *u,bytes};
    int n = bytes ? 5 : 3;
    for (int i = 0; i < n; ++i) {
        uintptr_t a = (uintptr_t)ptr[i];
        if (!ptr[i] || a > UINTPTR_MAX-sizes[i]) return false;
        for (int j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)ptr[j];
            if (a < b+sizes[j] && b < a+sizes[i]) return false;
        }
    }
    return true;
}

bool zf_prepare(const zf_model *m, const zf_state *s, zf_work *w,
                const zf_joints *u, void *out, size_t bytes)
{
    if (!disjoint(m,s,w,u,out,bytes)) return false;
    if (!m->count || m->count > ZF_MAX || !finite_array(m->gravity.x,3)) return false;
    int dof = 0;
    for (size_t i = 0; i < m->count; ++i) {
        const zf_body *b = &m->body[i];
        if (!valid_body(b,(int)i)) return false;
        const zf_link *p = b->parent < 0 ? NULL : &w->link[b->parent];
        int j = b->kind == ZF_FIXED ? -1 : dof++;
        double q = j < 0 ? 0 : s->q.x[j], v = j < 0 ? 0 : s->qd.x[j];
        if (!isfinite(q) || !isfinite(v)) return false;
        if (!setup(&w->link[i],b,p,j,q,v)) return false;
    }
    return !u || finite_array(u->x,dof);
}

bool zf_fk(const zf_model *m, const zf_state *s, zf_work *w)
{
    return zf_prepare(m,s,w,NULL,NULL,0);
}
