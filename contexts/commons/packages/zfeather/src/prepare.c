/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "prepare.h"
#include <math.h>
#include <stdint.h>

static bool series(const double *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!isfinite(p[i])) return false;
    return true;
}

bool zf_finite_matrix(const zf_matrix *a)
{
    for (int i = 0; i < 6; ++i)
        if (!series(a->a[i], 6)) return false;
    return true;
}

typedef struct { const void *p; size_t bytes; } span;

static bool intersects(span a, span b)
{
    uintptr_t x = (uintptr_t)a.p, y = (uintptr_t)b.p;
    return x <= y ? y-x < a.bytes : x-y < b.bytes;
}

static bool separate(const zf_model *m, const double *q, const double *qd,
                     const double *input, double *out, size_t len)
{
    size_t n = m->n, bytes = n*sizeof(double);
    span w = {m->work, n*sizeof(zf_work)}, dst = {out, len*sizeof(double)};
    span reads[] = {{m,sizeof *m}, {m->body,n*sizeof(zf_body)},
                    {q,bytes}, {qd,bytes}, {input,bytes}};
    for (size_t i = 0; i < sizeof reads/sizeof *reads; ++i)
        if (reads[i].p && (intersects(w,reads[i]) || intersects(dst,reads[i])))
            return false;
    return !intersects(w,dst);
}

static bool positive(zf_mat h)
{
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j <= i; ++j) {
            double t = h.a[i][j];
            if (t != h.a[j][i]) return false;
            for (int k = 0; k < j; ++k) t -= h.a[i][k]*h.a[j][k];
            if (!isfinite(t) || (i == j && t <= 0)) return false;
            h.a[i][j] = i == j ? sqrt(t) : t/h.a[j][j];
        }
    return true;
}

static bool rotation(zf_mat r)
{
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        double norm = 0;
        for (int l = 0; l < 3; ++l) {
            int a = (l+1)%3, b = (l+2)%3;
            double c = r.a[j][a]*r.a[k][b] - r.a[j][b]*r.a[k][a];
            if (!(fabs(c-r.a[i][l]) < 1e-12)) return false;
            norm += r.a[i][l]*r.a[i][l];
        }
        if (!(fabs(norm-1) < 1e-12)) return false;
    }
    return true;
}

static zf_matrix joint_transform(const zf_body *b, double q)
{
    zf_mat e = b->rotation;
    zf_vec r = b->offset, s = b->axis;
    if (b->joint == ZF_PRISMATIC) {
        for (int i = 0; i < 3; ++i)
            for (int j = 0; j < 3; ++j)
                r.v[i] += q*s.v[j]*e.a[j][i];
    } else {
        double c = cos(q), t = sin(q);
        for (int j = 0; j < 3; ++j) {
            double d = 0;
            for (int i = 0; i < 3; ++i) d += s.v[i]*b->rotation.a[i][j];
            for (int i = 0; i < 3; ++i) {
                int a = (i+1)%3, k = (i+2)%3;
                double cross = s.v[a]*b->rotation.a[k][j] - s.v[k]*b->rotation.a[a][j];
                e.a[i][j] = c*e.a[i][j] + (1-c)*s.v[i]*d - t*cross;
            }
        }
    }
    return zf_transform(e,r);
}

static bool setup(const zf_body *b, zf_work *w, double q)
{
    if (!isfinite(b->mass) || b->mass <= 0 || !positive(b->inertia) ||
        !rotation(b->rotation)) return false;
    if (b->joint != ZF_REVOLUTE && b->joint != ZF_PRISMATIC) return false;
    double norm = 0;
    for (int i = 0; i < 3; ++i) {
        norm += b->axis.v[i]*b->axis.v[i];
        w->s.v[i+3*b->joint] = b->axis.v[i];
    }
    if (!(fabs(norm-1) < 1e-12)) return false;
    w->x = joint_transform(b,q);
    w->ia = zf_inertia(b->mass,b->center,b->inertia);
    return zf_finite_matrix(&w->x) && zf_finite_matrix(&w->ia);
}

static bool order(const zf_model *m)
{
    zf_work *w = m->work;
    size_t n = m->n, tail = 0;
    for (size_t i = 0; i < n; ++i) {
        int p = m->body[i].parent;
        if (p == -1) w[tail++].order = i;
        else {
            if (p < 0 || (size_t)p >= n) return false;
            w[i].next = w[p].first;
            w[p].first = i;
        }
    }
    for (size_t i = 0; i < tail; ++i)
        for (size_t j = w[w[i].order].first; j < n; j = w[j].next)
            w[tail++].order = j;
    return tail == n;
}

static bool valid(const zf_model *m, const double *q, double *out, bool dense)
{
    if (!m || !m->work || !m->body || !q || !out) return false;
    size_t n = m->n;
    if (!n || n > m->capacity || n > SIZE_MAX/sizeof(zf_work)) return false;
    return !dense || n <= SIZE_MAX/sizeof(double)/n;
}

bool zf_prepare(const zf_model *m, const double *q, const double *qd,
                const double *input, double *out, size_t count, bool dense)
{
    if (!valid(m,q,out,dense)) return false;
    size_t n = m->n, len = dense ? n*n : n;
    if (count < len || !separate(m,q,qd,input,out,len)) return false;
    if (!dense && (!qd || !input || !series(qd,n) || !series(input,n))) return false;
    if (!series(q,n) || !series(m->gravity.v,3)) return false;
    for (size_t i = 0; i < n; ++i) {
        m->work[i] = (zf_work){.first = n};
        if (!setup(m->body+i,m->work+i,q[i])) return false;
    }
    return order(m);
}
