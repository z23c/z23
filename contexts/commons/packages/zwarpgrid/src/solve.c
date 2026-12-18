/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>
#include <string.h>

static zw_point delta(const zw_point *x, zw_edge e)
{
    return add(x[e.i],-1,x[e.j]);
}

static double error(zw_point x, zw_point y)
{
    zw_point r = add(x,-1,y);
    return dot(r,r);
}

double zw_local(zw_mesh *m)
{
    memset(m->rotation,0,sizeof m->rotation);
    for (size_t k = 0; k < m->edges; ++k) {
        zw_edge e = m->edge[k];
        zw_point x = delta(m->position,e), p = delta(m->rest,e);
        zw_outer(&m->rotation[e.i],x,p,e.weight);
        zw_outer(&m->rotation[e.j],x,p,e.weight);
    }
    for (size_t i = 0; i < m->count; ++i)
        m->rotation[i] = zw_polar(m->rotation[i],m->dim);
    double energy = 0;
    for (size_t k = 0; k < m->edges; ++k) {
        zw_edge e = m->edge[k];
        zw_point x = delta(m->position,e), p = delta(m->rest,e);
        energy += 0.5 * e.weight * (error(x,zw_apply(m->rotation[e.i],p))
                                + error(x,zw_apply(m->rotation[e.j],p)));
    }
    return energy;
}

/* Pinned rows are omitted. Search directions vanish at all handles. */
static void scatter(const zw_mesh *m, zw_point *a, zw_edge e, zw_point v)
{
    if (!m->pinned[e.i]) a[e.i] = add(a[e.i],e.weight,v);
    if (!m->pinned[e.j]) a[e.j] = add(a[e.j],-e.weight,v);
}

static double start(zw_mesh *m)
{
    memset(m->residual,0,sizeof m->residual);
    for (size_t k = 0; k < m->edges; ++k) {
        zw_edge e = m->edge[k];
        zw_point p = delta(m->rest,e);
        zw_point sum = add(zw_apply(m->rotation[e.i],p),1,zw_apply(m->rotation[e.j],p));
        scatter(m,m->residual,e,add(scale(sum,0.5),-1,delta(m->position,e)));
    }
    double rr = 0;
    for (size_t i = 0; i < m->count; ++i) {
        m->direction[i] = m->residual[i];
        rr += dot(m->residual[i],m->residual[i]);
    }
    return rr;
}

static double multiply(zw_mesh *m)
{
    memset(m->product,0,sizeof m->product);
    for (size_t k = 0; k < m->edges; ++k) {
        zw_edge e = m->edge[k];
        scatter(m,m->product,e,delta(m->direction,e));
    }
    double pap = 0;
    for (size_t i = 0; i < m->count; ++i)
        pap += dot(m->direction[i],m->product[i]);
    return pap;
}

static bool global(zw_mesh *m)
{
    double rr = start(m), stop = fmax(DBL_MIN,rr*1e-26);
    if (!isfinite(rr)) return false;
    for (size_t k = 0; k < 3*m->count && rr > stop; ++k) {
        double pap = multiply(m);
        if (!(pap > 0) || !isfinite(pap)) return false;
        double next = 0;
        for (size_t i = 0; i < m->count; ++i) {
            m->position[i] = add(m->position[i],rr/pap,m->direction[i]);
            m->residual[i] = add(m->residual[i],-rr/pap,m->product[i]);
            next += dot(m->residual[i],m->residual[i]);
        }
        if (!isfinite(next)) return false;
        for (size_t i = 0; i < m->count; ++i)
            m->direction[i] = add(m->residual[i],next/rr,m->direction[i]);
        rr = next;
    }
    return rr <= stop;
}

bool zw_step(zw_mesh *m)
{
    if (!m || !m->count || m->count > ZW_VERTICES || !isfinite(m->energy)
        || !m->edges || m->edges > 3*ZW_FACES) return false;
    if (m->dim != 2 && m->dim != 3) return false;
    for (size_t k = 0; k < m->edges; ++k)
        if (m->edge[k].i >= m->count || m->edge[k].j >= m->count) return false;
    size_t bytes = m->count * sizeof(zw_point);
    memcpy(m->previous,m->position,bytes);
    double energy = global(m) ? zw_local(m) : NAN;
    if (!isfinite(energy) || energy > m->energy) {
        memcpy(m->position,m->previous,bytes);
        zw_local(m);
        return isfinite(energy);
    }
    m->energy = energy;
    return true;
}
