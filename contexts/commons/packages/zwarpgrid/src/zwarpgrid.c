/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static void insert(zw_mesh *m, size_t i, size_t j, double weight, zw_mode mode)
{
    for (size_t k = 0; k < m->edges; ++k) {
        zw_edge *e = &m->edge[k];
        if (e->i == i && e->j == j) {
            if (mode == ZW_COTANGENT) e->weight += weight;
            return;
        }
    }
    m->edge[m->edges++] = (zw_edge){i,j,weight};
}

static bool triangle(zw_mesh *m, zw_face f, zw_mode mode)
{
    for (int k = 0; k < 3; ++k)
        if (f.i[k] >= m->count) return false;
    for (int k = 0; k < 3; ++k) {
        size_t i = f.i[(k+1)%3], j = f.i[(k+2)%3];
        zw_point p = m->rest[f.i[k]];
        zw_point a = add(m->rest[i],-1,p), b = add(m->rest[j],-1,p);
        zw_point n = cross(a,b);
        double area = sqrt(dot(n,n));
        if (!(area > 0) || !isfinite(area)) return false;
        double w = mode == ZW_UNIFORM ? 1 : 0.5 * dot(a,b) / area;
        if (!isfinite(w)) return false;
        insert(m, i < j ? i : j, i < j ? j : i, w, mode);
    }
    return true;
}

static bool anchored(const zw_mesh *m)
{
    bool seen[ZW_VERTICES];
    memcpy(seen,m->pinned,sizeof seen);
    bool changed;
    do {
        changed = false;
        for (size_t k = 0; k < m->edges; ++k) {
            zw_edge e = m->edge[k];
            if (e.weight && seen[e.i] != seen[e.j]) {
                seen[e.i] = seen[e.j] = true;
                changed = true;
            }
        }
    } while (changed);
    for (size_t i = 0; i < m->count; ++i)
        if (!seen[i]) return false;
    return true;
}

static bool seed(zw_mesh *m, size_t n, const zw_handle *h)
{
    zw_point p = {}, q = {};
    for (size_t k = 0; k < n; ++k) {
        size_t i = h[k].index;
        if (i >= m->count || m->pinned[i] || !valid(h[k].target,m->dim))
            return false;
        m->pinned[i] = true;
        p = add(p,1.0/n,m->rest[i]);
        q = add(q,1.0/n,h[k].target);
        m->position[i] = h[k].target;
    }
    zw_matrix cov = {};
    for (size_t k = 0; k < n; ++k)
        zw_outer(&cov,add(h[k].target,-1,q),add(m->rest[h[k].index],-1,p),1);
    zw_matrix r = zw_polar(cov,m->dim);
    for (size_t i = 0; i < m->count; ++i)
        if (!m->pinned[i])
            m->position[i] = add(q,1,zw_apply(r,add(m->rest[i],-1,p)));
    return anchored(m);
}

static bool dimensions(int d, size_t n, size_t nf, size_t nh, zw_mode mode)
{
    return (d == 2 || d == 3) && n <= ZW_VERTICES && nf && nf <= ZW_FACES
        && nh && nh <= n && (mode == ZW_UNIFORM || mode == ZW_COTANGENT);
}

static bool topology(zw_mesh *m, const zw_point *p, size_t nf, const zw_face *f, zw_mode mode)
{
    for (size_t i = 0; i < m->count; ++i) {
        if (!valid(p[i],m->dim)) return false;
        m->rest[i] = p[i];
    }
    for (size_t i = 0; i < nf; ++i)
        if (!triangle(m,f[i],mode)) return false;
    for (size_t k = 0; k < m->edges; ++k)
        m->edge[k].weight = fmax(0,m->edge[k].weight);
    return true;
}

bool zw_init(zw_mesh *m, int d, size_t n, const zw_point *p,
             size_t nf, const zw_face *f, zw_mode mode,
             size_t nh, const zw_handle *h)
{
    if (!m || !p || !f || !h || !dimensions(d,n,nf,nh,mode)) return false;
    if (overlap(m,sizeof *m,p,n*sizeof *p) ||
        overlap(m,sizeof *m,f,nf*sizeof *f) ||
        overlap(m,sizeof *m,h,nh*sizeof *h)) return false;
    memset(m,0,sizeof *m);
    m->dim = d;
    m->count = n;
    if (topology(m,p,nf,f,mode) && seed(m,nh,h)) {
        m->energy = zw_local(m);
        if (isfinite(m->energy)) return true;
    }
    m->count = 0;
    return false;
}
