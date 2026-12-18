/* SPDX-License-Identifier: Apache-2.0 */
#include "internal6.h"

static void frame(Patch *m)
{
    double *n = m->basis[0], *u = m->basis[1];
    double ref[3] = {0};
    ref[fabs(n[0]) < 0.8 ? 0 : 1] = 1;
    cross(n,ref,u);
    double length = sqrt(inner(u,u));
    for (int k = 0; k < 3; ++k)
        u[k] /= length;
    cross(n,u,m->basis[2]);
}

static void face(Patch *m, const Body6 *a, const Body6 *b)
{
    int axis = 0, sign = 1;
    m->depth = INFINITY;
    double lo[3], hi[3];
    for (int k = 0; k < 3; ++k) {
        double plus = a->aabb_max[k]-b->aabb_min[k];
        double minus = b->aabb_max[k]-a->aabb_min[k];
        if (fmin(plus,minus) < m->depth) {
            axis = k;
            sign = plus <= minus ? 1 : -1;
            m->depth = fmin(plus,minus);
        }
        lo[k] = fmax(a->aabb_min[k],b->aabb_min[k]);
        hi[k] = fmin(a->aabb_max[k],b->aabb_max[k]);
    }
    m->basis[0][axis] = sign;
    m->feature = sign*(axis+1);
    int u = (axis+1)%3, v = (axis+2)%3;
    m->count = a->shape == ZPHYSICS_SPHERE || b->shape == ZPHYSICS_SPHERE ? 1 : 4;
    for (unsigned i = 0; i < m->count; ++i) {
        double *p = m->points[i].point;
        for (int k = 0; k < 3; ++k)
            p[k] = (lo[k]+hi[k])/2;
        if (m->count == 4) {
            p[u] = i&1 ? hi[u] : lo[u];
            p[v] = i&2 ? hi[v] : lo[v];
        }
    }
}

/* Round body against a sphere or a world-aligned proxy. */
static bool sphere(Patch *m, const Body6 *a, const Body6 *b, int sign)
{
    bool round = b->shape == ZPHYSICS_SPHERE;
    double d[3], radius = a->radius + (round ? b->radius : 0);
    for (int k = 0; k < 3; ++k) {
        double q = fmax(b->aabb_min[k],fmin(a->pos[k],b->aabb_max[k]));
        d[k] = (round ? b->pos[k] : q)-a->pos[k];
    }
    double dist = sqrt(inner(d,d));
    if (dist > radius)
        return false;
    if (dist == 0) {
        if (sign == 1)
            face(m,a,b);
        else
            face(m,b,a);
        return true;
    }
    m->depth = radius-dist;
    m->count = 1;
    for (int k = 0; k < 3; ++k) {
        m->basis[0][k] = sign*d[k]/dist;
        m->points[0].point[k] = a->pos[k]+(a->radius-m->depth/2)*d[k]/dist;
    }
    return true;
}

static bool contact(Patch *m, const Body6 *a, const Body6 *b)
{
    if (fixed(a) && fixed(b))
        return false;
    if (a->shape == ZPHYSICS_SPHERE)
        return sphere(m,a,b,1);
    if (b->shape == ZPHYSICS_SPHERE)
        return sphere(m,b,a,-1);
    face(m,a,b);
    return true;
}

static void restore(World *w, Patch *m)
{
    size_t link = w->nodes[m->pair.a].first;
    while (link) {
        const Patch *old = &w->cache.current[link-1];
        link = old->next;
        if (old->pair.b != m->pair.b || old->feature != m->feature ||
            inner(old->basis[0],m->basis[0]) < 0.95)
            continue;
        for (unsigned i = 0; i < m->count; ++i) {
            const Point *p = &old->points[i];
            Point *q = &m->points[i];
            q->jn = p->jn;
            q->jt1 = p->jt1*inner(old->basis[1],m->basis[1]) +
                     p->jt2*inner(old->basis[2],m->basis[1]);
            q->jt2 = p->jt1*inner(old->basis[1],m->basis[2]) +
                     p->jt2*inner(old->basis[2],m->basis[2]);
        }
        return;
    }
}

void zp_contacts(World *w)
{
    for (size_t i = 0; i < w->count; ++i)
        w->nodes[i].first = 0;
    for (size_t i = 0; i < w->cache.count; ++i) {
        Patch *m = &w->cache.current[i];
        m->next = w->nodes[m->pair.a].first;
        w->nodes[m->pair.a].first = i+1;
    }
    size_t count = 0;
    for (size_t i = 0; i < w->broadphase.count; ++i) {
        struct zphys_pair pair = w->broadphase.pairs[i];
        Patch *m = &w->cache.scratch[count];
        *m = (Patch){.pair=pair};
        if (!contact(m,&w->bodies[pair.a],&w->bodies[pair.b]))
            continue;
        frame(m);
        restore(w,m);
        ++count;
    }
    Patch *old = w->cache.current;
    w->cache.current = w->cache.scratch;
    w->cache.scratch = old;
    w->cache.count = count;
}
