/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct { int a,b; } edge;

/* Super vertices, in increasing order of symbolic radius, have directions
   (1,t), (-t,1), (-t,-1) for positive infinitesimal t, in CCW order.
   Each radius dominates every power of its predecessor. For D = u-v,
   orient(R*d,u,v) has leading term R*cross(d,D), giving respectively
   Dy-t*Dx, -Dx-t*Dy, Dx-t*Dy. With two super vertices the sign is
   that of the cross product of their directions. */
static int side(const zd_mesh *m, int a, int b, int p)
{
    if (a < ZD_MAX && b < ZD_MAX)
        return zd_orient2d(m->site[a],m->site[b],m->site[p]);
    if (a < ZD_MAX) return -side(m,b,a,p);
    if (b >= ZD_MAX) return (b-a+3)%3 == 1 ? 1 : -1;
    zd_point u = m->site[b], v = m->site[p];
    int x = (u.x > v.x) - (u.x < v.x);
    int y = (u.y > v.y) - (u.y < v.y);
    if (a == ZD_MAX) return y ? y : -x;
    return x ? (a == ZD_MAX+1 ? -x : x) : -y;
}

/* Cyclically rotate the largest super vertex to the first row. Its
   squared norm has positive cofactor sign, leaving orient(a,b,p). */
static bool bad(const zd_mesh *m, const int v[3], int p)
{
    int k = v[1] > v[0] ? 1 : 0;
    if (v[2] > v[k]) k = 2;
    if (v[k] >= ZD_MAX) {
        int a = v[(k+1)%3], b = v[(k+2)%3];
        int turn = side(m,a,b,p);
        if (turn) return turn > 0;
        /* A point on the open chord is inside every incident circle. */
        zd_point u = m->site[a], w = m->site[b], q = m->site[p];
        if (u.x != w.x) return (u.x < q.x) != (w.x < q.x);
        return (u.y < q.y) != (w.y < q.y);
    }
    return zd_incircle(m->site[v[0]],m->site[v[1]],m->site[v[2]],m->site[p]) > 0;
}

static int toggle(edge *rim, int n, int a, int b)
{
    for (int i = 0; i < n; ++i) {
        if (rim[i].a == b && rim[i].b == a) {
            rim[i] = rim[n-1];
            return n-1;
        }
    }
    rim[n] = (edge){a,b};
    return n+1;
}

static bool insert(zd_mesh *m, int p)
{
    edge rim[3*ZD_FACES];
    int n = 0, keep = 0;
    for (int i = 0; i < m->faces; ++i) {
        const int *v = m->face[i].v;
        if (!bad(m,v,p)) {
            m->face[keep++] = m->face[i];
            continue;
        }
        for (int j = 0; j < 3; ++j)
            n = toggle(rim,n,v[j],v[(j+1)%3]);
    }
    if (!n || keep+n > ZD_FACES) return false;
    for (int i = 0; i < n; ++i)
        m->face[keep++] = (zd_triangle){{rim[i].a,rim[i].b,p},{-1,-1,-1}};
    m->faces = keep;
    return true;
}

static int neighbor(const zd_mesh *m, int a, int b)
{
    for (int i = 0; i < m->faces; ++i) {
        const int *v = m->face[i].v;
        for (int j = 0; j < 3; ++j)
            if (v[j] == b && v[(j+1)%3] == a) return i;
    }
    return -1;
}

static bool finish(zd_mesh *m)
{
    int n = 0, next[ZD_MAX], first = -1;
    for (int i = 0; i < m->faces; ++i) {
        const int *v = m->face[i].v;
        if (v[0] < ZD_MAX && v[1] < ZD_MAX && v[2] < ZD_MAX)
            m->face[n++] = m->face[i];
    }
    m->faces = n;
    for (int i = n; i < ZD_FACES; ++i) m->face[i] = (zd_triangle){0};
    if (!n) return false;
    for (int i = 0; i < ZD_MAX; ++i) next[i] = -1;
    for (int i = 0; i < n; ++i) {
        zd_triangle *f = &m->face[i];
        for (int j = 0; j < 3; ++j) {
            int a = f->v[(j+1)%3], b = f->v[(j+2)%3];
            f->across[j] = neighbor(m,a,b);
            if (f->across[j] < 0) {
                next[a] = b;
                first = a;
            }
        }
    }
    if (first < 0) return false;
    int a = first;
    do {
        if (a < 0 || m->boundary == m->count) return false;
        m->hull[m->boundary++] = a;
        a = next[a];
    } while (a != first);
    return true;
}

static bool seen(const zd_mesh *m, zd_point p)
{
    for (int j = 0; j < m->count; ++j)
        if (p.x == m->site[j].x && p.y == m->site[j].y) return true;
    return false;
}

bool zd_build(zd_mesh *m, const zd_point *points, size_t count)
{
    if (!m || !points || count < 3 || count > ZD_MAX ||
        zd_overlap(m,points,count*sizeof *points)) return false;
    zd_mesh work = { .faces = 1 };
    work.face[0] = (zd_triangle){{ZD_MAX,ZD_MAX+1,ZD_MAX+2},{-1,-1,-1}};
    for (size_t i = 0; i < count; ++i) {
        zd_point p = points[i];
        if (!zd_valid(p)) return false;
        if (seen(&work,p)) continue;
        work.site[work.count] = p;
        if (!insert(&work,work.count)) return false;
        ++work.count;
    }
    if (!finish(&work)) return false;
    *m = work;
    return true;
}

static zd_hit coordinates(const zd_mesh *m, int i, zd_point q)
{
    const int *v = m->face[i].v;
    zd_hit h = { .face = i };
    h.denominator = zd_det(m->site[v[0]],m->site[v[1]],m->site[v[2]]);
    double total = zd_estimate(&h.denominator);
    int largest = 0;
    for (int j = 0; j < 3; ++j) {
        h.numerator[j] = zd_det(m->site[v[(j+1)%3]],m->site[v[(j+2)%3]],q);
        h.weight[j] = zd_estimate(&h.numerator[j])/total;
        if (h.weight[j] > h.weight[largest]) largest = j;
    }
    h.weight[largest] = (1 - h.weight[(largest+1)%3]) - h.weight[(largest+2)%3];
    return h;
}

bool zd_locate(const zd_mesh *m, zd_point q, int start, zd_hit *out)
{
    if (!zd_ready(m) || !out || !zd_valid(q) || zd_overlap(m,out,sizeof *out)) return false;
    int i = start;
    for (int k = 0; k < m->faces; ++k) {
        if (i < 0 || i >= m->faces) return false;
        const zd_triangle *f = &m->face[i];
        int j = 0;
        while (j < 3 && zd_orient2d(m->site[f->v[(j+1)%3]],m->site[f->v[(j+2)%3]],q) >= 0)
            ++j;
        if (j == 3) {
            *out = coordinates(m,i,q);
            return true;
        }
        i = f->across[j];
    }
    return false;
}
