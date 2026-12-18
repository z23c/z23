// SPDX-License-Identifier: Apache-2.0
// Purpose: Topology and orientation checks for edge contractions.
#include "zsmp_internal.h"

typedef struct {
    uint32_t keep, drop;
    zsim_point point;
    zsim_quadric sum;
    double cost;
} move;

static bool has(zsim_face f, uint32_t v)
{
    return f.v[0] == v || f.v[1] == v || f.v[2] == v;
}

// Check the vertex part of the link condition. A common neighbor must
// belong to one of the two removed triangles.
static bool links(zsim_mesh *m, move x)
{
    for (size_t i = 0; i < m->vertices; ++i) m->work[i].links = 0;
    unsigned incident = 0;
    for (size_t t = 0; t < m->triangles; ++t) {
        zsim_face f = m->faces[t];
        unsigned bits = has(f,x.keep) + 2u*has(f,x.drop);
        if (bits == 3) {
            ++incident;
            bits = 4;
        }
        for (int i = 0; i < 3; ++i) m->work[f.v[i]].links |= bits;
    }
    for (size_t i = 0; i < m->vertices; ++i)
        if (m->work[i].links == 3) return false;
    return incident == 2;
}

static bool safe_face(const zsim_mesh *m, zsim_face f, move x)
{
    bool a = has(f,x.keep), b = has(f,x.drop);
    if (a == b) return true;
    zsim_point p[3];
    unsigned common = 0;
    int changed = 0;
    for (int i = 0; i < 3; ++i) {
        uint32_t id = f.v[i];
        p[i] = m->points[id];
        if (id == x.keep || id == x.drop) changed = i;
        else if (m->work[id].links & 4) ++common;
    }
    // Both opposite vertices can share an edge on one side. Reject
    // only if the other side also has that edge (tetrahedron).
    if (common == 2 && a) {
        for (size_t t = 0; t < m->triangles; ++t) {
            zsim_face g = m->faces[t];
            if (has(g,x.drop) && has(g,f.v[(changed+1)%3]) &&
                has(g,f.v[(changed+2)%3])) return false;
        }
    }
    zs_vec old = zs_normal(p[0], p[1], p[2]);
    p[changed] = x.point;
    return zs_dot(old, zs_normal(p[0], p[1], p[2])) > 0;
}

static bool legal(zsim_mesh *m, move x)
{
    if (!links(m,x)) return false;
    for (size_t t = 0; t < m->triangles; ++t)
        if (!safe_face(m,m->faces[t],x)) return false;
    return true;
}

static void consider(zsim_mesh *m, uint32_t a, uint32_t b, move *best)
{
    if (m->work[b].locked) {
        if (m->work[a].locked) return;
        uint32_t tmp = a;
        a = b;
        b = tmp;
    }
    move x = {.keep = a, .drop = b};
    if (!zs_merge(m->work[a].quadric, m->work[b].quadric, &x.sum)) return;
    zsim_point u = m->points[a], v = m->points[b];
    zsim_point candidates[] = {zs_best(x.sum,u,v), u, v};
    int count = 3;
    if (m->work[a].locked) {
        candidates[0] = u;
        count = 1;
    }
    for (int i = 0; i < count; ++i) {
        x.point = candidates[i];
        x.cost = zs_cost(x.sum,x.point);
        if (x.cost < best->cost && legal(m,x)) *best = x;
    }
}

static double travel(zsim_point p, zsim_point q)
{
    double a[] = {p.xyz[0], p.xyz[1], p.xyz[2]};
    double b[] = {q.xyz[0], q.xyz[1], q.xyz[2]};
    return zs_distance(a,b);
}

static void apply(zsim_mesh *m, move x, zsim_result *r)
{
    double step = fmax(travel(m->points[x.keep], x.point),
                       travel(m->points[x.drop], x.point));
    r->distance_bound = nextafter(r->distance_bound + step, INFINITY);
    r->peak_qem = fmax(r->peak_qem,x.cost);
    ++r->collapses;
    if (!m->work[x.keep].locked) m->points[x.keep] = x.point;
    m->work[x.keep].quadric = x.sum;
    size_t n = 0;
    for (size_t t = 0; t < m->triangles; ++t) {
        zsim_face f = m->faces[t];
        if (has(f,x.keep) && has(f,x.drop)) continue;
        for (int i = 0; i < 3; ++i)
            if (f.v[i] == x.drop) f.v[i] = x.keep;
        m->faces[n++] = f;
    }
    m->triangles = n;
}

static int flat_axis(const zsim_mesh *m);

void zs_reduce(zsim_mesh *m, size_t target, zsim_result *result)
{
    int axis = flat_axis(m);
    float level = axis >= 0 ? m->points[0].xyz[axis] : 0;
    while (m->triangles > target) {
        move best = {.cost = INFINITY};
        for (size_t t = 0; t < m->triangles && best.cost > 0; ++t) {
            const uint32_t *v = m->faces[t].v;
            for (int i = 0; i < 3; ++i)
                consider(m,v[i],v[(i+1)%3],&best);
        }
        if (!isfinite(best.cost)) break;
        if (axis >= 0 && best.point.xyz[axis] != level) axis = -1;
        apply(m,best,result);
    }
    if (axis >= 0) result->distance_bound = 0;
    result->reached = m->triangles <= target;
}

// For consistently wound planar faces, boundary winding determines surface
// coverage. The link and sign checks preserve it throughout the reduction.
static int flat_axis(const zsim_mesh *m)
{
    const uint32_t *f = m->faces[0].v;
    zs_vec n = zs_normal(m->points[f[0]],m->points[f[1]],m->points[f[2]]);
    int axis = 0;
    while (axis < 3 && n.x[axis] == 0) ++axis;
    if (axis == 3) return -1;
    for (size_t i = 1; i < m->vertices; ++i)
        if (m->points[i].xyz[axis] != m->points[0].xyz[axis]) return -1;
    for (size_t i = 1; i < m->triangles; ++i) {
        const uint32_t *v = m->faces[i].v;
        zs_vec other = zs_normal(m->points[v[0]],m->points[v[1]],m->points[v[2]]);
        if (zs_dot(n,other) <= 0) return -1;
    }
    return axis;
}
