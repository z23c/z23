// SPDX-License-Identifier: Apache-2.0
// Purpose: Plane quadrics and conditioned minimization.
#include "zsmp_internal.h"
#include <float.h>

zs_vec zs_sub(zsim_point a, zsim_point b)
{
    zs_vec d;
    for (int i = 0; i < 3; ++i)
        d.x[i] = (double)a.xyz[i] - b.xyz[i];
    return d;
}

zs_vec zs_cross(zs_vec a, zs_vec b)
{
    zs_vec c;
    for (int i = 0; i < 3; ++i) {
        int j = (i + 1) % 3, k = (i + 2) % 3;
        c.x[i] = a.x[j] * b.x[k] - a.x[k] * b.x[j];
    }
    return c;
}

double zs_dot(zs_vec a, zs_vec b)
{
    return a.x[0]*b.x[0] + a.x[1]*b.x[1] + a.x[2]*b.x[2];
}

zs_vec zs_normal(zsim_point a, zsim_point b, zsim_point c)
{
    return zs_cross(zs_sub(b, a), zs_sub(c, a));
}

static bool plane(zsim_quadric *q, zs_vec n, zsim_point p, double weight)
{
    double length = sqrt(zs_dot(n, n));
    if (!(length > 0)) return false;
    for (int i = 0; i < 3; ++i) n.x[i] /= length;
    double h[] = {n.x[0], n.x[1], n.x[2], -zs_dot(n, zs_sub(p, (zsim_point){{0}}))};
    int k = 0;
    for (int i = 0; i < 4; ++i) {
        for (int j = i; j < 4; ++j) {
            double v = q->q[k] + weight*h[i]*h[j];
            if (!(fabs(v) <= FLT_MAX)) return false;
            q->q[k++] = (float)v;
        }
    }
    return true;
}

static bool edge(zsim_mesh *m, uint32_t a, uint32_t b, zs_vec n, float weight)
{
    unsigned forward = 0, reverse = 0;
    for (size_t t = 0; t < m->triangles; ++t) {
        const uint32_t *v = m->faces[t].v;
        for (int i = 0; i < 3; ++i) {
            uint32_t x = v[i], y = v[(i+1)%3];
            forward += x == a && y == b;
            reverse += x == b && y == a;
        }
    }
    if (forward != 1 || reverse > 1) return false;
    if (reverse) return true;
    m->work[a].locked = m->work[b].locked = true;
    zs_vec side = zs_cross(zs_sub(m->points[b], m->points[a]), n);
    return plane(&m->work[a].quadric, side, m->points[a], weight)
        && plane(&m->work[b].quadric, side, m->points[a], weight);
}

bool zs_prepare(zsim_mesh *m, float weight)
{
    for (size_t i = 0; i < m->vertices; ++i)
        m->work[i] = (zsim_work){.locked = m->locked_vertex_mask && m->locked_vertex_mask[i]};
    for (size_t t = 0; t < m->triangles; ++t) {
        const uint32_t *v = m->faces[t].v;
        if (v[0] >= m->vertices || v[1] >= m->vertices || v[2] >= m->vertices)
            return false;
        zsim_point a = m->points[v[0]];
        zs_vec n = zs_normal(a, m->points[v[1]], m->points[v[2]]);
        for (int i = 0; i < 3; ++i) {
            if (!plane(&m->work[v[i]].quadric, n, a, 1) ||
                !edge(m, v[i], v[(i+1)%3], n, weight)) return false;
        }
    }
    return true;
}

bool zs_merge(zsim_quadric a, zsim_quadric b, zsim_quadric *sum)
{
    for (int i = 0; i < 10; ++i) {
        double v = (double)a.q[i] + b.q[i];
        if (fabs(v) > FLT_MAX) return false;
        sum->q[i] = (float)v;
    }
    return true;
}

double zs_cost(zsim_quadric q, zsim_point p)
{
    double h[] = {p.xyz[0], p.xyz[1], p.xyz[2], 1};
    double cost = 0;
    int k = 0;
    for (int i = 0; i < 4; ++i)
        for (int j = i; j < 4; ++j)
            cost += (i == j ? 1.0 : 2.0)*q.q[k++]*h[i]*h[j];
    return fmax(0, cost);
}

// Adjugate rows for the symmetric spatial block. Bound its infinity
// condition number before dividing by the determinant.
static bool solve(const float *q, zsim_point *p)
{
    zs_vec a = {{q[0], q[1], q[2]}}, b = {{q[1], q[4], q[5]}};
    zs_vec c = {{q[2], q[5], q[7]}}, rhs = {{-q[3], -q[6], -q[8]}};
    zs_vec adj[] = {zs_cross(b,c), zs_cross(c,a), zs_cross(a,b)};
    double det = zs_dot(a, adj[0]);
    double trace = a.x[0] + b.x[1] + c.x[2];
    if (a.x[0] <= 0 || adj[2].x[2] <= 0 || det <= 0) return false;
    for (int i = 0; i < 3; ++i) {
        double norm = sqrt(zs_dot(adj[i], adj[i]));
        if (det <= 4*FLT_EPSILON*trace*norm) return false;
        double x = zs_dot(adj[i], rhs)/det;
        if (!(fabs(x) <= FLT_MAX)) return false;
        p->xyz[i] = (float)x;
    }
    return true;
}

zsim_point zs_best(zsim_quadric q, zsim_point a, zsim_point b)
{
    zsim_point mid, optimal;
    for (int i = 0; i < 3; ++i)
        mid.xyz[i] = (float)(0.5*((double)a.xyz[i] + b.xyz[i]));
    zsim_point best = zs_cost(q,a) <= zs_cost(q,b) ? a : b;
    if (zs_cost(q,mid) < zs_cost(q,best)) best = mid;
    if (solve(q.q, &optimal) && zs_cost(q,optimal) <= zs_cost(q,best))
        best = optimal;
    return best;
}
