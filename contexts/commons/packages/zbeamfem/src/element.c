/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "element.h"
#include <math.h>

static double norm(const double v[3])
{
    return hypot(hypot(v[0], v[1]), v[2]);
}

static void cross(double *c, const double *a, const double *b)
{
    for (int i = 0; i < 3; ++i) {
        int j = (i + 1) % 3, k = (i + 2) % 3;
        c[i] = a[j] * b[k] - a[k] * b[j];
    }
}

static zb_status frame(zb_element *e, const zb_node *nodes, const zb_member *m)
{
    double *x = e->axes[0], *y = e->axes[1], *z = e->axes[2];
    for (int i = 0; i < 3; ++i)
        x[i] = nodes[m->b].xyz[i] - nodes[m->a].xyz[i];
    e->length = norm(x);
    if (!isfinite(e->length) || e->length == 0) return ZB_INVALID;
    for (int i = 0; i < 3; ++i) x[i] /= e->length;
    double ref[3] = {0};
    double size = norm(m->local_y);
    if (!isfinite(size)) return ZB_INVALID;
    if (size == 0) ref[fabs(x[1]) < 0.9 ? 1 : 2] = 1;
    else for (int i = 0; i < 3; ++i) ref[i] = m->local_y[i] / size;
    cross(z, x, ref);
    double d = norm(z);
    if (!(d > 1e-12)) return ZB_INVALID;
    for (int i = 0; i < 3; ++i) z[i] /= d;
    cross(y, z, x);
    return ZB_OK;
}

static void pair(zb_element *e, int i, double c)
{
    e->k[i][i] = e->k[i+6][i+6] = c;
    e->k[i][i+6] = e->k[i+6][i] = -c;
}

static void bend(zb_element *e, int v, int t, double rigidity, double sign)
{
    double h = rigidity / e->length;
    double b = sign * 6 * h / e->length;
    pair(e, v, 12 * h / e->length / e->length);
    for (int i = t; i <= t+6; i += 6) {
        e->k[v][i] = e->k[i][v] = b;
        e->k[v+6][i] = e->k[i][v+6] = -b;
        e->k[i][i] = 4 * h;
    }
    e->k[t][t+6] = e->k[t+6][t] = 2 * h;
}

static bool properties(const zb_member *m)
{
    double p[] = {m->E, m->A, m->Iy, m->Iz, m->yield, m->K,
                  m->G, m->J, m->cy, m->cz};
    for (int i = 0; i < 10; ++i) {
        if (!isfinite(p[i])) return false;
        if (p[i] <= 0 && (i < 6 || !m->truss)) return false;
    }
    return true;
}

zb_status zb_form(zb_element *e, const zb_node *nodes, const zb_member *m)
{
    *e = (zb_element){0};
    if (!properties(m) || frame(e, nodes, m) != ZB_OK) return ZB_INVALID;
    for (int i = 0; i < 12; ++i)
        e->index[i] = 6 * (i < 6 ? m->a : m->b) + i % 6;
    pair(e, 0, m->E * m->A / e->length);
    if (!m->truss) {
        pair(e, 3, m->G * m->J / e->length);
        bend(e, 1, 5, m->E * m->Iz, 1);
        bend(e, 2, 4, m->E * m->Iy, -1);
    }
    for (int i = 0; i < (m->truss ? 1 : 6); ++i)
        if (!isfinite(e->k[i][i]) || e->k[i][i] <= 0) return ZB_RANGE;
    return ZB_OK;
}

static void forces(const zb_element *e, const double *u, double *f)
{
    double local[12] = {0};
    for (int i = 0; i < 12; ++i)
        for (int j = 0; j < 3; ++j)
            local[i] += e->axes[i%3][j] * u[e->index[i-i%3+j]];
    for (int i = 0; i < 12; ++i)
        for (int j = 0; j < 12; ++j)
            f[i] += e->k[i][j] * local[j];
}

static void envelope(const zb_member *m, const double *f, zb_result *r)
{
    double s = fabs(f[0]) / m->A;
    double tau = hypot(f[1], f[2]) / m->A;
    if (!m->truss) {
        s += fabs(f[4]) * m->cz / m->Iy + fabs(f[5]) * m->cy / m->Iz;
        tau += fabs(f[3]) * hypot(m->cy, m->cz) / m->J;
    }
    if (!isfinite(s) || !isfinite(tau)) {
        r->mises = INFINITY;
        return;
    }
    r->normal = fmax(r->normal, s);
    r->mises = fmax(r->mises, hypot(s, sqrt(3) * tau));
}

zb_status zb_recover(const zb_element *e, const zb_member *m,
                     const double *u, zb_result *r)
{
    forces(e, u, r->end);
    for (int i = 0; i < 12; ++i)
        if (!isfinite(r->end[i])) return ZB_RANGE;
    r->axial = r->end[6];
    envelope(m, r->end, r);
    envelope(m, r->end + 6, r);
    double k = m->K * e->length;
    r->critical = 9.869604401089358 * m->E * fmin(m->Iy, m->Iz) / k / k;
    if (!isfinite(r->critical) || r->critical <= 0) return ZB_RANGE;
    r->buckling_ratio = fmax(0, -r->axial) / r->critical;
    r->yield_ratio = r->mises / m->yield;
    if (!isfinite(r->buckling_ratio) || !isfinite(r->yield_ratio)) return ZB_RANGE;
    r->yielded = r->yield_ratio >= 1;
    r->buckled = r->buckling_ratio >= 1;
    return ZB_OK;
}
