// SPDX-License-Identifier: Apache-2.0
#include "zfr_internal.h"
#include <float.h>

static void box(zfr_cell *c, const double *lo, const double *hi) {
    static const unsigned indices[6][4] = {{0, 4, 6, 2}, {1, 3, 7, 5}, {0, 1, 5, 4},
                                           {2, 6, 7, 3}, {0, 2, 3, 1}, {4, 5, 7, 6}};
    c->points = 8;
    c->faces = 6;
    for (unsigned i = 0; i < 8; i++)
        for (unsigned j = 0; j < 3; j++)
            c->point[i].x[j] = (i >> j & 1) ? hi[j] : lo[j];
    for (unsigned i = 0; i < 6; i++) {
        c->face[i].count = 4;
        for (unsigned j = 0; j < 4; j++)
            c->face[i].vertex[j] = indices[i][j];
    }
}

static double side(zfr_vec p, zfr_vec a, zfr_vec b) {
    double d = 0, scale = 0;
    for (int k = 0; k < 3; k++) {
        double delta = b.x[k] - a.x[k];
        double u = p.x[k] - a.x[k], v = p.x[k] - b.x[k];
        d += (u + v) * delta;
        scale += (fabs(u) + fabs(v)) * fabs(delta);
    }
    if (!isfinite(scale))
        return NAN;
    return fabs(d) <= 32 * DBL_EPSILON * scale ? 0 : d;
}

static bool append(zfr_cell *out, zfr_face *f, zfr_vec p) {
    unsigned i = 0;
    for (; i < out->points; i++) {
        const double *q = out->point[i].x;
        if (q[0] == p.x[0] && q[1] == p.x[1] && q[2] == p.x[2])
            break;
    }
    if (i == ZFR_POINTS || f->count == ZFR_POINTS)
        return false;
    if (i == out->points)
        out->point[out->points++] = p;
    f->vertex[f->count++] = i;
    return true;
}

// Always interpolate from the inside, even for the reverse edge.
static zfr_vec cut(const zfr_cell *c, const double *d, unsigned a, unsigned b) {
    unsigned i = d[a] < 0 ? a : b, j = i == a ? b : a;
    double t = d[i] / (d[i] - d[j]);
    zfr_vec p = c->point[i];
    for (int k = 0; k < 3; k++)
        p.x[k] += t * (c->point[j].x[k] - p.x[k]);
    return p;
}

static bool clip_face(zfr_cell *out, const zfr_cell *c, const zfr_face *f, const double *d) {
    zfr_face next = {0};
    unsigned a = f->vertex[f->count - 1];
    for (unsigned k = 0; k < f->count; k++) {
        unsigned b = f->vertex[k];
        if ((d[a] < 0 && d[b] > 0) || (d[a] > 0 && d[b] < 0)) {
            if (!append(out, &next, cut(c, d, a, b)))
                return false;
        }
        if (d[b] <= 0 && !append(out, &next, c->point[b]))
            return false;
        a = b;
    }
    if (next.count >= 3) {
        if (out->faces >= ZFR_FACES)
            return false;
        out->face[out->faces++] = next;
    }
    return true;
}

static bool edges(const zfr_cell *c, bool used[ZFR_POINTS][ZFR_POINTS]) {
    for (unsigned i = 0; i < c->faces; i++) {
        const zfr_face *f = c->face + i;
        unsigned a = f->vertex[f->count - 1];
        for (unsigned j = 0; j < f->count; j++) {
            unsigned b = f->vertex[j];
            if (a == b || used[a][b])
                return false;
            used[a][b] = true;
            a = b;
        }
    }
    return true;
}

// Reverse the single open boundary loop to close the polyhedron.
static bool cap(zfr_cell *c) {
    bool used[ZFR_POINTS][ZFR_POINTS] = {0};
    unsigned next[ZFR_POINTS] = {0}, n = 0, start = 0;
    if (c->faces >= ZFR_FACES || !edges(c, used))
        return false;
    for (unsigned i = 0; i < c->points; i++)
        for (unsigned j = 0; j < c->points; j++) {
            if (!used[i][j] || used[j][i])
                continue;
            if (next[j])
                return false;
            next[j] = i + 1;
            start = j;
            n++;
        }
    if (n < 3)
        return false;
    zfr_face *f = &c->face[c->faces++];
    unsigned a = start;
    while (next[a]) {
        f->vertex[f->count++] = a;
        unsigned b = next[a] - 1;
        next[a] = 0;
        a = b;
    }
    return a == start && f->count == n;
}

static bool clip(zfr_cell *c, zfr_vec a, zfr_vec b) {
    double d[ZFR_POINTS];
    bool outside = false;
    for (unsigned i = 0; i < c->points; i++) {
        d[i] = side(c->point[i], a, b);
        if (!isfinite(d[i]))
            return false;
        if (d[i] > 0)
            outside = true;
    }
    if (!outside)
        return true;
    zfr_cell out = {0};
    for (unsigned i = 0; i < c->faces; i++)
        if (!clip_face(&out, c, c->face + i, d))
            return false;
    if (!cap(&out))
        return false;
    *c = out;
    return true;
}

bool zfr_build(zfr_cell *c, const double *lo, const double *hi, const zfr_vec *sites, unsigned n,
               unsigned i) {
    box(c, lo, hi);
    for (unsigned j = 0; j < n; j++)
        if (i != j && !clip(c, sites[i], sites[j]))
            return false;
    return true;
}
