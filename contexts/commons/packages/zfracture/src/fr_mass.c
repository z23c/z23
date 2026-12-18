// SPDX-License-Identifier: Apache-2.0
#include "zfr_internal.h"

typedef struct {
    double volume, first[3], second[3][3];
} moments;

static zfr_vec relative(zfr_vec p, zfr_vec origin) {
    for (int k = 0; k < 3; k++)
        p.x[k] -= origin.x[k];
    return p;
}

static void tetra(moments *m, const double *a, const double *b, const double *c) {
    double v = (a[0] * (b[1] * c[2] - b[2] * c[1]) + a[1] * (b[2] * c[0] - b[0] * c[2]) +
                a[2] * (b[0] * c[1] - b[1] * c[0])) /
               6;
    double s[3];
    m->volume += v;
    for (int i = 0; i < 3; i++) {
        s[i] = a[i] + b[i] + c[i];
        m->first[i] += v * s[i] / 4;
    }
    // Simplex averages of squared and mixed barycentric weights are 1/10 and 1/20.
    for (int i = 0; i < 3; i++)
        for (int j = i; j < 3; j++)
            m->second[i][j] += v * (s[i] * s[j] + a[i] * a[j] + b[i] * b[j] + c[i] * c[j]) / 20;
}

static bool positive(const double t[3][3]) {
    double a = t[0][0], b = t[0][1], c = t[0][2], d = t[1][1], e = t[1][2], f = t[2][2];
    double scale = fmax(a, fmax(d, f));
    if (!(scale > 0))
        return false;
    a /= scale;
    b /= scale;
    c /= scale;
    d /= scale;
    e /= scale;
    f /= scale;
    double minor = a * d - b * b;
    double det = minor * f + c * (b * e - c * d) + e * (b * c - a * e);
    return a > 0 && minor > 0 && det > 0 && isfinite(det);
}

static bool finish(zfr_cell *c, double density, zfr_vec origin, moments *m) {
    c->volume = m->volume;
    c->mass = density * c->volume;
    if (!(c->mass > 0) || !isfinite(c->mass))
        return false;
    double q[3][3] = {0};
    for (int i = 0; i < 3; i++) {
        double mean = m->first[i] / c->volume;
        c->centroid.x[i] = origin.x[i] + mean;
        if (!isfinite(c->centroid.x[i]))
            return false;
        for (int j = i; j < 3; j++)
            q[i][j] = density * (m->second[i][j] - mean * m->first[j]);
    }
    for (int i = 0; i < 3; i++) {
        c->inertia[i][i] = q[(i + 1) % 3][(i + 1) % 3] + q[(i + 2) % 3][(i + 2) % 3];
        for (int j = i + 1; j < 3; j++)
            c->inertia[i][j] = c->inertia[j][i] = -q[i][j];
    }
    return positive(c->inertia);
}

bool zfr_integrate(zfr_cell *c, double density) {
    moments m = {0};
    zfr_vec origin = c->point[0];
    for (unsigned i = 0; i < c->faces; i++) {
        const zfr_face *f = c->face + i;
        zfr_vec a = relative(c->point[f->vertex[0]], origin);
        for (unsigned j = 2; j < f->count; j++) {
            zfr_vec b = relative(c->point[f->vertex[j - 1]], origin);
            zfr_vec d = relative(c->point[f->vertex[j]], origin);
            tetra(&m, a.x, b.x, d.x);
        }
    }
    return finish(c, density, origin, &m);
}
