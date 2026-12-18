// SPDX-License-Identifier: Apache-2.0
#include "zfr_internal.h"
#include <string.h>

bool zfr_overlap(const void *a, size_t n, const void *b, size_t m) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static bool disjoint(const double *lo, const double *hi, const zfr_vec *s, size_t n,
                     zfr_mesh *out) {
    size_t v = 3 * sizeof(double), bytes = n * sizeof(*s);
    return !zfr_overlap(lo, v, hi, v) && !zfr_overlap(lo, v, s, bytes) &&
           !zfr_overlap(hi, v, s, bytes) && !zfr_overlap(out, sizeof(*out), lo, v) &&
           !zfr_overlap(out, sizeof(*out), hi, v) && !zfr_overlap(out, sizeof(*out), s, bytes);
}

static bool valid_sites(const double *lo, const double *hi, const zfr_vec *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        for (int k = 0; k < 3; k++)
            if (!(s[i].x[k] >= lo[k] && s[i].x[k] <= hi[k]))
                return false;
        for (size_t j = 0; j < i; j++) {
            double d = 0;
            for (int k = 0; k < 3; k++) {
                double t = s[i].x[k] - s[j].x[k];
                d += t * t;
            }
            if (!(d > 0) || !isfinite(d))
                return false;
        }
    }
    return true;
}

static double box_volume(const double *lo, const double *hi) {
    double volume = 1;
    for (int k = 0; k < 3; k++) {
        double width = hi[k] - lo[k];
        if (!(width > 0) || fmax(fabs(lo[k]), fabs(hi[k])) / width > 1e8)
            return NAN;
        volume *= width;
    }
    return volume;
}

static bool inputs(const double *lo, const double *hi, const zfr_vec *sites, size_t n,
                   double density, zfr_mesh *out) {
    if (!lo || !hi || !sites || !out || !n || n > ZFR_CELLS)
        return false;
    return isfinite(density) && density > 0 && disjoint(lo, hi, sites, n, out);
}

bool zfr_partition(const double lo[3], const double hi[3], const zfr_vec *sites, size_t n,
                   double density, zfr_mesh *out) {
    if (!inputs(lo, hi, sites, n, density, out))
        return false;
    double volume = box_volume(lo, hi);
    if (!isfinite(volume) || !valid_sites(lo, hi, sites, n))
        return false;
    *out = (zfr_mesh){0};
    double sum = 0;
    for (unsigned i = 0; i < n; i++) {
        zfr_cell *c = &out->cell[i];
        if (!zfr_build(c, lo, hi, sites, n, i) || !zfr_integrate(c, density))
            return false;
        sum += c->volume;
    }
    if (fabs(sum - volume) > 1e-10 * volume)
        return false;
    out->count = n;
    return true;
}

static uint64_t mix(uint64_t h, uint64_t word) { return (h ^ word) * UINT64_C(1099511628211); }

static uint64_t real_bits(uint64_t h, double x) {
    uint64_t word;
    static_assert(sizeof(word) == sizeof(x));
    memcpy(&word, &x, sizeof(word));
    return mix(h, word);
}

static uint64_t cell_digest(uint64_t h, const zfr_cell *c) {
    h = mix(mix(h, c->points), c->faces);
    for (unsigned i = 0; i < c->points; i++)
        for (int j = 0; j < 3; j++)
            h = real_bits(h, c->point[i].x[j]);
    for (unsigned i = 0; i < c->faces; i++) {
        const zfr_face *f = &c->face[i];
        if (f->count > ZFR_POINTS)
            return 0;
        h = mix(h, f->count);
        for (unsigned j = 0; j < f->count; j++)
            h = mix(h, f->vertex[j]);
    }
    h = real_bits(real_bits(h, c->volume), c->mass);
    for (int j = 0; j < 3; j++) {
        h = real_bits(h, c->centroid.x[j]);
        for (int k = 0; k < 3; k++)
            h = real_bits(h, c->inertia[j][k]);
    }
    return h;
}

uint64_t zfr_digest(const zfr_mesh *mesh) {
    if (!mesh || !mesh->count || mesh->count > ZFR_CELLS)
        return 0;
    uint64_t h = mix(UINT64_C(14695981039346656037), mesh->count);
    for (unsigned i = 0; i < mesh->count; i++) {
        const zfr_cell *c = mesh->cell + i;
        if (c->points > ZFR_POINTS || c->faces > ZFR_FACES)
            return 0;
        h = cell_digest(h, c);
        if (!h)
            return 0;
    }
    return h;
}
