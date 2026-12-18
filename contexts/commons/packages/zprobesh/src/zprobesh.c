/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zprobesh/zprobesh.h"
#include <math.h>
#include <string.h>

static const double pi = 3.14159265358979323846;
static const double k = 1.09254843059207907054;
static const double h = 0.31539156525252000603;

static bool finite3(const double a[3])
{
    return isfinite(a[0]) && isfinite(a[1]) && isfinite(a[2]);
}

static bool valid(const zp_sh *s)
{
    if (!s) return false;
    for (int i = 0; i < 9; i++)
        if (!finite3(s->c[i])) return false;
    return true;
}

static double dot(const double *a, const double *b)
{
    return a[0]*b[0] + a[1]*b[1] + a[2]*b[2];
}

static bool normalize(zp_vec *d)
{
    if (!finite3(d->v)) return false;
    double scale = fmax(fabs(d->v[0]), fmax(fabs(d->v[1]), fabs(d->v[2])));
    if (scale == 0) return false;
    for (int i = 0; i < 3; i++) d->v[i] /= scale;
    double length = sqrt(dot(d->v, d->v));
    for (int i = 0; i < 3; i++) d->v[i] /= length;
    return true;
}

bool zp_basis(zp_vec d, double *out, size_t capacity)
{
    if (!out || capacity < 9 || !normalize(&d)) return false;
    double x = d.v[0], y = d.v[1], z = d.v[2], b = 0.48860251190291992159;
    double basis[9] = {0.28209479177387814347, b*y, b*z, b*x, k*x*y,
                       k*y*z, h*(3*z*z-1), k*x*z, 0.5*k*(x*x-y*y)};
    memcpy(out, basis, sizeof basis);
    return true;
}

static bool publish(zp_sh *out, const zp_sh *s)
{
    if (!valid(s)) return false;
    *out = *s;
    return true;
}

bool zp_project(const zp_sample *samples, size_t count, size_t capacity, zp_sh *out)
{
    if (!samples || !out || !count || count > capacity || count > SIZE_MAX/sizeof *samples)
        return false;
    zp_sh sum = {}, error = {};
    for (size_t n = 0; n < count; n++) {
        const zp_sample *s = &samples[n];
        double y[9], w = s->solid_angle;
        if (!isfinite(w) || w <= 0 || !finite3(s->rgb.v) || !zp_basis(s->direction, y, 9))
            return false;
        for (int i = 0; i < 9; i++)
            for (int j = 0; j < 3; j++) {
                double a = y[i]*w*s->rgb.v[j] - error.c[i][j];
                double t = sum.c[i][j] + a;
                error.c[i][j] = (t - sum.c[i][j]) - a;
                sum.c[i][j] = t;
            }
    }
    return publish(out, &sum);
}

bool zp_convolve(const zp_sh *s, bool hann, zp_sh *out)
{
    if (!out || !valid(s)) return false;
    double factors[] = {pi, hann ? pi/3 : 2*pi/3, hann ? 0 : pi/4};
    zp_sh result;
    for (int i = 0; i < 9; i++)
        for (int j = 0; j < 3; j++)
            result.c[i][j] = factors[(i > 0) + (i > 3)] * s->c[i][j];
    return publish(out, &result);
}

bool zp_eval(const zp_sh *s, zp_vec n, zp_vec *out)
{
    double y[9];
    if (!out || !valid(s) || !zp_basis(n, y, 9)) return false;
    zp_vec result = {};
    for (int i = 0; i < 9; i++)
        for (int j = 0; j < 3; j++)
            result.v[j] += y[i]*s->c[i][j];
    if (!finite3(result.v)) return false;
    *out = result;
    return true;
}

static bool orthogonal(zp_matrix r)
{
    for (int i = 0; i < 3; i++)
        for (int j = 0; j <= i; j++) {
            double p = dot(r.m[i], r.m[j]);
            if (!isfinite(p) || fabs(p - (i == j)) > 1e-12) return false;
        }
    return true;
}

/* The degree two polynomial is n^T Q n. Transform Q to R Q R^T. */
static void rotate_channel(const zp_sh *s, zp_matrix r, int a, zp_sh *t)
{
    double v[] = {s->c[3][a], s->c[1][a], s->c[2][a]};
    double xy = k/2*s->c[4][a], yz = k/2*s->c[5][a], xz = k/2*s->c[7][a];
    double u = h*s->c[6][a], w = k/2*s->c[8][a];
    double q[3][3] = {{w-u, xy, xz}, {xy, -w-u, yz}, {xz, yz, 2*u}};
    double p[3][3];
    int order[] = {3, 1, 2};
    t->c[0][a] = s->c[0][a];
    for (int i = 0; i < 3; i++) {
        t->c[order[i]][a] = dot(r.m[i], v);
        double row[3];
        for (int j = 0; j < 3; j++) row[j] = dot(r.m[i], q[j]);
        for (int j = 0; j < 3; j++) p[i][j] = dot(row, r.m[j]);
    }
    t->c[4][a] = p[0][1]/(k/2);
    t->c[5][a] = p[1][2]/(k/2);
    t->c[6][a] = p[2][2]/(2*h);
    t->c[7][a] = p[0][2]/(k/2);
    t->c[8][a] = (p[0][0]-p[1][1])/k;
}

bool zp_rotate(const zp_sh *s, zp_matrix r, zp_sh *out)
{
    if (!out || !valid(s) || !orthogonal(r)) return false;
    zp_sh result;
    for (int a = 0; a < 3; a++) rotate_channel(s, r, a, &result);
    return publish(out, &result);
}

static size_t volume(const zp_grid *g)
{
    if (!g || !g->probes) return 0;
    size_t n = 1;
    for (int i = 0; i < 3; i++) {
        if (!g->size[i] || g->size[i] > SIZE_MAX/n) return 0;
        n *= g->size[i];
    }
    return n <= g->capacity && n <= SIZE_MAX/sizeof(zp_probe) ? n : 0;
}

static bool depth_ok(zp_depth z)
{
    return isfinite(z.mean) && z.mean >= 0 && isfinite(z.variance) && z.variance >= 0;
}

static double weight(const zp_probe *p, zp_vec delta, zp_vec normal, double *facing)
{
    int axis = 0;
    for (int i = 1; i < 3; i++)
        if (fabs(delta.v[i]) > fabs(delta.v[axis])) axis = i;
    zp_depth z = p->face[2*axis + (delta.v[axis] > 0)];
    if (!depth_ok(z)) return -1;
    double distance = sqrt(dot(delta.v, delta.v));
    if (distance == 0) return 1;
    double cosine = (1 + dot(delta.v, normal.v)/distance)/2;
    *facing = cosine*cosine;
    double gap = distance - z.mean;
    double visibility = gap <= 0 ? 1 : z.variance/(z.variance + gap*gap);
    return visibility;
}

static size_t corner(const zp_grid *g, zp_vec point, unsigned mask, zp_vec *delta, double *w)
{
    size_t index = 0;
    *w = 1;
    for (int i = 2; i >= 0; i--) {
        size_t base = (size_t)point.v[i];
        unsigned upper = (mask >> i) & 1;
        double f = point.v[i] - (double)base;
        *w *= upper ? f : 1-f;
        delta->v[i] = upper-f;
        index = index*g->size[i] + base + upper;
    }
    return index;
}

static bool inside(const zp_grid *g, zp_vec point)
{
    if (!volume(g) || !finite3(point.v)) return false;
    for (int i = 0; i < 3; i++)
        if (point.v[i] < 0 || point.v[i] > (double)(g->size[i]-1)
            || (size_t)point.v[i] >= g->size[i]) return false;
    return true;
}

bool zp_lookup(const zp_grid *g, zp_vec point, zp_vec normal, bool visibility, zp_vec *out)
{
    if (!out || !inside(g, point) || !normalize(&normal)) return false;
    zp_vec sum = {}, fallback = {};
    double total = 0, visible = 0;
    for (unsigned mask = 0; mask < 8; mask++) {
        zp_vec delta, value;
        double w;
        size_t index = corner(g, point, mask, &delta, &w);
        if (w == 0) continue;
        const zp_probe *p = &g->probes[index];
        if (!zp_eval(&p->irradiance, normal, &value)) return false;
        double facing = 1;
        double factor = visibility ? weight(p, delta, normal, &facing) : 1;
        if (factor < 0) return false;
        w *= factor;
        visible += w;
        total += w*facing;
        for (int j = 0; j < 3; j++) {
            fallback.v[j] += w*value.v[j];
            sum.v[j] += w*facing*value.v[j];
        }
    }
    if (total == 0) {
        sum = fallback;
        total = visible > 0 ? visible : 1;
    }
    for (int j = 0; j < 3; j++) sum.v[j] /= total;
    if (!finite3(sum.v)) return false;
    *out = sum;
    return true;
}

static uint64_t mix(uint64_t hash, uint64_t bits)
{
    for (int i = 0; i < 8; i++) {
        hash = (hash ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return hash;
}

static uint64_t real_bits(double x)
{
    uint64_t bits = 0;
    static_assert(sizeof bits == sizeof x);
    if (x != 0) memcpy(&bits, &x, sizeof bits);
    return bits;
}

bool zp_digest(const zp_grid *g, uint64_t *out)
{
    size_t n = volume(g);
    if (!n || !out) return false;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (int i = 0; i < 3; i++) hash = mix(hash, g->size[i]);
    for (size_t i = 0; i < n; i++) {
        const zp_probe *p = &g->probes[i];
        if (!valid(&p->irradiance)) return false;
        for (int j = 0; j < 9; j++)
            for (int a = 0; a < 3; a++)
                hash = mix(hash, real_bits(p->irradiance.c[j][a]));
        for (int j = 0; j < 6; j++) {
            if (!depth_ok(p->face[j])) return false;
            hash = mix(mix(hash, real_bits(p->face[j].mean)), real_bits(p->face[j].variance));
        }
    }
    *out = hash;
    return true;
}
