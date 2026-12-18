/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zheterovol/zheterovol.h"

#include <math.h>

static const double tau = 6.28318530717958647693;

static double uniform(uint64_t *seed)
{
    uint64_t x = (*seed += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return ((double)((x ^ (x >> 31)) >> 12) + 0.5) * 0x1p-52;
}

static bool valid_grid(const zh_grid *grid)
{
    if (!grid || !grid->majorant || !grid->density) return false;
    size_t count = 1;
    for (int i = 0; i < 3; ++i) {
        size_t n = grid->n[i];
        if (!n || n > SIZE_MAX / sizeof(double) / count || (double)n >= 0x1p53)
            return false;
        count *= n;
    }
    return count <= grid->capacity;
}

static bool normalize(zh_vec *d)
{
    double scale = 0;
    for (int i = 0; i < 3; ++i) {
        if (!isfinite(d->v[i])) return false;
        scale = fmax(scale, fabs(d->v[i]));
    }
    if (!scale) return false;
    double sum = 0;
    for (int i = 0; i < 3; ++i) {
        d->v[i] /= scale;
        sum += d->v[i] * d->v[i];
    }
    for (int i = 0; i < 3; ++i) d->v[i] /= sqrt(sum);
    return true;
}

static zh_vec position(zh_ray r, double t)
{
    zh_vec p;
    for (int i = 0; i < 3; ++i)
        p.v[i] = fma(t, r.direction.v[i], r.origin.v[i]);
    return p;
}

typedef struct {
    size_t cell[3];
    double next[3], begin, end;
} walk;

static bool clip(const zh_grid *grid, zh_ray ray, walk *w)
{
    w->end = ray.length;
    for (int i = 0; i < 3; ++i) {
        double x = ray.origin.v[i], d = ray.direction.v[i], n = (double)grid->n[i];
        if (!isfinite(x)) return false;
        if (d == 0) {
            if (x < 0 || x >= n) w->end = 0;
            continue;
        }
        double a = -x / d, b = (n - x) / d;
        if (a == b && a > 0 && a <= ray.length) return false;
        w->begin = fmax(w->begin, fmin(a, b));
        w->end = fmin(w->end, fmax(a, b));
    }
    return true;
}

/* Recompute from the integer face to avoid cumulative crossing drift. */
static double crossing(zh_ray ray, int i, size_t cell)
{
    double d = ray.direction.v[i];
    if (d == 0) return INFINITY;
    return ((double)cell + (d > 0) - ray.origin.v[i]) / d;
}

static void enter(const zh_grid *grid, zh_ray ray, walk *w)
{
    zh_vec p = position(ray, w->begin);
    for (int i = 0; i < 3; ++i) {
        double x = ray.direction.v[i] < 0 ? ceil(p.v[i]) - 1 : floor(p.v[i]);
        w->cell[i] = (size_t)fmax(0, fmin(x, (double)(grid->n[i] - 1)));
        w->next[i] = crossing(ray, i, w->cell[i]);
    }
}

static bool advance(const zh_grid *grid, zh_ray ray, walk *w, double end)
{
    for (int i = 0; i < 3; ++i) {
        if (w->next[i] != end) continue;
        if (ray.direction.v[i] > 0) {
            if (++w->cell[i] == grid->n[i]) return false;
        } else {
            if (!w->cell[i]) return false;
            --w->cell[i];
        }
        w->next[i] = crossing(ray, i, w->cell[i]);
        if (w->next[i] <= end) return false;
    }
    w->begin = end;
    return true;
}

typedef struct {
    const zh_grid *grid;
    zh_ray ray;
    bool ratio;
    zh_sample sample;
} flight;

static zh_vec inside(zh_ray ray, double t, const walk *w)
{
    zh_vec p = position(ray, t);
    for (int i = 0; i < 3; ++i) {
        double lo = (double)w->cell[i];
        p.v[i] = fmax(lo, fmin(p.v[i], nextafter(lo + 1, lo)));
    }
    return p;
}

static zh_status segment(flight *f, const walk *w, double end, double rate)
{
    if (!isfinite(rate) || rate < 0) return ZH_ERROR;
    if (rate == 0) return ZH_EXIT;
    zh_sample *s = &f->sample;
    double t = w->begin;
    size_t remaining = 1000000;
    while (t < end) {
        if (!remaining--) return ZH_ERROR;
        double step = -log(uniform(&s->seed)) / rate;
        if (step >= end - t) break;
        if (t + step <= t) return ZH_ERROR;
        t += step;
        if (t >= end) break;
        zh_vec point = inside(f->ray, t, w);
        double sigma = f->grid->density(point, f->grid->context);
        if (!(sigma >= 0 && sigma <= rate)) return ZH_ERROR;
        double p = sigma / rate;
        if (f->ratio) {
            s->weight *= 1 - p;
            if (s->weight == 0) return ZH_STOP;
        } else if (uniform(&s->seed) < p) {
            s->distance = t;
            s->point = point;
            s->weight = 0;
            return ZH_HIT;
        }
    }
    return ZH_EXIT;
}

static zh_sample track(const zh_grid *grid, zh_ray ray, uint64_t seed, bool ratio)
{
    walk w = {0};
    if (!valid_grid(grid) || !normalize(&ray.direction) ||
        !isfinite(ray.length) || ray.length < 0 || !clip(grid, ray, &w))
        return (zh_sample){0};
    flight f = {grid, ray, ratio, {.status = ZH_EXIT, .distance = ray.length, .weight = 1, .seed = seed}};
    if (w.begin >= w.end) return f.sample;
    enter(grid, ray, &w);
    while (w.begin < w.end) {
        double end = fmin(w.end, fmin(w.next[0], fmin(w.next[1], w.next[2])));
        size_t index = (w.cell[2] * grid->n[1] + w.cell[1]) * grid->n[0] + w.cell[0];
        zh_status status = segment(&f, &w, end, grid->majorant[index]);
        if (status == ZH_ERROR) return (zh_sample){0};
        if (status == ZH_HIT) f.sample.status = status;
        if (status != ZH_EXIT || end == w.end) break;
        if (end < w.begin || !advance(grid, ray, &w, end)) return (zh_sample){0};
    }
    return f.sample;
}

zh_sample zh_delta(const zh_grid *grid, zh_ray ray, uint64_t seed)
{
    return track(grid, ray, seed, false);
}

zh_sample zh_ratio(const zh_grid *grid, zh_ray ray, uint64_t seed)
{
    return track(grid, ray, seed, true);
}

double zh_pdf(double g, double cosine)
{
    if (!(fabs(g) < 1 && fabs(cosine) <= 1)) return NAN;
    double a = fabs(g), b = 1 - a;
    double d = b * b + 2 * a * (1 - (g < 0 ? -cosine : cosine));
    return b * (1 + a) / (2 * tau * d * sqrt(d));
}

/* Factor the inverse CDF to cancel g before evaluation. */
double zh_cosine(double g, double u)
{
    if (!(fabs(g) < 1 && u >= 0 && u <= 1)) return NAN;
    double a = fabs(g), b = 1 - a;
    if (g < 0) u = 1 - u;
    double q = b / (b + 2 * a * u);
    double c = 1 - 2 * (1 - u) * (1 + a * u) * q * q;
    return g < 0 ? -c : c;
}

static zh_vec scatter(zh_vec d, double g, uint64_t *seed)
{
    double c = zh_cosine(g, uniform(seed));
    double phi = tau * uniform(seed);
    double s = sqrt(fmax(0, 1 - c * c));
    int k = fabs(d.v[0]) < 0.8 ? 0 : 1;
    int j = (k + 1) % 3, l = (k + 2) % 3;
    double r = hypot(d.v[j], d.v[l]);
    double x = d.v[j] / r, y = d.v[l] / r;
    double a = s * cos(phi), b = s * sin(phi);
    zh_vec out;
    out.v[k] = c * d.v[k] + a * r;
    out.v[j] = c * d.v[j] - a * d.v[k] * x + b * y;
    out.v[l] = c * d.v[l] - a * d.v[k] * y - b * x;
    return out;
}

static bool colors(zh_vec w, zh_vec a)
{
    for (int i = 0; i < 3; ++i)
        if (!isfinite(w.v[i]) || w.v[i] < 0 || !(a.v[i] >= 0 && a.v[i] <= 1))
            return false;
    return true;
}

zh_path zh_step(const zh_grid *grid, zh_path p, zh_vec albedo, double g, size_t rr_depth)
{
    if (!colors(p.throughput, albedo) || !(fabs(g) < 1) || p.depth == SIZE_MAX)
        return (zh_path){0};
    zh_sample s = zh_delta(grid, p.ray, p.seed);
    p.status = s.status;
    p.seed = s.seed;
    if (s.status != ZH_HIT) return p;
    normalize(&p.ray.direction);
    p.ray.origin = s.point;
    ++p.depth;
    double peak = 0;
    for (int i = 0; i < 3; ++i) {
        p.throughput.v[i] *= albedo.v[i];
        peak = fmax(peak, p.throughput.v[i]);
    }
    double survive = p.depth >= rr_depth ? fmin(1, peak) : 1;
    if (peak == 0 || (survive < 1 && uniform(&p.seed) >= survive)) {
        p.throughput = (zh_vec){0};
        p.status = ZH_STOP;
        return p;
    }
    for (int i = 0; i < 3; ++i) p.throughput.v[i] /= survive;
    p.ray.direction = scatter(p.ray.direction, g, &p.seed);
    return p;
}
