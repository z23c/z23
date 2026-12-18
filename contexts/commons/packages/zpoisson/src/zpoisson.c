/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpoisson/zpoisson.h"
#include <float.h>
#include <math.h>
#include <string.h>

typedef struct {
    zpoisson_config c;
    zpoisson_point *points;
    size_t *grid, *active;
    size_t n[3], count, live;
    double largest;
    uint64_t state;
} sampler;

static bool scale_ok(double x)
{
    return x >= 1e-150 && x <= 1e150;
}

static bool domain(const zpoisson_config *c)
{
    if (!c || (c->dimensions != 2 && c->dimensions != 3) || !scale_ok(c->minimum))
        return false;
    for (unsigned i = 0; i < c->dimensions; ++i)
        if (!scale_ok(c->extent[i])) return false;
    return true;
}

static size_t layout(const zpoisson_config *c, size_t cap, size_t n[3])
{
    if (!domain(c) || !cap || cap > PTRDIFF_MAX / sizeof(zpoisson_point)) return 0;
    size_t cells = 1;
    for (unsigned i = 0; i < c->dimensions; ++i) {
        double width = ceil(2 * c->extent[i] / c->minimum);
        if (width > INT32_MAX) return 0;
        n[i] = (size_t)width;
        if (cells > (PTRDIFF_MAX / sizeof(size_t) - cap) / n[i]) return 0;
        cells *= n[i];
    }
    return cells + cap;
}

size_t zpoisson_workspace(const zpoisson_config *c, size_t cap)
{
    size_t n[3];
    return layout(c, cap, n);
}

static bool overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (na > UINTPTR_MAX - x || nb > UINTPTR_MAX - y) return true;
    return x < y + nb && y < x + na;
}

static double uniform(sampler *s)
{
    uint64_t z = (s->state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (double)((z ^ (z >> 31)) >> 11) * 0x1p-53;
}

static double distance2(const zpoisson_config *c, const zpoisson_point *a,
                        const zpoisson_point *b)
{
    double sum = 0;
    for (unsigned i = 0; i < c->dimensions; ++i) {
        double d = fabs(a->x[i] - b->x[i]);
        if (c->periodic) d = fmin(d, c->extent[i] - d);
        sum += d * d;
    }
    return sum;
}

static bool separated(const zpoisson_config *c, const zpoisson_point *a,
                      const zpoisson_point *b)
{
    double r = fmax(a->radius, b->radius);
    return distance2(c, a, b) >= r * r;
}

typedef struct { size_t start, length; } span;

static span neighborhood(const sampler *s, unsigned i, size_t cell, double r)
{
    size_t n = s->n[i];
    /* Allow for rounding at both cell boundaries. */
    double reach = floor((r / s->c.extent[i] + 8 * DBL_EPSILON) * (double)n) + 1;
    if (reach >= n) return (span){0, n};
    size_t k = (size_t)reach;
    if (s->c.periodic) {
        if (2 * k + 1 >= n) return (span){0, n};
        return (span){(cell + n - k) % n, 2 * k + 1};
    }
    size_t lo = cell > k ? cell - k : 0;
    size_t end = cell + k + 1;
    return (span){lo, (end < n ? end : n) - lo};
}

static size_t index3(const sampler *s, size_t x, size_t y, size_t z)
{
    return (z * s->n[1] + y) * s->n[0] + x;
}

static bool clear_region(const sampler *s, const zpoisson_point *p, const span box[3])
{
    for (size_t k = 0; k < box[2].length; ++k) {
        size_t z = (box[2].start + k) % s->n[2];
        for (size_t j = 0; j < box[1].length; ++j) {
            size_t y = (box[1].start + j) % s->n[1];
            for (size_t i = 0; i < box[0].length; ++i) {
                size_t x = (box[0].start + i) % s->n[0];
                size_t id = s->grid[index3(s, x, y, z)];
                if (id && !separated(&s->c, p, &s->points[id - 1])) return false;
            }
        }
    }
    return true;
}

static bool insert(sampler *s, zpoisson_point p)
{
    size_t cell[3] = {0};
    span box[3] = {{0, 1}, {0, 1}, {0, 1}};
    double r = fmax(s->largest, p.radius);
    for (unsigned i = 0; i < s->c.dimensions; ++i) {
        size_t j = (size_t)(p.x[i] / s->c.extent[i] * (double)s->n[i]);
        cell[i] = j < s->n[i] ? j : s->n[i] - 1;
        box[i] = neighborhood(s, i, cell[i], r);
    }
    if (!clear_region(s, &p, box)) return false;
    s->largest = r;
    s->points[s->count] = p;
    s->active[s->live++] = s->count;
    s->grid[index3(s, cell[0], cell[1], cell[2])] = ++s->count;
    return true;
}

static zpoisson_point dart(sampler *s)
{
    zpoisson_point p = {.radius = s->c.minimum};
    for (unsigned i = 0; i < s->c.dimensions; ++i)
        p.x[i] = uniform(s) * s->c.extent[i];
    if (s->c.radius) p.radius = s->c.radius(p.x, s->c.context);
    return p;
}

static bool propose(sampler *s, const zpoisson_point *base)
{
    zpoisson_point p = {.radius = s->c.minimum};
    double norm = 0;
    for (unsigned i = 0; i < s->c.dimensions; ++i) {
        double d = 4 * uniform(s) - 2;
        norm += d * d;
        double x = base->x[i] + d * p.radius;
        double limit = s->c.extent[i];
        if (s->c.periodic) {
            x = fmod(x, limit);
            if (x < 0) x += limit;
            if (x == limit) x = 0;
        }
        if (x < 0 || x >= limit) return false;
        p.x[i] = x;
    }
    return norm >= 1 && norm < 4 && insert(s, p);
}

static void advance(sampler *s)
{
    size_t slot = (size_t)(uniform(s) * (double)s->live);
    const zpoisson_point *base = &s->points[s->active[slot]];
    for (unsigned i = 0; i < 100; ++i)
        if (propose(s, base)) return;
    s->active[slot] = s->active[--s->live];
}

static bool buffers(const zpoisson_config *c, zpoisson_point *p, size_t cap,
                    size_t *w, size_t len)
{
    if (!p || !w || len > PTRDIFF_MAX / sizeof(*w)) return false;
    size_t a = cap * sizeof(*p), b = len * sizeof(*w);
    return !overlap(p, a, w, b) && !overlap(c, sizeof(*c), p, a)
        && !overlap(c, sizeof(*c), w, b);
}

size_t zpoisson_generate(const zpoisson_config *c, zpoisson_point *p, size_t cap,
                         size_t *w, size_t len)
{
    sampler s = {.n = {1, 1, 1}};
    size_t need = layout(c, cap, s.n);
    if (!need || len < need || !buffers(c, p, cap, w, len)) return SIZE_MAX;
    s.c = *c;
    s.points = p;
    s.grid = w;
    s.active = w + (need - cap);
    s.state = c->seed;
    memset(w, 0, (need - cap) * sizeof(*w));
    if (c->radius) {
        for (size_t i = 0; i < c->darts && s.count < cap; ++i) {
            zpoisson_point q = dart(&s);
            if (!scale_ok(q.radius) || q.radius < c->minimum) return SIZE_MAX;
            insert(&s, q);
        }
    } else {
        insert(&s, dart(&s));
        while (s.live && s.count < cap) advance(&s);
    }
    return s.count;
}

static uint64_t hash_double(uint64_t h, double x)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits;
    memcpy(&bits, &x, sizeof(bits));
    for (unsigned i = 0; i < 8; ++i) {
        h = (h ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

static bool measure(const zpoisson_config *c, const zpoisson_point *p,
                    zpoisson_stats *out)
{
    if (!scale_ok(p->radius) || p->radius < c->minimum) return false;
    double fraction = c->dimensions == 2 ? 0.7853981633974483 : 0.5235987755982989;
    int exponent = 0;
    for (unsigned i = 0; i < c->dimensions; ++i) {
        if (!(p->x[i] >= 0 && p->x[i] < c->extent[i])) return false;
        int shift;
        fraction *= frexp(p->radius / c->extent[i], &shift);
        exponent += shift;
        out->digest = hash_double(out->digest, p->x[i]);
    }
    fraction = ldexp(fraction, exponent);
    out->packing = fraction > DBL_MAX - out->packing ? INFINITY : out->packing + fraction;
    out->digest = hash_double(out->digest, p->radius);
    return true;
}

zpoisson_stats zpoisson_check(const zpoisson_config *c, const zpoisson_point *p,
                              size_t count)
{
    zpoisson_stats out = {.valid = true, .nearest = INFINITY,
                          .digest = UINT64_C(14695981039346656037)};
    if (!domain(c) || !p || count > PTRDIFF_MAX / sizeof(*p)
        || overlap(c, sizeof(*c), p, count * sizeof(*p))) return (zpoisson_stats){0};
    for (size_t i = 0; i < count; ++i) {
        if (!measure(c, &p[i], &out)) return (zpoisson_stats){0};
        for (size_t j = 0; j < i; ++j) {
            double d2 = distance2(c, &p[i], &p[j]);
            double r = fmax(p[i].radius, p[j].radius);
            if (d2 < r * r) out.valid = false;
            out.nearest = fmin(out.nearest, d2);
        }
    }
    out.nearest = sqrt(out.nearest);
    return out;
}
