/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspatialhash/zspatialhash.h"
#include <math.h>

typedef struct { int32_t x, y, z; } cell;

uint32_t zsh_hash(int32_t x, int32_t y, int32_t z)
{
    return (uint32_t)x * 73856093u ^ (uint32_t)y * 19349663u ^ (uint32_t)z * 83492791u;
}

static bool coordinate(double v, double width, int32_t *out)
{
    if (!isfinite(v)) return false;
    if (width < 1 && fabs(v) > width * 0x1p31) return false;
    double q = v / width;
    if (q < INT32_MIN || q >= 0x1p31) return false;
    /* Leave room for division and subtraction rounding at cell faces. */
    q *= 1.0 - 0x1p-20;
    int32_t t = (int32_t)q;
    *out = t - (q < t || (q == 0 && v < 0));
    return true;
}

static bool locate(zsh_point p, double width, cell *c)
{
    return coordinate(p.x, width, &c->x) && coordinate(p.y, width, &c->y)
        && coordinate(p.z, width, &c->z);
}

typedef struct { uintptr_t base; size_t bytes; } span;

static bool separate(span a, span b)
{
    if (!a.bytes || !b.bytes) return true;
    return a.base < b.base ? b.base - a.base >= a.bytes : a.base - b.base >= b.bytes;
}

static bool storage(const zsh_grid *g, const zsh_point *p, size_t n,
                    zsh_bucket *b, size_t m, uint32_t *ids)
{
    if (n > SIZE_MAX / sizeof *p || m > SIZE_MAX / sizeof *b) return false;
    if (!g || !b || !m || m > UINT32_MAX || n > UINT32_MAX) return false;
    if (n && (!p || !ids)) return false;
    return true;
}

static bool disjoint(const zsh_grid *g, const zsh_point *p, size_t n,
                     zsh_bucket *b, size_t m, uint32_t *ids)
{
    span grid = {(uintptr_t)g, sizeof *g}, points = {(uintptr_t)p, n * sizeof *p};
    span buckets = {(uintptr_t)b, m * sizeof *b}, indices = {(uintptr_t)ids, n * sizeof *ids};
    return separate(grid, points) && separate(grid, buckets) && separate(grid, indices)
        && separate(points, buckets) && separate(points, indices) && separate(buckets, indices);
}

static void prefix(zsh_grid *g, zsh_bucket *b)
{
    uint32_t total = 0;
    for (uint32_t k = 0; k < g->table_size; ++k) {
        uint32_t size = b[k].end;
        if (size) ++g->occupied;
        if (size > g->max_bucket) g->max_bucket = size;
        b[k] = (zsh_bucket){total, total};
        total += size;
    }
    g->collisions = total - g->occupied;
    g->load_factor = (double)total / g->table_size;
}

bool zsh_build(zsh_grid *grid, const zsh_point *points, size_t count, double cell_size,
               zsh_bucket *buckets, size_t table_size, uint32_t *indices, size_t capacity)
{
    if (!isfinite(cell_size) || cell_size <= 0 || capacity < count) return false;
    if (!storage(grid, points, count, buckets, table_size, indices)) return false;
    if (!disjoint(grid, points, count, buckets, table_size, indices)) return false;
    *grid = (zsh_grid){0};
    zsh_grid g = {.points = points, .count = count, .cell_size = cell_size,
                  .buckets = buckets, .table_size = table_size, .indices = indices};
    for (size_t k = 0; k < table_size; ++k) buckets[k].end = 0;
    for (uint32_t i = 0; i < count; ++i) {
        cell c;
        if (!locate(points[i], cell_size, &c)) return false;
        ++buckets[zsh_hash(c.x, c.y, c.z) % table_size].end;
    }
    prefix(&g, buckets);
    for (uint32_t i = 0; i < count; ++i) {
        cell c = {0};
        locate(points[i], cell_size, &c);
        indices[buckets[zsh_hash(c.x, c.y, c.z) % table_size].end++] = i;
    }
    *grid = g;
    return true;
}

static bool close_enough(zsh_point a, zsh_point b, double r)
{
    double x = fabs(a.x - b.x), y = fabs(a.y - b.y), z = fabs(a.z - b.z);
    if (x > r || y > r || z > r) return false;
    if (r < 0x1p-500 || r > 0x1p500) {
        x /= r;
        y /= r;
        z /= r;
        r = 1;
    }
    return x*x + y*y + z*z <= r*r;
}

typedef struct {
    zsh_bucket ranges[27];
    unsigned count;
} runs;

static void add_range(runs *list, zsh_bucket b)
{
    if (b.start == b.end) return;
    for (unsigned i = 0; i < list->count; ++i)
        if (list->ranges[i].start == b.start) return;
    list->ranges[list->count++] = b;
}

static runs stencil(const zsh_grid *g, cell c)
{
    runs list = {0};
    for (int64_t x = (int64_t)c.x - 1; x <= (int64_t)c.x + 1; ++x) {
        if (x < INT32_MIN || x > INT32_MAX) continue;
        for (int64_t y = (int64_t)c.y - 1; y <= (int64_t)c.y + 1; ++y) {
            if (y < INT32_MIN || y > INT32_MAX) continue;
            for (int64_t z = (int64_t)c.z - 1; z <= (int64_t)c.z + 1; ++z) {
                if (z < INT32_MIN || z > INT32_MAX) continue;
                add_range(&list, g->buckets[zsh_hash(x, y, z) % g->table_size]);
            }
        }
    }
    return list;
}

static uint64_t mix(uint64_t h, uint32_t id)
{
    for (unsigned k = 0; k < 4; ++k) {
        h = (h ^ (id & 255u)) * UINT64_C(1099511628211);
        id >>= 8;
    }
    return h;
}

typedef struct {
    double radius;
    zsh_visit visit;
    void *context;
    zsh_result result;
} search;

static void advance(const zsh_grid *g, zsh_bucket *b, uint32_t i, double r, bool pairs)
{
    while (b->start < b->end) {
        uint32_t j = g->indices[b->start];
        if (i != j && (!pairs || j > i) && close_enough(g->points[i], g->points[j], r))
            break;
        ++b->start;
    }
}

/* Merge the matching subsequences of the stable bucket runs. */
static void scan(const zsh_grid *g, uint32_t i, bool pairs, search *s)
{
    cell c = {0};
    locate(g->points[i], g->cell_size, &c);
    runs list = stencil(g, c);
    for (unsigned k = 0; k < list.count; ++k)
        advance(g, &list.ranges[k], i, s->radius, pairs);
    for (;;) {
        uint32_t j = UINT32_MAX;
        zsh_bucket *next = NULL;
        for (unsigned k = 0; k < list.count; ++k) {
            zsh_bucket *b = &list.ranges[k];
            if (b->start < b->end && g->indices[b->start] < j) {
                j = g->indices[b->start];
                next = b;
            }
        }
        if (!next) break;
        if (s->visit) s->visit(i, j, s->context);
        ++s->result.count;
        s->result.digest = mix(mix(s->result.digest, i), j);
        ++next->start;
        advance(g, next, i, s->radius, pairs);
    }
}

static bool valid(const zsh_grid *g, double r)
{
    return g && g->table_size && g->buckets && isfinite(g->cell_size)
        && (!g->count || (g->points && g->indices)) && r > 0 && r <= g->cell_size;
}

zsh_result zsh_neighbors(const zsh_grid *g, uint32_t i, double r, zsh_visit visit, void *context)
{
    if (!valid(g, r) || i >= g->count) return (zsh_result){0};
    search s = {r, visit, context, {true, 0, UINT64_C(14695981039346656037)}};
    scan(g, i, false, &s);
    return s.result;
}

zsh_result zsh_pairs(const zsh_grid *g, double r, zsh_visit visit, void *context)
{
    if (!valid(g, r)) return (zsh_result){0};
    search s = {r, visit, context, {true, 0, UINT64_C(14695981039346656037)}};
    for (uint32_t i = 0; i < g->count; ++i) scan(g, i, true, &s);
    return s.result;
}
