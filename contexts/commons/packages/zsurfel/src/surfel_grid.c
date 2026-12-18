/* SPDX-License-Identifier: Apache-2.0 */
#include "zsrf_internal.h"
#include <stdckdint.h>
#include <string.h>

static bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? y - x >= na : x - y >= nb;
}

bool zsrf_external(const zsr_grid *g, const void *ptr, size_t size)
{
    return ptr && separate(ptr, size, g, sizeof *g) &&
           separate(ptr, size, g->slots, g->capacity * sizeof *g->slots) &&
           separate(ptr, size, g->heads, g->buckets * sizeof *g->heads);
}

bool zsrf_valid(const zsr_grid *g)
{
    return g && g->slots && g->heads && g->capacity && g->buckets &&
           g->count <= g->capacity && g->cell_size >= 0.001 && g->cell_size <= 1e6;
}

bool zsr_init(zsr_grid *g, zsr_surfel *slots, uint32_t capacity,
              uint32_t *heads, uint32_t buckets, double cell_size)
{
    zsr_grid fresh = {slots, heads, capacity, buckets, 0, 0, cell_size};
    size_t ns, nh;
    if (!g || !zsrf_valid(&fresh) || ckd_mul(&ns, capacity, sizeof *slots) ||
        ckd_mul(&nh, buckets, sizeof *heads))
        return false;
    if (!separate(g, sizeof *g, slots, ns) || !separate(g, sizeof *g, heads, nh) ||
        !separate(slots, ns, heads, nh))
        return false;
    *g = fresh;
    memset(slots, 0, ns);
    memset(heads, 255, nh);
    return true;
}

/* Cells span two maximum radii. Floor division includes negative coordinates. */
static int32_t cell(double x, double size)
{
    double q = x / size;
    int32_t i = (int32_t)q;
    return i - (q < i);
}

static uint32_t bucket(const zsr_grid *g, zsr_vec p, int offset)
{
    uint32_t h = 0;
    for (int k = 0; k < 3; ++k) {
        int32_t c = cell(p.v[k], g->cell_size) + offset % 3 - 1;
        offset /= 3;
        h = (h ^ (uint32_t)c) * 16777619u;
    }
    return h % g->buckets;
}

void zsrf_remove(zsr_grid *g, uint32_t i)
{
    uint32_t *link = &g->heads[bucket(g, g->slots[i].disk.pos, 13)];
    while (*link != i)
        link = &g->slots[*link].next;
    *link = g->slots[i].next;
    g->slots[i] = (zsr_surfel){0};
    --g->count;
}

static void accumulate(zsrf_sample *s, const zsr_surfel *slot, uint32_t i,
                       zsr_vec p, zsr_vec n, double radius)
{
    zsr_disk d = slot->disk;
    double cosine = zsrf_dot(n, d.unit_normal);
    if (cosine <= 0)
        return;
    zsr_vec delta = zsrf_delta(p, d.pos);
    double r2 = zsrf_dot(delta, delta);
    double limit = radius + d.radius;
    if (cosine > 0.95 && r2 < limit * limit)
        s->conflict = i;
    double t = 1 - r2 / (4 * d.radius * d.radius);
    if (t <= 0)
        return;
    double w = t * t * cosine * cosine;
    if (w > s->coverage) {
        s->coverage = w;
        s->best = i;
    }
    s->total += w;
    for (int k = 0; k < 3; ++k)
        s->sum.v[k] += w * slot->indirect_irradiance.v[k];
}

zsrf_sample zsrf_lookup(const zsr_grid *g, zsr_vec p, zsr_vec n, double radius)
{
    zsrf_sample s = {.best = UINT32_MAX, .conflict = UINT32_MAX};
    uint32_t seen[27];
    for (int j = 0; j < 27; ++j) {
        uint32_t b = bucket(g, p, j);
        int m = 0;
        while (m < j && seen[m] != b)
            ++m;
        seen[j] = b;
        if (m != j)
            continue;
        for (uint32_t i = g->heads[b]; i != UINT32_MAX; i = g->slots[i].next)
            accumulate(&s, &g->slots[i], i, p, n, radius);
    }
    return s;
}

static uint32_t victim(const zsr_grid *g)
{
    uint32_t oldest = 0;
    for (uint32_t i = 0; i < g->capacity; ++i) {
        if (!g->slots[i].active)
            return i;
        if (g->slots[i].age < g->slots[oldest].age)
            oldest = i;
    }
    return oldest;
}

uint32_t zsr_place(zsr_grid *g, zsr_disk d, double distance, double threshold)
{
    if (!zsrf_valid(g) || !zsrf_disk(d) || !(distance >= 0 && distance <= 1e9) ||
        !(threshold > 0 && threshold <= 1) || g->clock == UINT64_MAX)
        return UINT32_MAX;
    d.radius *= 1 + distance / g->cell_size;
    if (d.radius > g->cell_size * 0.5)
        d.radius = g->cell_size * 0.5;
    zsrf_sample s = zsrf_lookup(g, d.pos, d.unit_normal, d.radius);
    uint32_t i = s.coverage >= threshold ? s.best : s.conflict;
    if (i != UINT32_MAX) {
        g->slots[i].age = ++g->clock;
        return i;
    }
    i = victim(g);
    if (g->slots[i].active)
        zsrf_remove(g, i);
    uint32_t b = bucket(g, d.pos, 13);
    g->slots[i] = (zsr_surfel){.disk = d, .active = true, .age = ++g->clock,
                               .next = g->heads[b]};
    g->heads[b] = i;
    ++g->count;
    return i;
}

bool zsr_coverage(const zsr_grid *g, zsr_vec p, zsr_vec n, double *out)
{
    if (!zsrf_valid(g) || !zsrf_point(p) || !zsrf_normal(n) ||
        !zsrf_external(g, out, sizeof *out))
        return false;
    double c = zsrf_lookup(g, p, n, 0).coverage;
    *out = c > 1 ? 1 : c;
    return true;
}
