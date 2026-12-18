#include "zradcache/zradcache.h"
#include <math.h>

static const double pi = 3.14159265358979323846;

static bool overlaps(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (na > UINTPTR_MAX - x || nb > UINTPTR_MAX - y) return true;
    return x <= y ? y - x < na : x - y < nb;
}

static bool valid(const zradcache *c)
{
    return c && c->cells && c->capacity &&
           c->capacity <= PTRDIFF_MAX / sizeof *c->cells &&
           c->levels && c->levels <= 32 &&
           isfinite(c->spacing) && c->spacing > 0 &&
           c->clock < UINT64_MAX;
}

bool zradcache_init(zradcache *cache, zradcache_cell *cells, size_t capacity,
                    float spacing, unsigned levels, uint64_t max_age)
{
    zradcache c = {cells, capacity, spacing, levels, 0, max_age, 0};
    if (!cache || !valid(&c)) return false;
    if (overlaps(cache, sizeof *cache, cells, capacity * sizeof *cells)) return false;
    for (size_t i = 0; i < capacity; ++i) cells[i] = (zradcache_cell){0};
    *cache = c;
    return true;
}

static bool coordinate(double x, int32_t *index)
{
    if (!(x >= INT32_MIN && x < (double)INT32_MAX + 1)) return false;
    int32_t i = (int32_t)x;
    *index = i - (x < i);
    return true;
}

static bool make_key(const zradcache *c, zradcache_point p, zradcache_key *key)
{
    if (!isfinite(p.distance) || p.distance < 0) return false;
    double width = c->spacing;
    *key = (zradcache_key){0};
    while (key->lod + 1 < c->levels && p.distance >= 2 * width) {
        ++key->lod;
        width *= 2;
    }
    double length2 = 0;
    for (unsigned i = 0; i < 3; ++i) {
        if (!coordinate(p.position[i] / width, &key->xyz[i])) return false;
        double n = p.normal[i];
        length2 += n * n;
        if (n < 0) key->octant |= 1u << i;
    }
    return length2 > 0.999999 && length2 < 1.000001;
}

static size_t bucket(zradcache_key k, size_t capacity)
{
    uint64_t h = k.lod * 8u + k.octant;
    for (unsigned i = 0; i < 3; ++i)
        h = (h ^ (uint32_t)k.xyz[i]) * UINT64_C(1099511628211);
    return h % capacity;
}

static bool equal(zradcache_key a, zradcache_key b)
{
    return a.lod == b.lod && a.octant == b.octant &&
           a.xyz[0] == b.xyz[0] && a.xyz[1] == b.xyz[1] && a.xyz[2] == b.xyz[2];
}

/* Keep expired slots in the probe chain. Evict only within this window. */
static zradcache_cell *find_cell(zradcache *c, zradcache_key key)
{
    size_t at = bucket(key, c->capacity);
    zradcache_cell *oldest = &c->cells[at];
    size_t limit = c->capacity < 8 ? c->capacity : 8;
    c->last_probes = 0;
    while (c->last_probes < limit) {
        ++c->last_probes;
        zradcache_cell *cell = &c->cells[at];
        if (!cell->samples || equal(cell->key, key)) return cell;
        if (cell->touched < oldest->touched) oldest = cell;
        if (++at == c->capacity) at = 0;
    }
    return oldest;
}

static bool live(const zradcache *c, const zradcache_cell *cell, zradcache_key key)
{
    return cell->samples && equal(cell->key, key) &&
           (!c->max_age || c->clock - cell->touched <= c->max_age);
}

/* Real orthonormal harmonics in constant, x, y, z order. The integral
   of each signed axis over one octant has magnitude pi / 4. */
static void project(zradcache_cell *cell)
{
    const double dc = 0.443113462726379;
    const double linear = 0.383747515479933;
    for (unsigned j = 0; j < 4; ++j) cell->sh[j] = 0;
    for (unsigned i = 0; i < 8; ++i) {
        cell->sh[0] += dc * cell->lobes[i];
        for (unsigned j = 0; j < 3; ++j) {
            double sign = (i & (1u << j)) ? -1 : 1;
            cell->sh[j + 1] += sign * linear * cell->lobes[i];
        }
    }
}

static void accumulate(zradcache_cell *cell, const float input[8])
{
    double error2 = 0;
    for (unsigned i = 0; i < 8; ++i) {
        double d = input[i] - cell->lobes[i];
        error2 += d * d / 8;
    }
    double weight = cell->samples < 8 ? 1.0 / (cell->samples + 1) : 0.125;
    double alpha = weight;
    /* Clamp history within one RMS deviation from the observation on a
       three-sigma break. A stable history can switch immediately. */
    if (cell->samples >= 8 && error2 > 9 * cell->variance) {
        alpha = 1 - cell->variance / error2;
    }
    for (unsigned i = 0; i < 8; ++i) {
        double delta = input[i] - cell->lobes[i];
        cell->lobes[i] = alpha > 0.5 ? input[i] - (1 - alpha) * delta
                                     : cell->lobes[i] + alpha * delta;
    }
    /* Measure the observed deviation even when the clamp discards history. */
    cell->variance = (1 - weight) * (cell->variance + weight * error2);
    if (cell->samples < UINT32_MAX) ++cell->samples;
    project(cell);
}

static bool valid_input(const zradcache *c, const float *input)
{
    if (!input || overlaps(input, 8 * sizeof *input, c, sizeof *c) ||
        overlaps(input, 8 * sizeof *input, c->cells, c->capacity * sizeof *c->cells))
        return false;
    for (unsigned i = 0; i < 8; ++i) {
        if (!isfinite(input[i]) || input[i] < 0) return false;
    }
    return true;
}

bool zradcache_update(zradcache *c, zradcache_point p, const float lobes[8])
{
    zradcache_key key;
    if (!valid(c) || !valid_input(c, lobes) || !make_key(c, p, &key)) return false;
    zradcache_cell *cell = find_cell(c, key);
    if (!live(c, cell, key)) *cell = (zradcache_cell){.key = key};
    accumulate(cell, lobes);
    cell->touched = ++c->clock;
    return true;
}

zradcache_result zradcache_read(zradcache *c, zradcache_point p, float area)
{
    zradcache_result result = {0};
    zradcache_key key;
    if (!valid(c) || !isfinite(area) || area < 0 || !make_key(c, p, &key)) return result;
    zradcache_cell *cell = find_cell(c, key);
    if (!live(c, cell, key)) return result;
    cell->touched = ++c->clock;
    result.hit = true;
    result.cell = *cell;
    result.priority = area * cell->variance;
    double dot = 0;
    for (unsigned j = 0; j < 3; ++j) dot += p.normal[j] * cell->sh[j + 1];
    double e = 0.886226925452758 * cell->sh[0] + 1.023326707946489 * dot;
    result.irradiance = e > 0 ? e : 0;
    return result;
}

double zradcache_box_flux(float side, float radiance)
{
    if (!isfinite(side) || side <= 0 || !isfinite(radiance) || radiance < 0) return -1;
    return 6 * pi * side * side * radiance;
}
