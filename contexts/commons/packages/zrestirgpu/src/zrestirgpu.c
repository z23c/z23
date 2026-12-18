/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zrestirgpu/zrestirgpu.h"
#include <math.h>
#include <float.h>
typedef zrestir_reservoir R;
typedef zrestir_light L;
typedef zrestir_source S;
static double target(L l)
{
    if (!(l.r >= 0 && l.g >= 0 && l.b >= 0 && l.visibility >= 0 && l.visibility <= 1))
        return NAN;
    return (.2126 * l.r + .7152 * l.g + .0722 * l.b) * l.visibility;
}

/* PCG RXS-M-XS, with caller-owned state. */
static uint32_t random_word(uint32_t *state)
{
    uint32_t x = *state = *state * 747796405u + 2891336453u;
    uint32_t w = ((x >> ((x >> 28) + 4)) ^ x) * 277803737u;
    return (w >> 22) ^ w;
}

static double uniform(uint32_t *state) { return random_word(state) * 0x1p-32; }
static bool select_draw(R *r, uint32_t id, double t, double mass, double u)
{
    double sum = r->weight + mass;
    if (!(isfinite(sum) && mass >= 0 && isfinite(t)))
        return false;
    if (mass > 0 && u * sum < mass)
        r->id = id;
    r->weight = sum;
    return true;
}

bool zrestir_draw(R *r, uint32_t id, const L *lights, uint32_t length, double q, double u)
{
    if (!r || !lights || id >= length || r->id >= length || r->count == UINT32_MAX)
        return false;
    if (!(q > 0 && q <= 1 && u >= 0 && u < 1))
        return false;
    R next = *r;
    // Reconstruct the unnormalized mass from W and the selected target.
    if (next.weight > 0)
        next.weight *= target(lights[next.id]) * next.count;
    double t = target(lights[id]);
    if (!select_draw(&next, id, t, t / q, u))
        return false;
    next.count++;
    if (next.weight > 0)
        next.weight /= target(lights[next.id]) * next.count;
    if (!(next.weight >= 0 && next.weight <= DBL_MAX / FLT_MAX))
        return false;
    *r = next;
    return true;
}

bool zrestir_generate(R *out, const L *lights, uint32_t length, uint32_t draws, uint32_t *rng)
{
    if (!out || !lights || !length || !draws || !rng)
        return false;
    R r = {0};
    uint32_t threshold = (0u - length) % length;
    for (uint32_t i = 0; i < draws; i++) {
        uint32_t word;
        do {
            word = random_word(rng);
        } while (word < threshold);
        uint32_t id = word % length;
        if (!zrestir_draw(&r, id, lights, length, 1.0 / length, uniform(rng)))
            return false;
    }
    *out = r;
    return true;
}

static bool valid_sources(const S *s, size_t count, uint32_t length)
{
    for (size_t i = 0; i < count; i++) {
        R r = s[i].reservoir;
        if (!s[i].lights || !r.count || r.id >= length ||
            !(r.weight >= 0 && isfinite(r.weight)))
            return false;
    }
    return true;
}

/* Normalize each ID across sources with support, including sources whose
 * realized draws happened to miss it. This keeps disocclusions unbiased. */
static double score(S s, uint32_t id)
{
    uint32_t m = s.reservoir.count;
    return (m > 32 ? 32 : m) * target(s.lights[id]);
}

static bool merge(R *result, const S *s, size_t count, size_t i, double u)
{
    R src = s[i].reservoir;
    if (!src.weight)
        return true;
    double own = score(s[i], src.id);
    double denom = 0;
    for (size_t j = 0; j < count; j++)
        denom += score(s[j], src.id);
    if (!(own > 0 && isfinite(denom)))
        return false;
    double t = target(s[0].lights[src.id]);
    double mass = t * src.weight * (own / denom);
    return select_draw(result, src.id, t, mass, u);
}

bool zrestir_reuse(R *out, const S *s, size_t count, uint32_t length, uint32_t *rng)
{
    if (!out || !s || !rng || !count || count > 16 || !valid_sources(s, count, length))
        return false;
    R r = {0};
    for (size_t i = 0; i < count; i++) {
        if (!merge(&r, s, count, i, uniform(rng)))
            return false;
        uint32_t m = s[i].reservoir.count;
        r.count += m > 32 ? 32 : m;
    }
    if (r.weight > 0) {
        r.weight /= target(s[0].lights[r.id]);
        if (!(r.weight <= DBL_MAX / FLT_MAX))
            return false;
    }
    *out = r;
    return true;
}

zrestir_rgb zrestir_resolve(R r, const L *lights, uint32_t length)
{
    if (!lights || r.id >= length || !r.count ||
        !(r.weight > 0 && r.weight <= DBL_MAX / FLT_MAX))
        return (zrestir_rgb){0};
    L l = lights[r.id];
    if (!isfinite(target(l)))
        return (zrestir_rgb){0};
    double w = r.weight * l.visibility;
    return (zrestir_rgb){w * l.r, w * l.g, w * l.b};
}
