/* SPDX-License-Identifier: Apache-2.0 */
#include "zsrf_internal.h"
#include <math.h>
#include <string.h>

double zsrf_dot(zsr_vec a, zsr_vec b)
{
    return a.v[0]*b.v[0] + a.v[1]*b.v[1] + a.v[2]*b.v[2];
}

zsr_vec zsrf_delta(zsr_vec a, zsr_vec b)
{
    for (int k = 0; k < 3; ++k)
        a.v[k] -= b.v[k];
    return a;
}

bool zsrf_point(zsr_vec p)
{
    for (int k = 0; k < 3; ++k)
        if (!(fabs(p.v[k]) <= 1e6))
            return false;
    return true;
}

bool zsrf_normal(zsr_vec n)
{
    return zsrf_point(n) && fabs(zsrf_dot(n, n) - 1) <= 1e-10;
}

bool zsrf_rgb(zsr_vec c, double limit)
{
    for (int k = 0; k < 3; ++k)
        if (!(c.v[k] >= 0 && c.v[k] <= limit))
            return false;
    return true;
}

bool zsrf_disk(zsr_disk d)
{
    return zsrf_point(d.pos) && zsrf_normal(d.unit_normal) &&
           zsrf_rgb(d.albedo, 1) && zsrf_rgb(d.direct_radiance, 1e12) &&
           d.radius >= 1e-9 && d.radius <= 1e6;
}

/* Replay checksum over numeric words only, independent of padding and addresses. */
static uint64_t mix(uint64_t h, uint64_t word)
{
    return (h ^ word) * UINT64_C(1099511628211);
}

static uint64_t real_word(double x)
{
    uint64_t word;
    static_assert(sizeof word == sizeof x);
    memcpy(&word, &x, sizeof word);
    return word;
}

static uint64_t digest_slot(uint64_t h, const zsr_surfel *s)
{
    const zsr_vec vectors[] = {s->disk.pos, s->disk.unit_normal, s->disk.albedo,
        s->disk.direct_radiance, s->indirect_irradiance, s->variance};
    for (size_t j = 0; j < sizeof vectors / sizeof vectors[0]; ++j)
        for (int k = 0; k < 3; ++k)
            h = mix(h, real_word(vectors[j].v[k]));
    h = mix(h, real_word(s->disk.radius));
    h = mix(h, real_word(s->weight_sum));
    return mix(mix(h, s->age), s->next);
}

uint64_t zsr_digest(const zsr_grid *g)
{
    if (!zsrf_valid(g))
        return 0;
    uint64_t h = mix(UINT64_C(14695981039346656037), real_word(g->cell_size));
    h = mix(mix(mix(mix(h, g->capacity), g->buckets), g->count), g->clock);
    for (uint32_t i = 0; i < g->buckets; ++i)
        h = mix(h, g->heads[i]);
    for (uint32_t i = 0; i < g->capacity; ++i)
        if (g->slots[i].active)
            h = digest_slot(mix(h, i), &g->slots[i]);
    return h;
}

bool zsr_reference(void)
{
    const double pi = 3.14159265358979323846;
    zsr_disk d = {.pos = {{0,0,3}}, .unit_normal = {{0,0,-1}}, .radius = 2};
    double f = zsr_form_factor((zsr_vec){0}, (zsr_vec){{0,0,1}}, d);
    double area = pi * 4;
    return fabs(f - area / (pi * 9 + area)) < 1e-10;
}
