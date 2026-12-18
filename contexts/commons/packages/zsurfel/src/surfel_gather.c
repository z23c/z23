/* SPDX-License-Identifier: Apache-2.0 */
#include "zsrf_internal.h"

bool zsr_set_direct(zsr_grid *g, uint32_t i, zsr_vec radiance)
{
    if (!zsrf_valid(g) || i >= g->capacity || !g->slots[i].active ||
        !zsrf_rgb(radiance, 1e12))
        return false;
    g->slots[i].disk.direct_radiance = radiance;
    return true;
}

static double factor(zsr_vec p, zsr_vec n, zsr_disk d)
{
    zsr_vec ray = zsrf_delta(d.pos, p);
    double d2 = zsrf_dot(ray, ray);
    double a = zsrf_dot(n, ray), b = -zsrf_dot(d.unit_normal, ray);
    if (d2 <= 1e-24 || a <= 0 || b <= 0)
        return 0;
    /* Both cosine denominators combine to d². Cancel pi in A = pi r². */
    double angular = a * b / d2;
    double r2 = d.radius * d.radius;
    return (angular < 1 ? angular : 1) * (r2 / (d2 + r2));
}

double zsr_form_factor(zsr_vec p, zsr_vec n, zsr_disk d)
{
    if (!zsrf_point(p) || !zsrf_normal(n) || !zsrf_disk(d))
        return -1;
    return factor(p, n, d);
}

static zsr_vec irradiance(const zsr_grid *g, zsr_disk receiver,
                          zsr_occluded blocked, void *ctx)
{
    zsr_vec result = {0};
    for (uint32_t i = 0; i < g->capacity; ++i) {
        if (!g->slots[i].active)
            continue;
        zsr_disk d = g->slots[i].disk;
        double f = factor(receiver.pos, receiver.unit_normal, d);
        if (f == 0 || (blocked && blocked(receiver.pos, d.pos, ctx)))
            continue;
        for (int k = 0; k < 3; ++k)
            result.v[k] += f * d.albedo.v[k] * d.direct_radiance.v[k];
    }
    return result;
}

static bool discontinuity(const zsr_surfel *s, zsr_vec sample)
{
    for (int k = 0; k < 3; ++k) {
        double old = s->indirect_irradiance.v[k];
        double diff = sample.v[k] - old;
        double floor = 0.05 * old;
        if ((sample.v[k] == 0 && old != 0) ||
            diff * diff > 9 * (s->variance.v[k] + floor * floor))
            return true;
    }
    return false;
}

static void update(zsr_surfel *s, zsr_vec sample, double alpha)
{
    if (s->weight_sum == 0 || discontinuity(s, sample)) {
        s->indirect_irradiance = sample;
        s->variance = (zsr_vec){0};
        s->weight_sum = 1;
        return;
    }
    for (int k = 0; k < 3; ++k) {
        double diff = sample.v[k] - s->indirect_irradiance.v[k];
        s->variance.v[k] = (1 - alpha) * (s->variance.v[k] + alpha * diff * diff);
        s->indirect_irradiance.v[k] += alpha * diff;
    }
    s->weight_sum = 1 + (1 - alpha) * s->weight_sum;
}

bool zsr_gather(zsr_grid *g, double alpha, zsr_occluded blocked, void *ctx)
{
    if (!zsrf_valid(g) || !(alpha > 0 && alpha <= 1) ||
        (ctx && !zsrf_external(g, ctx, 1)))
        return false;
    for (uint32_t i = 0; i < g->capacity; ++i) {
        zsr_surfel *s = &g->slots[i];
        if (s->active)
            update(s, irradiance(g, s->disk, blocked, ctx), alpha);
    }
    return true;
}
