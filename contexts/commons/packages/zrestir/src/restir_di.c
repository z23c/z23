// SPDX-License-Identifier: Apache-2.0
#include "zrestir/zrestir.h"
#include <math.h>

static bool equal(zrs_vec a, zrs_vec b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

double zrs_di_shade(const zrs_reservoir *r, zrs_visibility *cache,
                    uint64_t epoch, zrs_trace trace, void *context)
{
    if (!r->W)
        return 0;
    if (!trace)
        return r->W * r->target;
    zrs_vec a = r->y.visible_pos, b = r->y.sample_pos;
    if (!cache->known || epoch != cache->epoch ||
        !equal(a, cache->from) || !equal(b, cache->to))
        *cache = (zrs_visibility){epoch, a, b, true, trace(context, a, b)};
    return cache->visible ? r->W * r->target : 0;
}

double zrs_di_target(zrs_surface s, zrs_light light)
{
    double d2;
    double response = zrs_response(s, light.pos, &d2);
    double t = response > 0 ? light.emission * response / d2 : 0;
    return t > 0 && isfinite(t) ? t : 0;
}

static zrs_sample sample_at(zrs_surface s, zrs_light l, uint32_t id)
{
    return (zrs_sample){.id = id, .visible_pos = s.pos,
                        .sample_pos = l.pos, .radiance = l.emission};
}

static bool valid(zrs_scene scene)
{
    return scene.lights && scene.count && scene.count <= ZRS_MAX_LIGHTS;
}

zrs_reservoir zrs_di_initial(zrs_surface s, zrs_scene scene, uint32_t k, uint64_t *rng)
{
    zrs_reservoir r = {};
    if (!valid(scene))
        return r;
    for (uint32_t i = 0; i < k; ++i) {
        uint32_t id = (uint32_t)(zrs_random(rng) * scene.count);
        zrs_light l = scene.lights[id];
        double t = zrs_di_target(s, l);
        zrs_reservoir_update(&r, sample_at(s, l, id), t * scene.count, zrs_random(rng));
    }
    if (r.w_sum)
        zrs_finish(&r, zrs_di_target(s, scene.lights[r.y.id]));
    return r;
}

static const zrs_pixel *lookup(zrs_frame f, double x, double y)
{
    x = floor(x + 0.5);
    y = floor(y + 0.5);
    if (!f.pixels || !(x >= 0 && y >= 0 && x < f.width && y < f.height))
        return nullptr;
    return f.pixels + (uint64_t)y * f.width + (uint32_t)x;
}

static void reuse(zrs_pixel *p, zrs_scene scene, zrs_frame f,
                  double x, double y, uint64_t *rng)
{
    const zrs_pixel *q = lookup(f, x, y);
    if (!q || !valid(scene) || !valid(f.scene) || !zrs_similar(p->surface, q->surface))
        return;
    uint32_t a = p->res.y.id, b = q->res.y.id;
    double cross = a < f.scene.count ? zrs_di_target(q->surface, f.scene.lights[a]) : 0;
    zrs_sample shifted = {};
    double target = 0;
    if (b < scene.count) {
        zrs_light l = scene.lights[b];
        shifted = sample_at(p->surface, l, b);
        target = zrs_di_target(p->surface, l);
    }
    zrs_pair(&p->res, &q->res, shifted, cross, 1, target, 1, zrs_random(rng));
}

void zrs_di_temporal(zrs_pixel *p, zrs_scene scene, zrs_frame previous,
                     double previous_x, double previous_y, uint64_t *rng)
{
    reuse(p, scene, previous, previous_x, previous_y, rng);
}

void zrs_di_spatial(zrs_pixel *p, zrs_frame input, int x, int y, int radius, uint64_t *rng)
{
    if (radius <= 0)
        return;
    for (int i = 0; i < ZRS_TAPS; ++i) {
        double dx, dy;
        do {
            dx = round((2.0 * radius + 1) * (zrs_random(rng) - 0.5));
            dy = round((2.0 * radius + 1) * (zrs_random(rng) - 0.5));
        } while (dx * dx + dy * dy > (double)radius * radius || (!dx && !dy));
        reuse(p, input.scene, input, x + dx, y + dy, rng);
    }
}
