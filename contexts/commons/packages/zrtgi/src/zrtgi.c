/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { HISTORY_DRAWS = 24, NEIGHBOR_DRAWS = 8 };

typedef struct {
    const zrtgi_bvh *bvh;
    const zrtgi_light *light;
    zrtgi_vec3 light_normal;
    float light_area;
    uint64_t rays;
} tracer;

static float random_float(uint64_t *state)
{
    /* SplitMix64 stream, with exactly 24 output bits for a binary32 uniform. */
    uint64_t x = (*state += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (float)((x ^ (x >> 31)) >> 40) * 0x1p-24f;
}

static zrtgi_vec3 hemisphere(zrtgi_vec3 n, uint64_t *rng)
{
    float r = sqrtf(random_float(rng));
    float phi = 2 * ZRTGI_PI * random_float(rng);
    zrtgi_vec3 axis = fabsf(n.v[2]) < 0.9f ? zr_vec(0, 0, 1) : zr_vec(1, 0, 0);
    zrtgi_vec3 t = zr_unit(zr_cross(axis, n));
    zrtgi_vec3 b = zr_cross(n, t);
    return zr_add(zr_add(zr_scale(t, r*cosf(phi)), zr_scale(b, r*sinf(phi))),
                  zr_scale(n, sqrtf(fmaxf(0, 1 - r*r))));
}

static float position_bias(zrtgi_vec3 p)
{
    float magnitude = fmaxf(fabsf(p.v[0]), fmaxf(fabsf(p.v[1]), fabsf(p.v[2])));
    return fmaxf(ZRTGI_EPS, 4 * FLT_EPSILON * magnitude);
}

static zrtgi_vec3 offset(zrtgi_vec3 p, zrtgi_vec3 n)
{
    return zr_add(p, zr_scale(n, position_bias(p)));
}

static zrtgi_trace_result segment(tracer *t, zrtgi_vec3 from, zrtgi_vec3 to)
{
    zrtgi_vec3 delta = zr_sub(to, from);
    float distance = sqrtf(zr_dot(delta, delta));
    /* Exclude endpoint geometry even when the hit position or t rounds upward. */
    float end = distance - position_bias(to) - 4 * FLT_EPSILON * distance;
    if (end <= ZRTGI_EPS) return ZRTGI_HIT;
    zrtgi_ray ray = {from, zr_scale(delta, 1 / distance), ZRTGI_EPS, end};
    ++t->rays;
    return zr_any(t->bvh, &ray);
}

static bool light_sample(tracer *t, const zrtgi_triangle *tri,
                          zrtgi_sample *s, uint64_t *rng)
{
    float u = random_float(rng);
    float v = random_float(rng);
    zrtgi_vec3 on_light = zr_add(t->light->corner,
        zr_add(zr_scale(t->light->edge_u, u), zr_scale(t->light->edge_v, v)));
    zrtgi_vec3 d = zr_sub(on_light, s->position);
    float distance2 = zr_dot(d, d);
    if (distance2 <= ZRTGI_EPS * ZRTGI_EPS) return true;
    d = zr_scale(d, 1 / sqrtf(distance2));
    float cosine = zr_dot(d, s->normal), incident = -zr_dot(d, t->light_normal);
    if (cosine <= 0 || incident <= 0) return true;
    zrtgi_trace_result shadow = segment(t, offset(s->position, s->normal), on_light);
    if (shadow == ZRTGI_INVALID) return false;
    if (shadow == ZRTGI_MISS) {
        double g = (double)t->light_area * cosine * incident / (ZRTGI_PI * (double)distance2);
        zrtgi_vec3 energy = zr_mul(tri->albedo, t->light->radiance);
        for (unsigned c = 0; c < 3; ++c)
            s->radiance.v[c] = (float)fmin(ZRTGI_LIMIT, energy.v[c] * g);
    }
    return true;
}

static bool fresh(tracer *t, const zrtgi_surface *s, uint64_t *rng, zrtgi_sample *sample)
{
    if (s->depth == 0) return true;
    zrtgi_ray ray = {offset(s->position, s->normal), hemisphere(s->normal, rng),
                     ZRTGI_EPS, FLT_MAX};
    zrtgi_hit hit;
    ++t->rays;
    zrtgi_trace_result result = zr_closest(t->bvh, &ray, &hit);
    if (result != ZRTGI_HIT) return result == ZRTGI_MISS;
    const zrtgi_triangle *tri = &t->bvh->triangles[hit.triangle];
    sample->position = zr_add(ray.origin, zr_scale(ray.direction, hit.t));
    sample->normal = zr_unit(zr_cross(zr_sub(tri->b, tri->a), zr_sub(tri->c, tri->a)));
    if (zr_dot(ray.direction, sample->normal) > 0) sample->normal = zr_scale(sample->normal, -1);
    return light_sample(t, tri, sample, rng);
}

static bool merge(tracer *t, const zrtgi_surface *to, const zrtgi_surface *from,
                  const zrtgi_reservoir *source, zrtgi_reservoir *dest,
                  uint32_t limit, uint64_t *rng)
{
    uint32_t count = source->count < limit ? source->count : limit;
    if (!count) return true;
    double w = zrtgi_reservoir_weight(source);
    if (w == 0) return zrtgi_reservoir_update(dest, NULL, 0, 0, count, 0);
    const zrtgi_sample *s = &source->sample;
    float target = zr_luma(s->radiance);
    float jacobian = zr_jacobian(s, from->position, to->position);
    float cos_from = zr_dot(from->normal, zr_unit(zr_sub(s->position, from->position)));
    float cos_to = zr_dot(to->normal, zr_unit(zr_sub(s->position, to->position)));
    if (target <= 0 || jacobian == 0 || cos_from <= 0.001f || cos_to <= 0.001f)
        return zrtgi_reservoir_update(dest, NULL, 0, 0, count, 0);
    zrtgi_trace_result shadow = segment(t, offset(to->position, to->normal), s->position);
    if (shadow == ZRTGI_INVALID) return false;
    if (shadow == ZRTGI_HIT) return zrtgi_reservoir_update(dest, NULL, 0, 0, count, 0);
    /* The solid-angle shift also changes the cosine proposal density. */
    double ratio = fmin(8, fmax(0.125, (double)jacobian * cos_to / cos_from));
    return zrtgi_reservoir_update(dest, s, target, target * w * count * ratio,
                                  count, random_float(rng));
}

static uint64_t pixel_seed(uint64_t seed, size_t pixel)
{
    return seed ^ (UINT64_C(0xd1342543de82ef95) * ((uint64_t)pixel + 1));
}

static bool temporal(tracer *t, const zrtgi_frame *f, const zrtgi_buffers *b, size_t i)
{
    uint64_t rng = pixel_seed(f->seed, i);
    const zrtgi_surface *surface = &f->surfaces[i];
    b->history[i] = (zrtgi_reservoir){0};
    b->raw[i] = zr_vec(0, 0, 0);
    if (surface->depth == 0) return true;
    zrtgi_sample sample = {0};
    if (!fresh(t, surface, &rng, &sample)) return false;
    b->raw[i] = zr_mul(surface->albedo, sample.radiance);
    /* Incoming radiance keeps target support independent of receiver albedo. */
    float target = zr_luma(sample.radiance);
    if (!zrtgi_reservoir_update(&b->history[i], &sample, target, target, 1, 0)) return false;
    size_t previous;
    if (!f->previous_history ||
        !zrtgi_reproject(f->surfaces, f->previous_surfaces, f->width, f->height, i, &previous))
        return true;
    return merge(t, surface, &f->previous_surfaces[previous], &f->previous_history[previous],
                 &b->history[i], HISTORY_DRAWS, &rng);
}

static size_t nearest(const zrtgi_frame *f, size_t i, size_t neighbors[4])
{
    size_t x = i % f->width, y = i / f->width, n = 0;
    if (x) neighbors[n++] = i - 1;
    if (x + 1 < f->width) neighbors[n++] = i + 1;
    if (y) neighbors[n++] = i - f->width;
    if (y + 1 < f->height) neighbors[n++] = i + f->width;
    return n;
}

static zrtgi_vec3 estimate(const zrtgi_reservoir *r, zrtgi_vec3 albedo)
{
    double w = zrtgi_reservoir_weight(r);
    zrtgi_vec3 rgb = zr_mul(r->sample.radiance, albedo);
    for (unsigned c = 0; c < 3; ++c)
        rgb.v[c] = (float)fmin(ZRTGI_LIMIT, rgb.v[c] * w);
    return rgb;
}

static bool spatial(tracer *t, const zrtgi_frame *f, const zrtgi_buffers *b, size_t i)
{
    uint64_t rng = pixel_seed(f->seed ^ UINT64_C(0xaa66472cb91d2077), i);
    const zrtgi_surface *surface = &f->surfaces[i];
    zrtgi_reservoir r = b->history[i];
    size_t neighbors[4];
    size_t n = nearest(f, i, neighbors);
    for (size_t k = 0; k < n; ++k) {
        size_t j = neighbors[k];
        if (!zrtgi_compatible(surface, &f->surfaces[j])) continue;
        if (!merge(t, surface, &f->surfaces[j], &b->history[j], &r, NEIGHBOR_DRAWS, &rng))
            return false;
    }
    b->spatial[i] = r;
    b->ping[i] = estimate(&r, surface->albedo);
    float delta = zr_luma(b->raw[i]) - zr_luma(b->ping[i]);
    /* Estimate local sample noise before filtering, retaining the same guide across scales. */
    b->variance[i] = delta * delta;
    return true;
}

static bool frame_layout(const zrtgi_frame *f, const zrtgi_buffers *b, size_t *pixels)
{
    if (!f || !b || !f->surfaces || !zr_size(f->width, f->height, pixels) ||
        b->capacity < *pixels || f->passes > ZRTGI_MAX_PASSES) return false;
    if (!b->history || !b->spatial || !b->raw || !b->ping || !b->pong || !b->variance)
        return false;
    return !!f->previous_surfaces == !!f->previous_history;
}

static bool distinct_outputs(const zrtgi_frame *f, const zrtgi_buffers *b)
{
    return b->history != b->spatial && b->history != f->previous_history &&
           b->spatial != f->previous_history && b->raw != b->ping &&
           b->raw != b->pong && b->ping != b->pong;
}

static bool prepare(tracer *t, const zrtgi_bvh *bvh, const zrtgi_light *light)
{
    if (!zr_tree(bvh) || !light || !zr_vector(light->corner) || !zr_vector(light->edge_u) ||
        !zr_vector(light->edge_v) || !zr_color(light->radiance, ZRTGI_LIMIT)) return false;
    zrtgi_vec3 cross = zr_cross(light->edge_u, light->edge_v);
    float area = hypotf(hypotf(cross.v[0], cross.v[1]), cross.v[2]);
    if (!(area > 0) || !isfinite(area)) return false;
    *t = (tracer){bvh, light, zr_unit(cross), area, 0};
    return true;
}

static bool validate_inputs(const zrtgi_frame *f, size_t pixels)
{
    for (size_t i = 0; i < pixels; ++i) {
        if (!zr_surface(&f->surfaces[i])) return false;
        if (f->previous_history && (!zr_surface(&f->previous_surfaces[i]) ||
            !zr_reservoir_valid(&f->previous_history[i]))) return false;
    }
    return true;
}

bool zrtgi_trace_frame(const zrtgi_bvh *bvh, const zrtgi_light *light,
                       const zrtgi_frame *frame, const zrtgi_buffers *buffers,
                       uint64_t *rays)
{
    if (rays) *rays = 0;
    tracer t;
    size_t pixels;
    if (!prepare(&t, bvh, light) || !frame_layout(frame, buffers, &pixels) ||
        !distinct_outputs(frame, buffers) ||
        !validate_inputs(frame, pixels)) return false;
    for (size_t i = 0; i < pixels; ++i)
        if (!temporal(&t, frame, buffers, i)) return false;
    for (size_t i = 0; i < pixels; ++i)
        if (!spatial(&t, frame, buffers, i)) return false;
    if (!zrtgi_denoise(frame->surfaces, buffers->variance, frame->width, frame->height,
                       buffers->ping, buffers->pong, buffers->capacity, frame->passes))
        return false;
    if (rays) *rays = t.rays;
    return true;
}
