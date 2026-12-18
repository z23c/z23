/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsdf_private.h"

typedef struct { unsigned axis, u, v; float sign; } card_frame;

size_t zsdf_card_count(uint32_t side, size_t objects)
{
    if (!side || side > ZSDF_MAX_SIDE) return 0;
    size_t stride = zsdf_volume(side, side, 6);
    if (!stride || objects > SIZE_MAX / sizeof(zsdf_texel) / stride) return 0;
    return objects * stride;
}

static card_frame frame_for(unsigned face)
{
    unsigned axis = face / 2u;
    return (card_frame){axis, (axis + 1u) % 3u, (axis + 2u) % 3u,
                        face % 2u ? -1.0f : 1.0f};
}

static zsdf_vec3 frame_vector(card_frame f, float axis, float u, float v)
{
    float p[3];
    p[f.axis] = axis;
    p[f.u] = u;
    p[f.v] = v;
    return zsdf_v(p[0], p[1], p[2]);
}

static zsdf_vec3 bounded_albedo(zsdf_vec3 p)
{
    return zsdf_v(zsdf_clamp(p.x, 0, 1), zsdf_clamp(p.y, 0, 1),
                  zsdf_clamp(p.z, 0, 1));
}

static zsdf_texel capture_texel(const zsdf_scene *one, card_frame f, zsdf_vec3 half,
                                float u, float v, float epsilon)
{
    const zsdf_object *o = one->objects;
    float depth = zsdf_component(half, f.axis);
    float pad = 4 * epsilon;
    zsdf_vec3 start = frame_vector(f, f.sign * (depth + pad),
                                   u * zsdf_component(half, f.u),
                                   v * zsdf_component(half, f.v));
    zsdf_vec3 direction = frame_vector(f, -f.sign, 0, 0);
    zsdf_trace_opts opts = {2 * (depth + pad), epsilon, 512};
    zsdf_hit hit = zsdf_trace_ray(one, zsdf_add(o->center, start), direction, opts);
    if (hit.status != ZSDF_HIT) return (zsdf_texel){0};
    zsdf_vec3 emissive = zsdf_nonnegative(o->material.emissive);
    return (zsdf_texel){.position = hit.position, .normal = hit.normal,
                       .albedo = bounded_albedo(o->material.albedo),
                       .emissive = emissive, .radiance = emissive, .valid = true};
}

bool zsdf_capture_cards(zsdf_card_atlas *a, const zsdf_scene *scene, size_t id,
                        float epsilon)
{
    if (!zsdf_scene_valid(scene) || id >= scene->count ||
        !zsdf_atlas_valid(a, scene->count) || !isfinite(epsilon) || epsilon <= 0)
        return false;
    const zsdf_object *o = &scene->objects[id];
    if (!zsdf_object_valid(o) || !zsdf_finite(o->material.albedo) ||
        !zsdf_finite(o->material.emissive)) return false;
    const zsdf_scene one = {o, 1, nullptr};
    zsdf_vec3 half = zsdf_object_half(o);
    size_t area = (size_t)a->side * a->side;
    for (unsigned f = 0; f < 6; ++f)
        for (uint32_t y = 0; y < a->side; ++y)
            for (uint32_t x = 0; x < a->side; ++x) {
                float u = 2 * ((float)x + 0.5f) / (float)a->side - 1;
                float v = 2 * ((float)y + 0.5f) / (float)a->side - 1;
                size_t index = (id * 6 + f) * area + (size_t)y * a->side + x;
                a->texels[index] = capture_texel(&one, frame_for(f), half, u, v, epsilon);
            }
    return true;
}

static zsdf_vec3 irradiance(const zsdf_scene *scene, const zsdf_texel *texel,
                            const zsdf_light *light, zsdf_trace_opts opts)
{
    zsdf_vec3 start = zsdf_add(texel->position, zsdf_scale(texel->normal, 4 * opts.epsilon));
    zsdf_vec3 delta = zsdf_sub(light->position, start);
    float distance = zsdf_length(delta);
    if (!isfinite(distance) || distance <= opts.epsilon) return (zsdf_vec3){0};
    zsdf_vec3 dir = zsdf_scale(delta, 1 / distance);
    float cosine = zsdf_dot(texel->normal, dir);
    if (cosine <= 0) return (zsdf_vec3){0};
    opts.distance = distance - opts.epsilon;
    if (zsdf_trace_ray(scene, start, dir, opts).status != ZSDF_MISS)
        return (zsdf_vec3){0};
    return zsdf_scale(zsdf_nonnegative(light->intensity), cosine / (distance * distance));
}

bool zsdf_inject_direct(zsdf_card_atlas *a, const zsdf_scene *scene,
                        const zsdf_light *lights, size_t count, zsdf_trace_opts opts)
{
    if (!zsdf_scene_valid(scene) || !zsdf_atlas_valid(a, scene->count) ||
        !zsdf_trace_valid(opts) || (count && !lights)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!zsdf_finite(lights[i].position) || !zsdf_finite(lights[i].intensity))
            return false;
    size_t n = zsdf_card_count(a->side, scene->count);
    for (size_t i = 0; i < n; ++i) {
        zsdf_texel *t = &a->texels[i];
        if (!t->valid) continue;
        t->direct = (zsdf_vec3){0};
        for (size_t j = 0; j < count; ++j)
            t->direct = zsdf_add(t->direct, irradiance(scene, t, &lights[j], opts));
        t->radiance = zsdf_add(t->emissive, zsdf_scale(zsdf_mul(t->albedo, t->direct),
                                                       1 / ZSDF_PI));
    }
    return true;
}

typedef struct { zsdf_vec3 sum; float weight; } card_mix;

static void mix_texel(card_mix *mix, const zsdf_texel *t, const zsdf_hit *hit,
                      float width, float weight)
{
    if (!t->valid || weight <= 0) return;
    float alignment = zsdf_dot(t->normal, hit->normal);
    if (alignment < 0.5f) return;
    float plane_error = zsdf_dot(t->normal, zsdf_sub(hit->position, t->position));
    if (fabsf(plane_error) > width) return;
    weight *= alignment;
    mix->sum = zsdf_add(mix->sum, zsdf_scale(t->radiance, weight));
    mix->weight += weight;
}

static void mix_face(card_mix *mix, const zsdf_card_atlas *a, const zsdf_hit *hit,
                     const zsdf_object *o, unsigned face, float weight)
{
    card_frame f = frame_for(face);
    zsdf_vec3 local = zsdf_sub(hit->position, o->center);
    zsdf_vec3 h = zsdf_object_half(o);
    float hu = zsdf_component(h, f.u), hv = zsdf_component(h, f.v);
    float side = (float)a->side;
    float u = (zsdf_component(local, f.u) / hu + 1) * 0.5f * side - 0.5f;
    float v = (zsdf_component(local, f.v) / hv + 1) * 0.5f * side - 0.5f;
    u = zsdf_clamp(u, 0, side - 1);
    v = zsdf_clamp(v, 0, side - 1);
    uint32_t x0 = (uint32_t)u, y0 = (uint32_t)v;
    uint32_t x1 = (uint32_t)fminf((float)x0 + 1, side - 1);
    uint32_t y1 = (uint32_t)fminf((float)y0 + 1, side - 1);
    float fu = u - (float)x0, fv = v - (float)y0;
    float width = 2 * fmaxf(hu, hv) / side;
    size_t offset = (hit->obj_id * 6 + face) * a->side * a->side;
    const zsdf_texel *t = &a->texels[offset];
    mix_texel(mix, &t[(size_t)y0 * a->side + x0], hit, width, weight * (1 - fu) * (1 - fv));
    mix_texel(mix, &t[(size_t)y0 * a->side + x1], hit, width, weight * fu * (1 - fv));
    mix_texel(mix, &t[(size_t)y1 * a->side + x0], hit, width, weight * (1 - fu) * fv);
    mix_texel(mix, &t[(size_t)y1 * a->side + x1], hit, width, weight * fu * fv);
}

bool zsdf_sample_card(const zsdf_card_atlas *a, const zsdf_scene *scene,
                      const zsdf_hit *hit, zsdf_vec3 *radiance)
{
    if (!hit || !radiance || hit->status != ZSDF_HIT || !zsdf_scene_valid(scene) ||
        hit->obj_id >= scene->count || !zsdf_atlas_valid(a, scene->count) ||
        !zsdf_finite(hit->position) || !zsdf_finite(hit->normal)) return false;
    const zsdf_object *o = &scene->objects[hit->obj_id];
    card_mix mix = {0};
    for (unsigned axis = 0; axis < 3; ++axis) {
        float n = zsdf_component(hit->normal, axis);
        float weight = n * n;
        if (weight > 0) mix_face(&mix, a, hit, o, 2 * axis + (n < 0), weight);
    }
    if (!(mix.weight > 0)) return false;
    *radiance = zsdf_scale(mix.sum, 1 / mix.weight);
    return true;
}
