/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsdf_private.h"

static uint32_t hash(uint32_t x)
{
    x ^= x >> 16;
    x *= UINT32_C(0x7feb352d);
    x ^= x >> 15;
    x *= UINT32_C(0x846ca68b);
    return x ^ (x >> 16);
}

static float unit_random(uint32_t x)
{
    return (float)(x >> 8) * 0x1p-24f;
}

static float radical_inverse(uint32_t x)
{
    x = ((x & UINT32_C(0x55555555)) << 1) | ((x >> 1) & UINT32_C(0x55555555));
    x = ((x & UINT32_C(0x33333333)) << 2) | ((x >> 2) & UINT32_C(0x33333333));
    x = ((x & UINT32_C(0x0f0f0f0f)) << 4) | ((x >> 4) & UINT32_C(0x0f0f0f0f));
    x = ((x & UINT32_C(0x00ff00ff)) << 8) | ((x >> 8) & UINT32_C(0x00ff00ff));
    return unit_random((x << 16) | (x >> 16));
}

static zsdf_vec3 incoming(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                          zsdf_hit hit, zsdf_vec3 sky)
{
    if (hit.status == ZSDF_MISS) return sky;
    zsdf_vec3 radiance = {0};
    (void)zsdf_sample_card(atlas, scene, &hit, &radiance);
    return radiance;
}

static zsdf_gi diffuse_gather(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                              zsdf_vec3 origin, zsdf_vec3 n, zsdf_settings s)
{
    zsdf_vec3 tangent = zsdf_unit(zsdf_cross(fabsf(n.z) < 0.9f ? zsdf_v(0, 0, 1) :
                                           zsdf_v(0, 1, 0), n));
    zsdf_vec3 bitangent = zsdf_cross(n, tangent), sum = {0};
    float open = 0, rotation = unit_random(hash(s.seed));
    for (uint32_t i = 0; i < s.rays; ++i) {
        float u = ((float)i + 0.5f) / (float)s.rays;
        float angle = 2 * ZSDF_PI * (radical_inverse(i) + rotation);
        float r = sqrtf(u);
        zsdf_vec3 xy = zsdf_add(zsdf_scale(tangent, r * cosf(angle)),
                                zsdf_scale(bitangent, r * sinf(angle)));
        zsdf_vec3 dir = zsdf_add(xy, zsdf_scale(n, sqrtf(1 - u)));
        zsdf_hit hit = zsdf_trace_ray(scene, origin, dir, s.trace);
        sum = zsdf_add(sum, incoming(scene, atlas, hit, s.sky));
        open += hit.status == ZSDF_MISS ? 1.0f : 0.0f;
    }
    float inv = 1 / (float)s.rays;
    return (zsdf_gi){.diffuse = zsdf_scale(sum, inv), .visibility = open * inv};
}

static zsdf_vec3 glossy_gather(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                               zsdf_vec3 origin, zsdf_vec3 n, zsdf_vec3 view,
                               float roughness, zsdf_settings s)
{
    float nv = zsdf_clamp(zsdf_dot(n, zsdf_unit(view)), 0, 1);
    if (nv == 0) return (zsdf_vec3){0};
    zsdf_vec3 reflection = zsdf_sub(zsdf_scale(n, 2 * nv), zsdf_unit(view));
    float alpha = roughness * roughness;
    /* GGX half-power angle for the microfacet normal, doubled for reflection. */
    float tangent = alpha * sqrtf(sqrtf(2) - 1);
    float slope = fminf(2 * tangent / (1 - tangent * tangent), 0.9f * nv);
    zsdf_hit hit = zsdf_trace_cone(scene, origin, reflection, slope, s.trace);
    float grazing = 1 - nv;
    float fresnel = 0.04f + 0.96f * grazing * grazing * grazing * grazing * grazing;
    return zsdf_scale(incoming(scene, atlas, hit, s.sky), fresnel);
}

static bool settings_valid(zsdf_settings s)
{
    return zsdf_trace_valid(s.trace) && zsdf_finite(s.sky) && s.rays && s.rays <= 4096;
}

static zsdf_vec3 biased(zsdf_vec3 p, zsdf_vec3 n, zsdf_settings s)
{
    return zsdf_add(p, zsdf_scale(n, 4 * s.trace.epsilon));
}

static bool solve(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                  zsdf_vec3 p, zsdf_vec3 normal, zsdf_vec3 view, float roughness,
                  zsdf_settings s, zsdf_gi *gi)
{
    if (!zsdf_scene_valid(scene) || !settings_valid(s) || !zsdf_finite(p) ||
        !zsdf_finite(normal) || !zsdf_finite(view) || !isfinite(roughness))
        return false;
    zsdf_vec3 n = zsdf_unit(normal);
    if (zsdf_dot(n, n) == 0) return false;
    zsdf_vec3 origin = biased(p, n, s);
    *gi = diffuse_gather(scene, atlas, origin, n, s);
    gi->glossy = glossy_gather(scene, atlas, origin, n, view, zsdf_clamp(roughness, 0, 1), s);
    return true;
}

zsdf_gi zsdf_solve_gi(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                     zsdf_vec3 p, zsdf_vec3 normal, zsdf_vec3 view, float roughness,
                     zsdf_settings s)
{
    zsdf_gi gi = {0};
    (void)solve(scene, atlas, p, normal, view, roughness, s, &gi);
    return gi;
}

bool zsdf_bounce_cards(zsdf_card_atlas *atlas, const zsdf_scene *scene,
                       zsdf_vec3 *scratch, size_t count, zsdf_settings s)
{
    if (!zsdf_scene_valid(scene) || !zsdf_atlas_valid(atlas, scene->count) ||
        !scratch || !settings_valid(s)) return false;
    size_t active = zsdf_card_count(atlas->side, scene->count);
    if (count < active) return false;
    for (size_t i = 0; i < active; ++i) {
        const zsdf_texel *t = &atlas->texels[i];
        if (!t->valid) continue;
        zsdf_gi gi = diffuse_gather(scene, atlas, biased(t->position, t->normal, s),
                                    t->normal, s);
        zsdf_vec3 direct = zsdf_scale(t->direct, 1 / ZSDF_PI);
        scratch[i] = zsdf_add(t->emissive, zsdf_mul(t->albedo, zsdf_add(direct, gi.diffuse)));
    }
    for (size_t i = 0; i < active; ++i)
        if (atlas->texels[i].valid) atlas->texels[i].radiance = scratch[i];
    return true;
}

static float temporal_channel(float mean, float *variance, float sample, float keep,
                              float sigma)
{
    float delta = zsdf_clamp(sample - mean, -1e18f, 1e18f);
    if (sigma > 0) {
        float noise = fmaxf(0.01f, 0.05f * fabsf(mean));
        float width = sigma * fmaxf(noise, sqrtf(*variance));
        delta = zsdf_clamp(delta, -width, width);
    }
    float update = (1 - keep) * delta;
    *variance = keep * (*variance + delta * update);
    return mean + update;
}

zsdf_vec3 zsdf_temporal(zsdf_history *h, zsdf_vec3 sample, float keep, float sigma)
{
    if (!h) return sample;
    if (!zsdf_finite(sample)) return h->valid ? h->mean : (zsdf_vec3){0};
    keep = zsdf_clamp(keep, 0, 1);
    if (!h->valid || keep == 0) {
        *h = (zsdf_history){.mean = sample, .valid = true};
        return sample;
    }
    h->mean.x = temporal_channel(h->mean.x, &h->variance.x, sample.x, keep, sigma);
    h->mean.y = temporal_channel(h->mean.y, &h->variance.y, sample.y, keep, sigma);
    h->mean.z = temporal_channel(h->mean.z, &h->variance.z, sample.z, keep, sigma);
    return h->mean;
}

zsdf_gi zsdf_solve_cached(const zsdf_scene *scene, const zsdf_card_atlas *atlas,
                         zsdf_radiance_cache *cache, zsdf_vec3 p, zsdf_vec3 n,
                         zsdf_vec3 view, float roughness, zsdf_settings s)
{
    zsdf_gi gi = {0};
    if (solve(scene, atlas, p, n, view, roughness, s, &gi) &&
        zsdf_radiance_store(cache, p, n, gi.diffuse, s.hysteresis, s.sigma))
        (void)zsdf_radiance_sample(cache, p, n, &gi.diffuse);
    return gi;
}

zsdf_gpu_texel zsdf_pack_texel(zsdf_texel t)
{
    return (zsdf_gpu_texel){
        .position = {t.position.x, t.position.y, t.position.z, t.valid ? 1.0f : 0.0f},
        .normal = {t.normal.x, t.normal.y, t.normal.z},
        .albedo = {t.albedo.x, t.albedo.y, t.albedo.z},
        .emissive = {t.emissive.x, t.emissive.y, t.emissive.z},
        .direct = {t.direct.x, t.direct.y, t.direct.z},
        .radiance = {t.radiance.x, t.radiance.y, t.radiance.z}
    };
}

zsdf_gpu_probe zsdf_pack_probe(zsdf_probe p)
{
    zsdf_vec3 m = p.history.mean, v = p.history.variance;
    return (zsdf_gpu_probe){
        .position = {p.position.x, p.position.y, p.position.z, p.history.valid ? 1.0f : 0.0f},
        .normal = {p.normal.x, p.normal.y, p.normal.z},
        .radiance = {m.x, m.y, m.z},
        .variance = {v.x, v.y, v.z}
    };
}

zsdf_gpu_level zsdf_pack_level(zsdf_vec3 origin, float spacing, uint32_t side,
                              uint32_t offset)
{
    return (zsdf_gpu_level){
        .origin_spacing = {origin.x, origin.y, origin.z, spacing},
        .side_offset = {side, offset}
    };
}
