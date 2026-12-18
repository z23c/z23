/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zspr_internal.h"
#include <math.h>
#include <string.h>

static_assert(sizeof(struct zspr_gpu_instance) == 48,
              "zspr_gpu_instance must be 48 bytes (3 vec4s) for SSBO/VBO upload");

static float zspr_dist_sq(struct zhdl_vec3 a, struct zhdl_vec3 b)
{
    float dx = a.x - b.x;
    float dy = a.y - b.y;
    float dz = a.z - b.z;
    return dx * dx + dy * dy + dz * dz;
}

static struct zhdl_rgb zspr_eval_streetlights(const struct zspr_light_env *lights,
                                              struct zhdl_vec3 pos)
{
    struct zhdl_rgb sum = {0.0f, 0.0f, 0.0f};
    if (!lights->streetlights || lights->streetlight_count == 0) return sum;
    uint32_t n = lights->streetlight_count;
    if (n > ZSPR_MAX_STREETLIGHTS) n = ZSPR_MAX_STREETLIGHTS;

    for (uint32_t i = 0; i < n; ++i) {
        const struct zspr_streetlight *sl = &lights->streetlights[i];
        if (sl->range_m <= 0.0f || sl->intensity <= 0.0f) continue;
        float d2 = zspr_dist_sq(pos, sl->pos);
        float r2 = sl->range_m * sl->range_m;
        if (d2 >= r2) continue;
        float win = 1.0f - (d2 / r2);
        float att = (sl->intensity * win * win) / (d2 + 1.5f);
        /* Streetlights illuminate primarily below luminaire height. */
        if (pos.y > sl->pos.y + 0.5f) att *= 0.25f;
        sum.r += sl->color.r * att;
        sum.g += sl->color.g * att;
        sum.b += sl->color.b * att;
    }
    return sum;
}

struct zhdl_rgb zspr_illuminate_point(const struct zspr_light_env *lights,
                                      struct zhdl_vec3 world_pos,
                                      enum zspr_kind kind)
{
    struct zhdl_rgb out = {0.08f, 0.10f, 0.14f};
    if (!lights) return out;
    out = lights->ambient_sky;

    if (lights->vehicle_rig) {
        struct zhdl_rgb rig_rgb = zhdl_eval_point_lighting(lights->vehicle_rig, world_pos);
        /* Forward-scattering snow crystals catch headlight glow brightly. */
        float scatter_boost = (kind == ZSPR_KIND_WHEEL_SPRAY) ? 0.65f : 1.15f;
        out.r += rig_rgb.r * scatter_boost;
        out.g += rig_rgb.g * scatter_boost;
        out.b += rig_rgb.b * scatter_boost;
    }

    struct zhdl_rgb street = zspr_eval_streetlights(lights, world_pos);
    out.r += street.r;
    out.g += street.g;
    out.b += street.b;

    /* Slush spray is darker gray-brown than clean powder snow. */
    float albedo = (kind == ZSPR_KIND_WHEEL_SPRAY) ? 0.52f : 0.94f;
    out.r = zspr_clampf(out.r * albedo, 0.0f, 16.0f);
    out.g = zspr_clampf(out.g * albedo, 0.0f, 16.0f);
    out.b = zspr_clampf(out.b * albedo, 0.0f, 16.0f);
    return out;
}

static float zspr_particle_alpha(const struct zspr_particle *p,
                                 const struct zspr_light_env *lights)
{
    float age_n = p->life_s > 0.0f ? zspr_clampf(p->age_s / p->life_s, 0.0f, 1.0f) : 0.0f;
    float fade = 1.0f;
    if (p->kind != ZSPR_KIND_AMBIENT_SNOW) {
        float fade_in = zspr_clampf(age_n * 6.0f, 0.0f, 1.0f);
        float fade_out = zspr_clampf((1.0f - age_n) * 2.5f, 0.0f, 1.0f);
        fade = fade_in * fade_out;
    }
    if (lights && lights->max_draw_dist_m > 1.0f) {
        float dist = sqrtf(zspr_dist_sq(p->pos, lights->camera_pos));
        if (dist >= lights->max_draw_dist_m) return 0.0f;
        float far_t = zspr_clampf((lights->max_draw_dist_m - dist) /
                                  (lights->max_draw_dist_m * 0.25f), 0.0f, 1.0f);
        fade *= far_t;
    }
    return zspr_clampf(p->base_alpha * fade, 0.0f, 1.0f);
}

static void zspr_fill_instance(const struct zspr_particle *p,
                               const struct zspr_light_env *lights,
                               float alpha,
                               struct zspr_gpu_instance *inst)
{
    struct zhdl_rgb rgb = zspr_illuminate_point(lights, p->pos, p->kind);
    float age_n = p->life_s > 0.0f ? zspr_clampf(p->age_s / p->life_s, 0.0f, 1.0f) : 0.0f;
    inst->pos[0] = p->pos.x;
    inst->pos[1] = p->pos.y;
    inst->pos[2] = p->pos.z;
    inst->size = p->size;
    inst->vel[0] = p->vel.x;
    inst->vel[1] = p->vel.y;
    inst->vel[2] = p->vel.z;
    inst->age_norm = age_n;
    inst->lit_rgba[0] = rgb.r;
    inst->lit_rgba[1] = rgb.g;
    inst->lit_rgba[2] = rgb.b;
    inst->lit_rgba[3] = alpha;
}

enum zcontract_err zspr_pack_instances(const struct zspr_system *sys,
                                       const struct zspr_light_env *lights,
                                       struct zspr_gpu_instance *out_instances,
                                       uint32_t out_cap,
                                       uint32_t *out_count)
{
    if (!sys || !sys->particles || !out_instances || !out_count) {
        return ZCONTRACT_INVALID_ARG;
    }
    uint32_t count = 0;
    for (uint32_t i = 0; i < sys->capacity; ++i) {
        const struct zspr_particle *p = &sys->particles[i];
        if (p->kind == ZSPR_KIND_NONE) continue;
        float alpha = zspr_particle_alpha(p, lights);
        if (alpha <= 0.002f) continue;
        if (count >= out_cap) {
            *out_count = count;
            return ZCONTRACT_CAPACITY;
        }
        zspr_fill_instance(p, lights, alpha, &out_instances[count]);
        count++;
    }
    *out_count = count;
    return ZCONTRACT_OK;
}

enum zcontract_err zspr_pack_tight_floats(const struct zspr_system *sys,
                                          const struct zspr_light_env *lights,
                                          float *out_floats,
                                          size_t float_cap,
                                          uint32_t *out_instance_count)
{
    if (!sys || !sys->particles || !out_floats || !out_instance_count) {
        return ZCONTRACT_INVALID_ARG;
    }
    uint32_t count = 0;
    for (uint32_t i = 0; i < sys->capacity; ++i) {
        const struct zspr_particle *p = &sys->particles[i];
        if (p->kind == ZSPR_KIND_NONE) continue;
        float alpha = zspr_particle_alpha(p, lights);
        if (alpha <= 0.002f) continue;
        size_t base = (size_t)count * ZSPR_TIGHT_INSTANCE_FLOATS;
        if (base + ZSPR_TIGHT_INSTANCE_FLOATS > float_cap) {
            *out_instance_count = count;
            return ZCONTRACT_CAPACITY;
        }
        struct zspr_gpu_instance inst;
        zspr_fill_instance(p, lights, alpha, &inst);
        out_floats[base + 0] = inst.pos[0];
        out_floats[base + 1] = inst.pos[1];
        out_floats[base + 2] = inst.pos[2];
        out_floats[base + 3] = inst.size;
        out_floats[base + 4] = inst.vel[0];
        out_floats[base + 5] = inst.vel[1];
        out_floats[base + 6] = inst.vel[2];
        out_floats[base + 7] = inst.lit_rgba[0];
        out_floats[base + 8] = inst.lit_rgba[1];
        out_floats[base + 9] = inst.lit_rgba[2];
        out_floats[base + 10] = inst.lit_rgba[3];
        count++;
    }
    *out_instance_count = count;
    return ZCONTRACT_OK;
}

uint64_t zspr_instances_digest(const struct zspr_gpu_instance *instances,
                               uint32_t count)
{
    if (!instances) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    uint8_t hdr[4] = {
        (uint8_t)(count & 0xffu), (uint8_t)((count >> 8) & 0xffu),
        (uint8_t)((count >> 16) & 0xffu), (uint8_t)((count >> 24) & 0xffu)
    };
    (void)zcontract_digest_update(&d, hdr, sizeof(hdr));
    for (uint32_t i = 0; i < count; ++i) {
        float flat[12];
        memcpy(flat, &instances[i], sizeof(flat));
        for (int k = 0; k < 12; ++k) {
            int64_t q = (int64_t)llround((double)flat[k] * 1000.0);
            uint8_t le[8];
            for (int b = 0; b < 8; ++b) le[b] = (uint8_t)((uint64_t)q >> (8 * b));
            (void)zcontract_digest_update(&d, le, sizeof(le));
        }
    }
    return zcontract_digest_finish(&d);
}
