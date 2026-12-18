/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zspr_internal.h"
#include <math.h>

static struct zhdl_vec3 zspr_turbulence(struct zhdl_vec3 pos, float t, float amp)
{
    float px = pos.x * 0.27f + t * 1.15f;
    float py = pos.y * 0.31f - t * 0.85f;
    float pz = pos.z * 0.23f + t * 0.95f;
    return (struct zhdl_vec3){
        (sinf(py + pz) + 0.5f * cosf(px * 1.7f - py)) * amp,
        (cosf(px - pz) * 0.55f) * amp,
        (sinf(px + py) - 0.5f * cosf(pz * 1.5f + px)) * amp
    };
}

static float zspr_wrap_axis(float coord, float center, float half_ext)
{
    float span = 2.0f * half_ext;
    float rel = coord - (center - half_ext);
    rel = fmodf(rel, span);
    if (rel < 0.0f) rel += span;
    return (center - half_ext) + rel;
}

static void zspr_step_ambient(struct zspr_particle *p,
                              const struct zspr_env_cfg *env,
                              float t,
                              float dt_s)
{
    struct zhdl_vec3 turb = zspr_turbulence(p->pos, t, env->turbulence_strength * 0.35f);
    float fall = 1.25f + 0.65f * zspr_clampf(env->snowfall_intensity, 0.2f, 4.0f);
    struct zhdl_vec3 target = {
        env->wind_m_s.x + turb.x,
        -fall + env->wind_m_s.y + turb.y * 0.3f,
        env->wind_m_s.z + turb.z
    };
    float blend = zspr_clampf(p->drag * dt_s, 0.0f, 1.0f);
    p->vel.x += (target.x - p->vel.x) * blend;
    p->vel.y += (target.y - p->vel.y) * blend;
    p->vel.z += (target.z - p->vel.z) * blend;

    p->pos.x = zspr_wrap_axis(p->pos.x + p->vel.x * dt_s,
                              env->camera_pos.x, env->ambient_half_extent.x);
    p->pos.y = zspr_wrap_axis(p->pos.y + p->vel.y * dt_s,
                              env->camera_pos.y, env->ambient_half_extent.y);
    p->pos.z = zspr_wrap_axis(p->pos.z + p->vel.z * dt_s,
                              env->camera_pos.z, env->ambient_half_extent.z);
    p->age_s = fmodf(p->age_s + dt_s, p->life_s);
}

static void zspr_step_dynamic(struct zspr_particle *p,
                              const struct zspr_env_cfg *env,
                              float t,
                              float dt_s)
{
    p->age_s += dt_s;
    if (p->age_s >= p->life_s) {
        p->kind = ZSPR_KIND_NONE;
        return;
    }
    float turb_scale = (p->kind == ZSPR_KIND_WAKE) ? 1.15f : 0.55f;
    struct zhdl_vec3 turb = zspr_turbulence(p->pos, t, env->turbulence_strength * turb_scale);
    float grav_scale = (p->kind == ZSPR_KIND_WHEEL_SPRAY) ? 1.05f :
                       (p->kind == ZSPR_KIND_BLADE_PLUME) ? 0.65f : 0.18f;

    float k = zspr_clampf(p->drag * dt_s, 0.0f, 1.0f);
    p->vel.x += (env->wind_m_s.x + turb.x - p->vel.x) * k;
    p->vel.z += (env->wind_m_s.z + turb.z - p->vel.z) * k;
    p->vel.y += (turb.y * 0.4f - env->gravity_m_s2 * grav_scale) * dt_s;

    p->pos.x += p->vel.x * dt_s;
    p->pos.y += p->vel.y * dt_s;
    p->pos.z += p->vel.z * dt_s;

    /* Expand powder & wake clouds gently as they advect. */
    if (p->kind == ZSPR_KIND_WAKE || p->kind == ZSPR_KIND_BLADE_PLUME) {
        p->size += 0.22f * dt_s;
    }

    if (p->pos.y < env->ground_y) {
        p->pos.y = env->ground_y;
        p->vel.y = fabsf(p->vel.y) * 0.15f;
        p->vel.x *= 0.6f;
        p->vel.z *= 0.6f;
        if (p->kind == ZSPR_KIND_WHEEL_SPRAY) {
            p->age_s += dt_s * 3.0f;
        }
    }
}

void zspr_sim_particles(struct zspr_system *sys,
                        const struct zspr_env_cfg *env,
                        float dt_s)
{
    for (uint32_t i = 0; i < sys->capacity; ++i) {
        struct zspr_particle *p = &sys->particles[i];
        if (p->kind == ZSPR_KIND_NONE) continue;
        if (p->kind == ZSPR_KIND_AMBIENT_SNOW) {
            zspr_step_ambient(p, env, sys->sim_time_s, dt_s);
        } else {
            zspr_step_dynamic(p, env, sys->sim_time_s, dt_s);
        }
    }
}
