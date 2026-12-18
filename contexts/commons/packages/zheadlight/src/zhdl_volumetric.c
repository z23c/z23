/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zhdl_internal.h"
#include <math.h>

static const float ZHDL_TAU = 6.28318530717958647692f;
static const float ZHDL_FOUR_PI = 12.56637061435917295385f;

static float zhdl_strobe_pulse(float frac)
{
    /* Municipal double-flash strobe profile per cycle [0, 1). */
    if (frac < 0.08f) return 1.0f;
    if (frac < 0.14f) return 0.08f;
    if (frac < 0.22f) return 0.95f;
    if (frac < 0.28f) return 0.12f;
    return 0.02f;
}

void zhdl_eval_beacon(const struct zhdl_beacon_cfg *cfg,
                      const struct zhdl_pose *pose,
                      struct zhdl_vec3 right,
                      struct zhdl_vec3 up,
                      struct zhdl_vec3 forward,
                      float time_sec,
                      struct zhdl_beacon_state *out)
{
    out->world_pos = zhdl_pose_point(pose, right, up, forward, cfg->local_offset);
    out->range_m = cfg->range_m;
    out->peak_intensity = cfg->intensity_cd * 0.001f;
    out->cos_beam = cosf(zhdl_clampf(cfg->beam_half_angle_rad, 0.1f, 1.55f));

    if (cfg->mode == ZHDL_BEACON_OFF) {
        out->world_dir = forward;
        out->phase_rad = 0.0f;
        out->flash_envelope = 0.0f;
        out->effective_color = (struct zhdl_rgb){0.0f, 0.0f, 0.0f};
        return;
    }

    float rev_per_sec = cfg->rpm / 60.0f;
    float angle = fmodf(time_sec * rev_per_sec * ZHDL_TAU + cfg->phase_offset_rad, ZHDL_TAU);
    if (angle < 0.0f) angle += ZHDL_TAU;
    out->phase_rad = angle;

    float ca = cosf(angle);
    float sa = sinf(angle);
    out->world_dir = zhdl_vnorm(zhdl_vadd(zhdl_vscale(forward, ca), zhdl_vscale(right, sa)));

    float cyc = fmodf(time_sec * cfg->flash_hz + cfg->phase_offset_rad / ZHDL_TAU, 1.0f);
    if (cyc < 0.0f) cyc += 1.0f;

    float env = 1.0f;
    if (cfg->mode == ZHDL_BEACON_STROBE) {
        env = zhdl_strobe_pulse(cyc);
    } else if (cfg->mode == ZHDL_BEACON_ALTERNATING) {
        env = cyc < 0.45f ? 1.0f : 0.05f;
    } else {
        /* Rotator has steady reflector power with slight 2x harmonic shimmer. */
        env = 0.85f + 0.15f * sinf(angle * 2.0f);
    }
    out->flash_envelope = zhdl_clampf(env, 0.0f, 1.0f);
    float scale = out->peak_intensity * out->flash_envelope;
    out->effective_color = (struct zhdl_rgb){
        cfg->color.r * scale, cfg->color.g * scale, cfg->color.b * scale
    };
}

float zhdl_beacon_attenuation(const struct zhdl_beacon_state *beacon,
                              struct zhdl_vec3 world_point)
{
    if (!beacon || beacon->flash_envelope <= 0.0f || beacon->range_m <= 0.0f) {
        return 0.0f;
    }
    struct zhdl_vec3 delta = zhdl_vsub(world_point, beacon->world_pos);
    float dist = zhdl_vlen(delta);
    if (dist <= 1e-5f || dist >= beacon->range_m) return 0.0f;

    float ratio = dist / beacon->range_m;
    float win = zhdl_clampf(1.0f - ratio * ratio, 0.0f, 1.0f);
    float radial = (win * win) / (dist * dist + 0.25f);

    struct zhdl_vec3 dir = zhdl_vscale(delta, 1.0f / dist);
    float align = zhdl_vdot(dir, beacon->world_dir);
    /* Beacon lens radiates both a focused sweeping beam and omni dome spill. */
    float sweep = zhdl_smoothstep(beacon->cos_beam, 1.0f, align);
    return radial * (0.18f + 0.82f * sweep);
}

float zhdl_hg_phase(float cos_theta, float g)
{
    float gc = zhdl_clampf(g, -0.95f, 0.95f);
    float ct = zhdl_clampf(cos_theta, -1.0f, 1.0f);
    float denom = 1.0f + gc * gc - 2.0f * gc * ct;
    if (denom < 1e-5f) denom = 1e-5f;
    return (1.0f - gc * gc) / (ZHDL_FOUR_PI * denom * sqrtf(denom));
}

static struct zhdl_rgb zhdl_vol_step_light(const struct zhdl_rig_state *state,
                                           struct zhdl_vec3 pt,
                                           struct zhdl_vec3 ray_dir)
{
    struct zhdl_rgb accum = {0.0f, 0.0f, 0.0f};
    float g = state->snow.hg_asymmetry_g;

    for (int i = 0; i < ZHDL_HEADLIGHT_COUNT; ++i) {
        const struct zhdl_headlight_state *hl = &state->headlights[i];
        float att = zhdl_headlight_attenuation(hl, state->beam_mode, pt);
        if (att <= 0.0f) continue;
        struct zhdl_vec3 ldir = zhdl_vnorm(zhdl_vsub(pt, hl->world_pos));
        float phase = zhdl_hg_phase(-zhdl_vdot(ldir, ray_dir), g);
        float w = att * phase;
        accum.r += hl->effective_color.r * w;
        accum.g += hl->effective_color.g * w;
        accum.b += hl->effective_color.b * w;
    }
    for (int i = 0; i < ZHDL_BEACON_COUNT; ++i) {
        const struct zhdl_beacon_state *bc = &state->beacons[i];
        float att = zhdl_beacon_attenuation(bc, pt);
        if (att <= 0.0f) continue;
        struct zhdl_vec3 ldir = zhdl_vnorm(zhdl_vsub(pt, bc->world_pos));
        float phase = zhdl_hg_phase(-zhdl_vdot(ldir, ray_dir), g * 0.5f);
        float w = att * phase;
        accum.r += bc->effective_color.r * w;
        accum.g += bc->effective_color.g * w;
        accum.b += bc->effective_color.b * w;
    }
    return accum;
}

static bool zhdl_ray_valid(struct zhdl_vec3 origin,
                           struct zhdl_vec3 dir,
                           float t_near,
                           float t_far)
{
    const float vals[8] = {
        origin.x, origin.y, origin.z,
        dir.x, dir.y, dir.z,
        t_near, t_far
    };
    for (size_t i = 0; i < 8; ++i) {
        if (!isfinite(vals[i])) return false;
    }
    return t_near >= 0.0f && t_far > t_near;
}

enum zcontract_err zhdl_march_volumetric_snow(const struct zhdl_rig_state *state,
                                              struct zhdl_vec3 ray_origin,
                                              struct zhdl_vec3 ray_dir,
                                              float t_near,
                                              float t_far,
                                              uint32_t steps,
                                              struct zhdl_volumetric_sample *out)
{
    if (!state || !out || steps == 0 || steps > 512 ||
        !zhdl_ray_valid(ray_origin, ray_dir, t_near, t_far)) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zhdl_vec3 rdir = zhdl_vnorm(ray_dir);
    float rate = zhdl_clampf(state->snow.snowfall_rate, 0.0f, 8.0f);
    float sigma_s = zhdl_clampf(state->snow.scattering_coeff, 0.0f, 2.0f) * rate;
    float sigma_t = sigma_s + zhdl_clampf(state->snow.absorption_coeff, 0.0f, 2.0f) * rate;
    float dt = (t_far - t_near) / (float)steps;

    struct zhdl_rgb inscatter = {0.0f, 0.0f, 0.0f};
    float trans = 1.0f;
    float step_tr = expf(-sigma_t * dt);

    for (uint32_t s = 0; s < steps; ++s) {
        float t = t_near + ((float)s + 0.5f) * dt;
        struct zhdl_vec3 pt = zhdl_vadd(ray_origin, zhdl_vscale(rdir, t));
        struct zhdl_rgb l_in = zhdl_vol_step_light(state, pt, rdir);
        float factor = trans * sigma_s * dt;
        inscatter.r += l_in.r * factor;
        inscatter.g += l_in.g * factor;
        inscatter.b += l_in.b * factor;
        trans *= step_tr;
    }

    out->inscatter = inscatter;
    out->transmittance = trans;
    return ZCONTRACT_OK;
}
