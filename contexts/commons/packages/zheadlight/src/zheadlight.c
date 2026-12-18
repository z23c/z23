/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zhdl_internal.h"
#include <math.h>
#include <string.h>

static const float ZHDL_PI = 3.14159265358979323846f;

void zhdl_pose_basis(const struct zhdl_pose *pose,
                     struct zhdl_vec3 *out_right,
                     struct zhdl_vec3 *out_up,
                     struct zhdl_vec3 *out_forward)
{
    float cy = cosf(pose->yaw_rad);
    float sy = sinf(pose->yaw_rad);
    float cp = cosf(pose->pitch_rad);
    float sp = sinf(pose->pitch_rad);
    float cr = cosf(pose->roll_rad);
    float sr = sinf(pose->roll_rad);

    /* Right-handed +Y up, -Z forward: R = Ry(yaw) * Rx(pitch) * Rz(roll). */
    struct zhdl_vec3 r = {
        cy * cr + sy * sp * sr,
        cp * sr,
        -sy * cr + cy * sp * sr
    };
    struct zhdl_vec3 u = {
        -cy * sr + sy * sp * cr,
        cp * cr,
        sy * sr + cy * sp * cr
    };
    struct zhdl_vec3 f = {
        -sy * cp,
        sp,
        -cy * cp
    };

    *out_right = zhdl_vnorm(r);
    *out_up = zhdl_vnorm(u);
    *out_forward = zhdl_vnorm(f);
}

struct zhdl_vec3 zhdl_pose_point(const struct zhdl_pose *pose,
                                 struct zhdl_vec3 right,
                                 struct zhdl_vec3 up,
                                 struct zhdl_vec3 forward,
                                 struct zhdl_vec3 local)
{
    /* local.z is standard RH (+Z back, -Z forward), so forward uses -local.z. */
    struct zhdl_vec3 p = pose->position;
    p = zhdl_vadd(p, zhdl_vscale(right, local.x));
    p = zhdl_vadd(p, zhdl_vscale(up, local.y));
    p = zhdl_vadd(p, zhdl_vscale(forward, -local.z));
    return p;
}

static void zhdl_default_lamp(struct zhdl_headlight_cfg *lamp, float x_offset)
{
    lamp->local_offset = (struct zhdl_vec3){x_offset, 1.18f, -3.45f};
    lamp->color = (struct zhdl_rgb){1.0f, 0.94f, 0.84f};
    lamp->intensity_cd = 65000.0f;
    lamp->range_m = 95.0f;
    lamp->inner_half_angle_rad = 0.24f;
    lamp->outer_half_angle_rad = 0.62f;
    lamp->low_cutoff_pitch_rad = -0.022f;
    lamp->curb_kickup_slope = 0.268f; /* ~15 deg ECE/SAE right curb rise */
    lamp->curb_kickup_max_rad = 0.085f;
    lamp->core_radius_m = 0.35f;
    lamp->shadow_near_m = 0.35f;
    lamp->shadow_far_m = 95.0f;
    lamp->shadow_aspect = 1.6f;
}

static void zhdl_default_beacon(struct zhdl_beacon_cfg *b, float x_offset,
                                float phase_offset)
{
    b->local_offset = (struct zhdl_vec3){x_offset, 3.05f, -0.85f};
    b->color = (struct zhdl_rgb){1.0f, 0.56f, 0.04f};
    b->mode = ZHDL_BEACON_ROTATOR;
    b->intensity_cd = 18000.0f;
    b->range_m = 48.0f;
    b->rpm = 120.0f;
    b->flash_hz = 2.0f;
    b->phase_offset_rad = phase_offset;
    b->beam_half_angle_rad = 0.55f;
}

void zhdl_default_rig_cfg(struct zhdl_rig_cfg *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->beam_mode = ZHDL_BEAM_LOW;
    cfg->depth_range = ZHDL_DEPTH_OPENGL_NEG1_1;
    zhdl_default_lamp(&cfg->headlights[ZHDL_HEADLIGHT_LEFT], -0.92f);
    zhdl_default_lamp(&cfg->headlights[ZHDL_HEADLIGHT_RIGHT], 0.92f);
    zhdl_default_beacon(&cfg->beacons[ZHDL_BEACON_LEFT], -0.68f, 0.0f);
    zhdl_default_beacon(&cfg->beacons[ZHDL_BEACON_RIGHT], 0.68f, ZHDL_PI);
    cfg->snow.scattering_coeff = 0.032f;
    cfg->snow.absorption_coeff = 0.004f;
    cfg->snow.hg_asymmetry_g = 0.72f;
    cfg->snow.snowfall_rate = 1.0f;
    cfg->asphalt.wetness = 0.78f;
    cfg->asphalt.snow_cover = 0.22f;
    cfg->asphalt.base_roughness = 0.68f;
    cfg->asphalt.water_ior = 1.333f;
    cfg->asphalt.base_reflectance = 0.04f;
    cfg->asphalt.wet_darken_min = 0.45f;
}

static bool zhdl_finite_pose(const struct zhdl_pose *p)
{
    return isfinite(p->position.x) && isfinite(p->position.y) &&
           isfinite(p->position.z) && isfinite(p->yaw_rad) &&
           isfinite(p->pitch_rad) && isfinite(p->roll_rad);
}

static enum zcontract_err zhdl_eval_headlight(const struct zhdl_headlight_cfg *cfg,
                                              enum zhdl_beam_mode mode,
                                              enum zhdl_depth_range depth_range,
                                              const struct zhdl_pose *pose,
                                              struct zhdl_vec3 right,
                                              struct zhdl_vec3 up,
                                              struct zhdl_vec3 forward,
                                              struct zhdl_headlight_state *out)
{
    float scale = 0.0f;
    float aim_pitch = 0.0f;
    if (mode == ZHDL_BEAM_LOW) {
        scale = 1.0f;
        aim_pitch = -0.045f;
    } else if (mode == ZHDL_BEAM_HIGH) {
        scale = 1.85f;
        aim_pitch = 0.015f;
    }
    struct zhdl_vec3 dir = zhdl_vnorm(zhdl_vadd(forward, zhdl_vscale(up, aim_pitch)));
    struct zhdl_vec3 l_right = zhdl_vnorm(zhdl_vcross(dir, up));
    struct zhdl_vec3 l_up = zhdl_vnorm(zhdl_vcross(l_right, dir));

    out->world_pos = zhdl_pose_point(pose, right, up, forward, cfg->local_offset);
    out->world_dir = dir;
    out->world_right = l_right;
    out->world_up = l_up;
    float candela = cfg->intensity_cd * scale * 0.001f;
    out->effective_color = (struct zhdl_rgb){
        cfg->color.r * candela, cfg->color.g * candela, cfg->color.b * candela
    };
    out->range_m = mode == ZHDL_BEAM_HIGH ? cfg->range_m * 1.45f : cfg->range_m;
    out->cos_inner = cosf(zhdl_clampf(cfg->inner_half_angle_rad, 0.02f, 1.4f));
    out->cos_outer = cosf(zhdl_clampf(cfg->outer_half_angle_rad, 0.05f, 1.5f));
    out->cutoff_pitch_rad = cfg->low_cutoff_pitch_rad;
    out->curb_kickup_slope = cfg->curb_kickup_slope;
    out->curb_kickup_max_rad = cfg->curb_kickup_max_rad;
    out->core_radius_m = cfg->core_radius_m > 0.05f ? cfg->core_radius_m : 0.35f;

    float fov_y = zhdl_clampf(cfg->outer_half_angle_rad * 2.0f, 0.25f, 2.4f);
    float far_m = cfg->shadow_far_m > cfg->shadow_near_m ? cfg->shadow_far_m : out->range_m;
    return zhdl_build_shadow_frustum(out, cfg->shadow_near_m, far_m, fov_y,
                                     cfg->shadow_aspect, depth_range, &out->shadow);
}

enum zcontract_err zhdl_eval_rig(const struct zhdl_rig_cfg *cfg,
                                 const struct zhdl_pose *pose,
                                 float time_sec,
                                 struct zhdl_rig_state *out)
{
    if (!cfg || !pose || !out || !zhdl_finite_pose(pose) || !isfinite(time_sec)) {
        return ZCONTRACT_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->vehicle_pose = *pose;
    out->beam_mode = cfg->beam_mode;
    out->time_sec = time_sec;
    out->snow = cfg->snow;

    struct zhdl_vec3 right, up, forward;
    zhdl_pose_basis(pose, &right, &up, &forward);

    for (int i = 0; i < ZHDL_HEADLIGHT_COUNT; ++i) {
        enum zcontract_err err = zhdl_eval_headlight(
            &cfg->headlights[i], cfg->beam_mode, cfg->depth_range,
            pose, right, up, forward, &out->headlights[i]);
        if (err != ZCONTRACT_OK) return err;
    }
    for (int i = 0; i < ZHDL_BEACON_COUNT; ++i) {
        zhdl_eval_beacon(&cfg->beacons[i], pose, right, up, forward,
                         time_sec, &out->beacons[i]);
    }
    return zhdl_wet_asphalt_params(&cfg->asphalt, &out->wet_params);
}

struct zhdl_rgb zhdl_eval_point_lighting(const struct zhdl_rig_state *state,
                                         struct zhdl_vec3 world_point)
{
    struct zhdl_rgb total = {0.0f, 0.0f, 0.0f};
    if (!state) return total;

    for (int i = 0; i < ZHDL_HEADLIGHT_COUNT; ++i) {
        float att = zhdl_headlight_attenuation(&state->headlights[i],
                                               state->beam_mode, world_point);
        total.r += state->headlights[i].effective_color.r * att;
        total.g += state->headlights[i].effective_color.g * att;
        total.b += state->headlights[i].effective_color.b * att;
    }
    for (int i = 0; i < ZHDL_BEACON_COUNT; ++i) {
        float att = zhdl_beacon_attenuation(&state->beacons[i], world_point);
        total.r += state->beacons[i].effective_color.r * att;
        total.g += state->beacons[i].effective_color.g * att;
        total.b += state->beacons[i].effective_color.b * att;
    }
    return total;
}
