/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zhdl_internal.h"
#include <math.h>
#include <string.h>

static void zhdl_mat4_mul(const float a[16], const float b[16], float out[16])
{
    /* Column-major 4x4 matrix multiply: out = a * b. */
    for (int col = 0; col < 4; ++col) {
        for (int row = 0; row < 4; ++row) {
            float s = 0.0f;
            for (int k = 0; k < 4; ++k) {
                s += a[k * 4 + row] * b[col * 4 + k];
            }
            out[col * 4 + row] = s;
        }
    }
}

static void zhdl_normalize_plane(float p[4])
{
    float len = sqrtf(p[0] * p[0] + p[1] * p[1] + p[2] * p[2]);
    if (len < 1e-6f) return;
    float inv = 1.0f / len;
    p[0] *= inv;
    p[1] *= inv;
    p[2] *= inv;
    p[3] *= inv;
}

static void zhdl_extract_frustum_planes(const float vp[16],
                                        enum zhdl_depth_range depth_range,
                                        float planes[ZHDL_FRUSTUM_PLANES][4])
{
    /* Gribb-Hartmann extraction from column-major view_proj. */
    float r0[4] = {vp[0], vp[4], vp[8], vp[12]};
    float r1[4] = {vp[1], vp[5], vp[9], vp[13]};
    float r2[4] = {vp[2], vp[6], vp[10], vp[14]};
    float r3[4] = {vp[3], vp[7], vp[11], vp[15]};

    for (int i = 0; i < 4; ++i) {
        planes[0][i] = r3[i] + r0[i]; /* left */
        planes[1][i] = r3[i] - r0[i]; /* right */
        planes[2][i] = r3[i] + r1[i]; /* bottom */
        planes[3][i] = r3[i] - r1[i]; /* top */
        planes[4][i] = (depth_range == ZHDL_DEPTH_VULKAN_0_1)
                           ? r2[i]
                           : (r3[i] + r2[i]); /* near */
        planes[5][i] = r3[i] - r2[i];         /* far */
    }
    for (int p = 0; p < ZHDL_FRUSTUM_PLANES; ++p) {
        zhdl_normalize_plane(planes[p]);
    }
}

static bool zhdl_frustum_inputs_finite(const struct zhdl_headlight_state *lamp,
                                       float near_m,
                                       float far_m,
                                       float fov_y_rad,
                                       float aspect)
{
    const float vals[13] = {
        near_m, far_m, fov_y_rad, aspect,
        lamp->world_pos.x, lamp->world_pos.y, lamp->world_pos.z,
        lamp->world_dir.x, lamp->world_dir.y, lamp->world_dir.z,
        lamp->world_right.x, lamp->world_right.y, lamp->world_right.z
    };
    for (size_t i = 0; i < 13; ++i) {
        if (!isfinite(vals[i])) return false;
    }
    return true;
}

enum zcontract_err zhdl_build_shadow_frustum(const struct zhdl_headlight_state *lamp,
                                             float near_m,
                                             float far_m,
                                             float fov_y_rad,
                                             float aspect,
                                             enum zhdl_depth_range depth_range,
                                             struct zhdl_shadow_frustum *out)
{
    if (!lamp || !out || !zhdl_frustum_inputs_finite(lamp, near_m, far_m, fov_y_rad, aspect)) {
        return ZCONTRACT_INVALID_ARG;
    }
    if (near_m <= 0.0f || far_m <= near_m ||
        fov_y_rad <= 0.05f || fov_y_rad >= 3.0f || aspect <= 0.05f) {
        return ZCONTRACT_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    struct zhdl_vec3 f = zhdl_vnorm(lamp->world_dir);
    struct zhdl_vec3 r = zhdl_vnorm(lamp->world_right);
    struct zhdl_vec3 u = zhdl_vnorm(zhdl_vcross(r, f));
    struct zhdl_vec3 e = lamp->world_pos;

    /* Right-handed lookAt view matrix (camera looks down -Z). */
    out->view[0] = r.x;  out->view[4] = r.y;  out->view[8]  = r.z;  out->view[12] = -zhdl_vdot(r, e);
    out->view[1] = u.x;  out->view[5] = u.y;  out->view[9]  = u.z;  out->view[13] = -zhdl_vdot(u, e);
    out->view[2] = -f.x; out->view[6] = -f.y; out->view[10] = -f.z; out->view[14] = zhdl_vdot(f, e);
    out->view[3] = 0.0f; out->view[7] = 0.0f; out->view[11] = 0.0f; out->view[15] = 1.0f;

    float t = tanf(fov_y_rad * 0.5f);
    float fy = 1.0f / t;
    float fx = fy / aspect;
    out->proj[0] = fx;
    out->proj[5] = fy;
    out->proj[11] = -1.0f;
    if (depth_range == ZHDL_DEPTH_VULKAN_0_1) {
        out->proj[10] = -far_m / (far_m - near_m);
        out->proj[14] = -(far_m * near_m) / (far_m - near_m);
    } else {
        out->proj[10] = -(far_m + near_m) / (far_m - near_m);
        out->proj[14] = -(2.0f * far_m * near_m) / (far_m - near_m);
    }

    zhdl_mat4_mul(out->proj, out->view, out->view_proj);
    zhdl_extract_frustum_planes(out->view_proj, depth_range, out->planes);
    out->near_m = near_m;
    out->far_m = far_m;
    out->fov_y_rad = fov_y_rad;
    out->aspect = aspect;
    return ZCONTRACT_OK;
}

float zhdl_headlight_attenuation(const struct zhdl_headlight_state *lamp,
                                 enum zhdl_beam_mode mode,
                                 struct zhdl_vec3 world_point)
{
    if (!lamp || mode == ZHDL_BEAM_OFF || lamp->range_m <= 0.0f) return 0.0f;
    struct zhdl_vec3 delta = zhdl_vsub(world_point, lamp->world_pos);
    float dist = zhdl_vlen(delta);
    if (dist <= 1e-5f || dist >= lamp->range_m) return 0.0f;

    struct zhdl_vec3 dir = zhdl_vscale(delta, 1.0f / dist);
    float fwd = zhdl_vdot(dir, lamp->world_dir);
    if (fwd <= lamp->cos_outer) return 0.0f;

    /* Inverse-square with core radius regularization and smooth range window. */
    float r0 = lamp->core_radius_m;
    float inv_sq = 1.0f / (dist * dist + r0 * r0);
    float ratio = dist / lamp->range_m;
    float r4 = ratio * ratio * ratio * ratio;
    float win = zhdl_clampf(1.0f - r4, 0.0f, 1.0f);
    float radial = inv_sq * win * win;

    float cone = zhdl_smoothstep(lamp->cos_outer, lamp->cos_inner, fwd);
    if (mode == ZHDL_BEAM_HIGH) {
        return radial * cone;
    }

    /* Asymmetric ECE/SAE low-beam cutoff: flat on oncoming (-right), rising on curb (+right). */
    float right_comp = zhdl_vdot(dir, lamp->world_right);
    float up_comp = zhdl_vdot(dir, lamp->world_up);
    float pitch = atan2f(up_comp, fwd);
    float yaw = atan2f(right_comp, fwd);

    float cutoff = lamp->cutoff_pitch_rad;
    if (yaw > 0.0f) {
        float kick = yaw * lamp->curb_kickup_slope;
        cutoff += zhdl_clampf(kick, 0.0f, lamp->curb_kickup_max_rad);
    }
    /* Soft glare shelf above cutoff (0.04 rad feather). */
    float asym = 1.0f - zhdl_smoothstep(cutoff, cutoff + 0.045f, pitch);
    return radial * cone * (0.06f + 0.94f * asym);
}
