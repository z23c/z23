/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcab_internal.h"

#include <math.h>

enum zcontract_err zcab_set_mirror_adjust(zcab_state *cab, zcab_mirror_id side,
                                          double yaw_rad, double pitch_rad)
{
    if (!cab || !isfinite(yaw_rad) || !isfinite(pitch_rad)) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if ((unsigned)side >= (unsigned)ZCAB_MIRROR_COUNT) return ZCONTRACT_OUT_OF_RANGE;
    if (yaw_rad < -0.45 || yaw_rad > 0.45) return ZCONTRACT_OUT_OF_RANGE;
    if (pitch_rad < -0.35 || pitch_rad > 0.35) return ZCONTRACT_OUT_OF_RANGE;
    cab->cfg.mirrors[side].adjust_yaw_rad = yaw_rad;
    cab->cfg.mirrors[side].adjust_pitch_rad = pitch_rad;
    return ZCONTRACT_OK;
}

static zcab_plane make_plane(struct zcontract_vec3d normal, struct zcontract_vec3d point)
{
    struct zcontract_vec3d n = zcab_v3_norm(normal);
    return (zcab_plane){n.x, n.y, n.z, -zcab_v3_dot(n, point)};
}

static void build_frustum_planes(zcab_mirror_frustum *f)
{
    double half_x = f->fov_x_rad * 0.5;
    double half_y = f->fov_y_rad * 0.5;
    double cx = cos(half_x), sx = sin(half_x);
    double cy = cos(half_y), sy = sin(half_y);

    struct zcontract_vec3d n_left = zcab_v3_add(zcab_v3_scale(f->right, cx),
                                                zcab_v3_scale(f->forward, sx));
    struct zcontract_vec3d n_right = zcab_v3_add(zcab_v3_scale(f->right, -cx),
                                                 zcab_v3_scale(f->forward, sx));
    struct zcontract_vec3d n_bottom = zcab_v3_add(zcab_v3_scale(f->up, cy),
                                                  zcab_v3_scale(f->forward, sy));
    struct zcontract_vec3d n_top = zcab_v3_add(zcab_v3_scale(f->up, -cy),
                                               zcab_v3_scale(f->forward, sy));
    struct zcontract_vec3d p_near = zcab_v3_add(f->origin, zcab_v3_scale(f->forward, f->near_m));
    struct zcontract_vec3d p_far = zcab_v3_add(f->origin, zcab_v3_scale(f->forward, f->far_m));

    f->planes[0] = make_plane(n_left, f->origin);
    f->planes[1] = make_plane(n_right, f->origin);
    f->planes[2] = make_plane(n_bottom, f->origin);
    f->planes[3] = make_plane(n_top, f->origin);
    f->planes[4] = make_plane(f->forward, p_near);
    f->planes[5] = make_plane(zcab_v3_scale(f->forward, -1.0), p_far);
}

enum zcontract_err zcab_compute_mirror_frustum(const zcab_state *cab,
                                               zcab_mirror_id side,
                                               double alpha,
                                               zcab_mirror_frustum *out)
{
    zcab_kinematics k;
    zcab_mirror_frustum f;
    const zcab_mirror_config *mc;
    struct zcontract_quatd cab_q, mir_q, tot_q;

    if (!cab || !out || !isfinite(alpha)) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if ((unsigned)side >= (unsigned)ZCAB_MIRROR_COUNT) return ZCONTRACT_OUT_OF_RANGE;
    if (alpha < 0.0 || alpha > 1.0) return ZCONTRACT_OUT_OF_RANGE;

    zcab_lerp_kinematics(&cab->prev_kin, &cab->curr_kin, alpha, &k);
    mc = &cab->cfg.mirrors[side];
    cab_q = zcab_quat_from_euler(k.cab_pitch_rad, 0.0, k.cab_roll_rad);
    mir_q = zcab_quat_from_euler(mc->base_pitch_rad + mc->adjust_pitch_rad,
                                 mc->base_yaw_rad + mc->adjust_yaw_rad, 0.0);
    tot_q = zcab_quat_mul(cab_q, mir_q);

    f.origin = mc->mount_pos;
    f.origin.y += k.cab_heave_m;
    f.forward = zcab_v3_norm(zcab_quat_rotate(tot_q, (struct zcontract_vec3d){0.0, 0.0, -1.0}));
    f.up = zcab_v3_norm(zcab_quat_rotate(tot_q, (struct zcontract_vec3d){0.0, 1.0, 0.0}));
    f.right = zcab_v3_norm(zcab_v3_cross(f.forward, f.up));
    f.up = zcab_v3_norm(zcab_v3_cross(f.right, f.forward));
    f.fov_x_rad = mc->fov_x_rad;
    f.fov_y_rad = mc->fov_y_rad;
    f.near_m = mc->near_m;
    f.far_m = mc->far_m;
    build_frustum_planes(&f);
    *out = f;
    return ZCONTRACT_OK;
}

bool zcab_frustum_contains_point(const zcab_mirror_frustum *frustum,
                                 struct zcontract_vec3d pt)
{
    if (!frustum || !zcab_vec3_finite(pt)) return false;
    for (int i = 0; i < ZCAB_FRUSTUM_PLANES; ++i) {
        const zcab_plane *p = &frustum->planes[i];
        double s = p->a * pt.x + p->b * pt.y + p->c * pt.z + p->d;
        if (!(s >= 0.0)) return false;
    }
    return true;
}
