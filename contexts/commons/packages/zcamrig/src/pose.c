/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>
#include <string.h>

void cam_orientation(double yaw, double pitch, struct zcamrig_pose *pose)
{
    double sy = sin(yaw), cy = cos(yaw);
    double sp = sin(pitch), cp = cos(pitch);
    pose->forward = (cam_vec){sy * cp, sp, -cy * cp};
    pose->right = (cam_vec){cy, 0, sy};
    pose->up = (cam_vec){-sy * sp, cp, cy * sp};
    pose->pitch = pitch;

    sy = sin(yaw * 0.5);
    cy = cos(yaw * 0.5);
    sp = sin(pitch * 0.5);
    cp = cos(pitch * 0.5);
    pose->orientation = (struct zcontract_quatd){cy * cp, cy * sp, -sy * cp, sy * sp};
}

void cam_view(struct zcamrig_pose *pose)
{
    const cam_vec axes[] = {pose->right, pose->up, cam_scale(pose->forward, -1)};
    for (size_t i = 0; i < 3; ++i) {
        pose->view[4 * i] = axes[i].x;
        pose->view[4 * i + 1] = axes[i].y;
        pose->view[4 * i + 2] = axes[i].z;
        pose->view[4 * i + 3] = -cam_dot(axes[i], pose->position);
    }
    pose->view[15] = 1;
}

static bool scene_position(cam_vec p)
{
    return fabs(p.x) <= FLT_MAX && fabs(p.y) <= FLT_MAX && fabs(p.z) <= FLT_MAX;
}

enum zcontract_err zcamrig_sync_scene(const struct zcamrig_pose *pose,
                                     struct zscene *scene, zscene_node_t camera)
{
    if (!pose || !scene || !scene_position(pose->position)
        || !zcontract_si_quat_unit(pose->orientation))
        return ZCONTRACT_INVALID_ARG;
    float scale[3], previous_pos[3], previous_rot[4];
    if (!zscene_node_get_local_trs(scene, camera, previous_pos, previous_rot, scale))
        return ZCONTRACT_STALE_HANDLE;
    if (zscene_node_parent(scene, camera) != ZSCENE_NODE_NULL)
        return ZCONTRACT_UNSUPPORTED;

    cam_vec p = pose->position;
    struct zcontract_quatd q = pose->orientation;
    const float pos[] = {(float)p.x, (float)p.y, (float)p.z};
    const float rot[] = {(float)q.x, (float)q.y, (float)q.z, (float)q.w};
    if (!memcmp(pos, previous_pos, sizeof(pos)) && !memcmp(rot, previous_rot, sizeof(rot)))
        return ZCONTRACT_OK;
    if (zscene_node_set_local_trs(scene, camera, pos, rot, scale)) return ZCONTRACT_OK;
    /* The setter can also reject a valid transform when its undo log is full. */
    if (isfinite(scale[0]) && isfinite(scale[1]) && isfinite(scale[2])
        && scene->max_undo != 0 && scene->undo_pos == scene->max_undo)
        return ZCONTRACT_CAPACITY;
    return ZCONTRACT_INVALID_ARG;
}
