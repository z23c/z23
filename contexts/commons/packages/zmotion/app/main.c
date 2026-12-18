/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmotion/zmotion.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zmot_feature frames[] = {
        {.clip_id = 1}, {.clip_id = 2, .frame_index = 5, .hip_vel = {2}}
    };
    struct zmot_feature norm[2], query = {.hip_vel = {1.8f}};
    struct zmot_db db;
    struct zmot_match match;
    struct zmot_weights weights = {1, 1, 1, 1, 1, .01f};
    float mean[27], inv[27], origin[3] = {}, target[3] = {2, 0, 1};
    struct zmot_face_rig face = {};
    struct zmot_inertia blend = {.offset = .1f};
    if (!zmot_predict_trajectory(origin, origin, target, 8,
                                 query.traj_pos_xz, query.traj_dir_xz) ||
        !zmot_db_build(&db, frames, 2, norm, mean, inv) ||
        !zmot_query(&db, &query, &weights, 2, 4, &match) ||
        !zmot_inertialize_step(&blend, .1f, 8) ||
        !zmot_face_lipsync_step(&face, ZMOT_VIS_AA, 1, .1f, 12) ||
        !zmot_face_look_at(&face, origin, target, .6f, .4f)) {
        fputs("Animation update failed\n", stderr);
        return 1;
    }
    printf("clip %" PRIu32 " frame %" PRIu32 " cost %.4f offset %.4f AA %.4f yaw %.4f\n",
           match.clip_id, match.frame_index, match.cost, blend.offset,
           face.weights[10], face.gaze_yaw_rad);
    return 0;
}
