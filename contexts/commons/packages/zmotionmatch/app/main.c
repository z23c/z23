/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionmatch/zmotionmatch.h"

#include <stdio.h>

int main(void)
{
    float scales[ZMM_FEATURE_COUNT];
    float weights[ZMM_FEATURE_COUNT];
    float raw[2][ZMM_FEATURE_COUNT] = {{0.0f}, {0.0f}};
    zmm_features poses[2];
    zmm_features query;
    size_t best;
    double cost;
    unsigned i;

    for (i = 0; i < ZMM_FEATURE_COUNT; ++i) {
        scales[i] = 1.0f;
        weights[i] = 1.0f;
    }
    raw[1][0] = 1.0f;
    raw[1][12] = 0.5f;
    for (i = 0; i < 2; ++i) {
        if (!zmm_feature_normalize(raw[i], scales, &poses[i])) return 1;
    }
    if (!zmm_feature_normalize(raw[1], scales, &query)) return 1;
    if (!zmm_search_pose(poses, 2, &query, weights, ZMM_NO_POSE, 0.0f,
        &best, &cost)) return 1;
    printf("pose=%zu cost=%.6f\n", best, cost);
    zmm_quat rest = {.w = 1}, turn = zmm_quat_exp((zmm_vector){0, 1, 0});
    zmm_quat tangent = zmm_squad_tangent(rest, turn, rest);
    zmm_quat joint = zmm_squad_eval(rest, turn, rest, tangent, 0.5);
    zmm_pose pose = {.rotation = joint};
    zmm_transition cut = zmm_inertialize_begin((zmm_pose){.rotation = rest},
        (zmm_velocity){0}, pose, (zmm_velocity){0}, 0.2);
    pose = zmm_inertialize_eval(cut, pose, 0.1);
    zmm_root end = {{0, 0, 1}, 0}, goal = {{1, 0, 2}, 0.5};
    zmm_root root = zmm_warp_root(end, end, goal, 0, 1, 1);
    if (!zmm_retarget(1.8, 1.05, root.position, &pose.rotation, 1,
        &pose.position, &joint)) return 1;
    printf("stride=%.6f joint_yaw=%.6f\n", pose.position.z, zmm_quat_log(joint).y);
    return best == 1 ? 0 : 1;
}
