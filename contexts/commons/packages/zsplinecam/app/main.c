/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsplinecam/zsplinecam.h"
#include <stdio.h>

int main(void)
{
    zsc_sphere subjects[] = {{{-2, 1, 0}, 1}, {{2, 1, 0}, 1}};
    zsc_frame frame;
    if (!zsc_fit(&frame, subjects, 2, 1.1, 16.0/9, 0.1)) return 1;
    zsc_rig rig = {.pose = {{0, 2, 0}, {1, 0, 0, 0}}};
    zsc_arm arm = {frame.distance, 0};
    zsc_shake shake = {0.5, 0};
    zsc_pose goal = {frame.bounds.center, rig.pose.rotation};
    if (!zsc_lead(&goal, goal, (zsc_vec){0, 0, -1}, 0.2, 0.03)) return 1;
    for (int i = 0; i < 120; ++i) {
        double dt = 1.0/60, clearance = i >= 30 && i < 60 ? 2 : 20;
        if (!zsc_step(&rig, goal, 8, dt)
            || !zsc_extend(&arm, frame.distance, clearance, 9, dt)) return 1;
        zsc_pose camera = rig.pose;
        camera.position.z += arm.length;
        zsc_matrix view, projection;
        if (!zsc_sample(&shake, &camera, camera, 0.03, 0.02, 0.6, dt)
            || !zsc_view(&view, camera)
            || !zsc_projection(&projection, 1.1, 16.0/9, 0.1, 500)) return 1;
        if (i % 15 == 0)
            printf("frame %d  arm %.3f  view z %.3f\n", i, arm.length, view.m[14]);
    }
    return 0;
}
