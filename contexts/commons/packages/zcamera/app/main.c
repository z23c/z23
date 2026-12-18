/* SPDX-License-Identifier: Apache-2.0 */
#include "zcamera/zcamera.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static struct zcam_mat4 product(struct zcam_mat4 a, struct zcam_mat4 b)
{
    struct zcam_mat4 vp;
    for (int i = 0; i < 16; ++i) {
        double sum = 0;
        for (int k = 0; k < 4; ++k)
            sum += (double)a.m[i%4 + 4*k] * b.m[4*(i/4) + k];
        vp.m[i] = (float)sum;
    }
    return vp;
}

int main(void)
{
    struct zcam_rig rig = {
        .pos = {0,2,8}, .up = {0,1,0}, .fov_y_rad = 1.2f, .aspect = 1.5f,
        .near_z = 0.1f, .far_z = 100, .damping_hz = 3, .trauma = 1, .shake_seed = 17
    };
    struct zcam_mat4 projection;
    if (!zcam_perspective(rig.fov_y_rad, rig.aspect, rig.near_z, rig.far_z, &projection))
        return 1;
    uint64_t digest = UINT64_C(14695981039346656037);
    int frames = 0;
    for (int i = 0; i < 180; ++i) {
        double angle = i * 0.035;
        struct zcam_vec3 goal = {(float)(8*sin(angle)), 2, (float)(8*cos(angle))};
        struct zcam_vec3 eye;
        struct zcam_mat4 view;
        if (!zcam_rig_step(&rig, goal, rig.target, 1.0f/60, &eye)
            || !zcam_look_at(eye, rig.target, rig.up, &view)) return 1;
        struct zcam_mat4 vp = product(projection, view);
        struct zcam_frustum f;
        bool seen;
        if (!zcam_frustum_from_vp(&vp, &f)
            || !zcam_frustum_test_sphere(&f, (struct zcam_vec3){7,0,0}, 1, &seen))
            return 1;
        frames += seen;
        digest = (digest ^ seen) * UINT64_C(1099511628211);
    }
    struct zcam_pose a, b, pose;
    struct zcam_mat4 view;
    struct zcam_shake shake = {.seed=17, .trauma=1};
    struct zcam_motion motion;
    if (!zcam_preset(ZCAM_BOWLING_APPROACH,rig.target,0,&a)
        || !zcam_preset(ZCAM_BOWLING_CHASE,rig.target,0,&b)
        || !zcam_blend(&a,&b,.5,&pose)
        || !zcam_shake_step(&shake,1.0/60,1,12,.1,.03,&motion)
        || !zcam_view(&pose,&motion,&view)) return 1;
    printf("zcam_digest %016" PRIx64 "\n",zcam_digest(&view));
    printf("Orbit sphere visible in %d/180 frames, FNV-1a-64 %016" PRIx64 "\n",
           frames, digest);
    return 0;
}
