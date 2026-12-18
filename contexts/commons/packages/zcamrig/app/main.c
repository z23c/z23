/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "room.h"
#include <stdio.h>

static bool sample(struct zcamrig_state *state, const struct zcamrig_config *config,
                   const struct zcamrig_input *in, bool show)
{
    struct zcamrig_pose pose;
    enum zcontract_err status = zcamrig_step(state, config, in, room, ROOM_COUNT,
                                            1.0 / 60, &pose);
    if (status != ZCONTRACT_OK) {
        fprintf(stderr, "Camera step failed (%d)\n", status);
        return false;
    }
    if (show)
        printf("mode %d  position %.3f %.3f %.3f  arm %.3f  obstruction %.3f  FOV %.3f  cut %d\n",
               in->mode, pose.position.x, pose.position.y, pose.position.z,
               pose.effective_arm, pose.obstruction_ratio, pose.fov, pose.camera_cut);
    return true;
}

int main(void)
{
    struct zcamrig_config config = zcamrig_defaults();
    struct zcamrig_state state = {0};
    struct zcamrig_input in = {.mode = ZCAMRIG_THIRD_PERSON_ORBIT, .eye = {0, 1.65f, 0}};
    for (int i = 0; i <= 240; ++i) {
        in.yaw = ROOM_PI * i / 120;
        if (!sample(&state, &config, &in, i % 60 == 0)) return 1;
    }
    in.yaw = ROOM_PI / 2;
    for (int i = 0; i <= 360; ++i) {
        in.eye.z = (float)i / 30;
        if (!sample(&state, &config, &in, i % 60 == 0)) return 1;
    }
    in.mode = ZCAMRIG_FIRST_PERSON;
    in.pitch = ROOM_PI / 2;
    for (int i = 0; i <= 150; ++i)
        if (!sample(&state, &config, &in, i % 50 == 0)) return 1;

    in.mode = ZCAMRIG_VEHICLE_CHASE;
    in.pitch = 0;
    for (int i = 0; i <= 210; ++i) {
        in.velocity.z = (float)i / 6;
        in.eye.z += in.velocity.z / 60;
        if (!sample(&state, &config, &in, i % 70 == 0)) return 1;
    }

    in.mode = ZCAMRIG_CINEMATIC_CUT;
    in.eye = (struct zcol_vec3){3, 2, 60};
    if (!sample(&state, &config, &in, true)) return 1;
    if (!sample(&state, &config, &in, true)) return 1;

    enum zcontract_err invalid = zcamrig_step(&state, &config, &in, room, ROOM_COUNT, -1, NULL);
    return invalid == ZCONTRACT_INVALID_ARG ? 0 : 1;
}
