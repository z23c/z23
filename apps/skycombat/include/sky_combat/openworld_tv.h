/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef OPENWORLD_TV_H
#define OPENWORLD_TV_H
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>

enum { OW_PIXELS = 1280*720, OW_WALLS = 5 };
struct ow_box { float x0, z0, x1, z1; };
extern const struct ow_box ow_walls[OW_WALLS];
struct ow_input { float forward, right, orbit, tilt; bool sprint, jump, crouch, wave; };
/* Joint angles in radians, index 0 left and 1 right. */
struct ow_man_pose {
    float head_yaw, head_pitch, lean, arm[2], forearm[2], thigh[2], knee[2];
    float smile, brow, blink;
};
enum ow_channel { OW_HEAD=1, OW_TORSO=2, OW_LEFT_ARM=4, OW_RIGHT_ARM=8,
                  OW_LEFT_LEG=16, OW_RIGHT_LEG=32, OW_FACE=64 };
struct ow_world {
    float x,y,z, vy, yaw, orbit, tilt, phase, time, crouch, wave;
    float eye_x,eye_y,eye_z, target_x,target_z,target_y, arm_length;
    bool in_house;
    float tv_cosine, tv_gain;
    uint8_t tv_bounce_rgb[3];
    struct ow_man_pose pose, puppet;
    unsigned channels;
};
void ow_world_init(struct ow_world *w);
void ow_world_step(struct ow_world *w, struct ow_input input, float dt);
void ow_world_set_puppet_override(struct ow_world *w, unsigned channels, struct ow_man_pose pose);
uint64_t ow_world_digest(const struct ow_world *w);

struct ow_video { unsigned width,height,num,den; };
bool ow_video_header(FILE *f, struct ow_video *v);
bool ow_video_frame(FILE *f, struct ow_video v, uint8_t *planes, uint8_t *rgba, uint8_t rgb[3]);
void ow_video_render_fallback_rgba(uint8_t *rgba, unsigned frame, uint8_t rgb[3]);
enum ow_status { OW_CHANNEL, OW_WAIT, OW_FILE, OW_FAILED };
void ow_feed_start(const char *path);
enum ow_status ow_feed_read(struct ow_video *v, uint8_t *rgba, uint8_t rgb[3]);
void ow_feed_wait(void);
void ow_feed_stop(void);
#endif
