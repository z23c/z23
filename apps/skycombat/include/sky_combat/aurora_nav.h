/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef AURORA_NAV_H
#define AURORA_NAV_H
#define AURORA_RADIUS 0.34
#define AURORA_HEIGHT 1.8
#define AURORA_EYE 1.63
#define AURORA_BOX_COUNT 50

typedef struct { double x, y, z; } aurora_vec3;
typedef struct {
    const char *name;
    aurora_vec3 center, size;
} aurora_box;
extern const aurora_box aurora_boxes[AURORA_BOX_COUNT];

/* Radians, zero looks down -Z, positive yaw turns left. Feet on deck. */
typedef struct { double x, y, z, yaw, pitch; } aurora_player;
typedef struct {
    bool w, a, s, d, shift, left, right, up, down;
    double mouse_dx, mouse_dy; /* pixels, down positive */
} aurora_input;
bool aurora_walkable(double x, double z);
bool aurora_jump(aurora_player *player, int point);
void aurora_step(aurora_player *player, aurora_input input, double dt);
#endif
