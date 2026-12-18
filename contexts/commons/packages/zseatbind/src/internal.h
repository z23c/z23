/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSB_INTERNAL_H
#define ZSB_INTERNAL_H

#include "zseatbind/zseatbind.h"

typedef struct zcontract_vec3d zsb_vec;
typedef struct zcontract_quatd zsb_quat;

struct zsb_motion {
    struct zsb_pose parent;
    double speed, steer, throttle, brake, pitch, roll, rudder;
    bool air;
};

bool zsb_between(double value, double low, double high);
bool zsb_vec_valid(zsb_vec v, double limit);
bool zsb_unit(zsb_vec v);
bool zsb_pose_valid(struct zsb_pose pose, double limit);
bool zsb_air(enum zsb_kind kind);
bool zsb_car(enum zsb_kind kind);
bool zsb_actor_valid(const struct zsb_actor *actor);
bool zsb_motion_read(enum zsb_kind kind, const struct zsb_frame *frame,
                     struct zsb_motion *motion);
bool zsb_world_valid(const struct zchar_world *world);
bool zsb_clear(const struct zchar_world *world, const struct zsb_actor *actor,
               zsb_vec start, zsb_vec end);

zsb_vec zsb_add(zsb_vec a, zsb_vec b);
zsb_vec zsb_sub(zsb_vec a, zsb_vec b);
zsb_vec zsb_scale(zsb_vec v, double scale);
double zsb_dot(zsb_vec a, zsb_vec b);
double zsb_length(zsb_vec v);
zsb_quat zsb_turn(zsb_vec axis, double angle);
zsb_quat zsb_mul(zsb_quat a, zsb_quat b);
zsb_vec zsb_rotate(zsb_quat q, zsb_vec v);
zsb_quat zsb_nlerp(zsb_quat a, zsb_quat b, double t);
struct zsb_pose zsb_lerp(struct zsb_pose a, struct zsb_pose b, double t);
struct zsb_pose zsb_world_pose(const struct zsb_motion *motion, struct zsb_pose local);
zsb_vec zsb_world_point(const struct zsb_motion *motion, zsb_vec point);
struct zsb_pose zsb_seat_root(const struct zsb_definition *def,
                              const struct zsb_motion *motion, double hip_height);
double zsb_hip_height(const struct zsb_actor *actor);
struct zsb_targets zsb_controls(const struct zsb_definition *def,
                                 const struct zsb_motion *motion,
                                 const struct zsb_actor *actor);

#endif
