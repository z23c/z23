/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

bool zsb_air(enum zsb_kind kind)
{
    return kind == ZSB_COCKPIT_PILOT || kind == ZSB_COCKPIT_COPILOT;
}

bool zsb_car(enum zsb_kind kind)
{
    return kind == ZSB_CAR_DRIVER || kind == ZSB_CAR_PASSENGER;
}

static bool road_motion(const struct zsb_frame *frame, struct zsb_motion *motion)
{
    const struct zchassis_state *car = frame->road;
    const struct zchassis_input *input = frame->road_input;
    if (!car || !input)
        return false;
    if (!zsb_vec_valid((zsb_vec){car->heading, car->pitch, car->roll}, 1e9))
        return false;
    zsb_quat heading = zsb_turn((zsb_vec){0, 1, 0}, car->heading);
    zsb_quat pitch = zsb_turn((zsb_vec){1, 0, 0}, car->pitch);
    zsb_quat roll = zsb_turn((zsb_vec){0, 0, -1}, car->roll);
    motion->parent = (struct zsb_pose){
        {-car->y, frame->road_ground_y, -car->x}, zsb_mul(heading, zsb_mul(pitch, roll))
    };
    motion->speed = hypot(car->vx, car->vy);
    motion->steer = input->steer;
    motion->throttle = input->throttle;
    motion->brake = input->brake;
    return zsb_between(motion->steer, -1.2, 1.2) && zsb_between(motion->brake, 0, 1);
}

static bool air_motion(const struct zsb_frame *frame, struct zsb_motion *motion)
{
    const struct zair_state *air = frame->air;
    const struct zair_controls *input = frame->air_input;
    if (!air || !input)
        return false;
    zsb_vec position = {air->pos_m.x, air->pos_m.y, air->pos_m.z};
    zsb_quat orientation = {air->ori.w, air->ori.x, air->ori.y, air->ori.z};
    motion->parent = (struct zsb_pose){zcontract_enu_to_yup_vec3(position),
                                      zcontract_enu_to_yup_quat(orientation)};
    motion->speed = hypot(hypot(air->vel_mps.x, air->vel_mps.y), air->vel_mps.z);
    motion->air = true;
    motion->pitch = input->elevator;
    motion->roll = input->aileron;
    motion->rudder = input->rudder;
    motion->throttle = input->throttle;
    return zsb_vec_valid((zsb_vec){motion->pitch, motion->roll, motion->rudder}, 1.0);
}

bool zsb_motion_read(enum zsb_kind kind, const struct zsb_frame *frame,
                     struct zsb_motion *motion)
{
    if (!frame)
        return false;
    *motion = (struct zsb_motion){0};
    if (zsb_air(kind)) {
        if (!air_motion(frame, motion))
            return false;
    } else if (zsb_car(kind)) {
        if (!road_motion(frame, motion))
            return false;
    } else {
        motion->parent = frame->furniture;
    }
    return zsb_pose_valid(motion->parent, 1e9) && isfinite(motion->speed)
        && zsb_between(motion->throttle, 0, 1);
}

static struct zsb_pose contact(struct zsb_control control, double deflection, double fit)
{
    zsb_vec fit_offset = zsb_rotate(control.rest.orientation, zsb_scale(control.fit, fit));
    control.rest.position = zsb_add(control.rest.position, fit_offset);
    control.rest.position = zsb_add(control.rest.position, zsb_scale(control.travel, deflection));
    return control.rest;
}

static struct zsb_pose around(struct zsb_pose pose, zsb_vec pivot, zsb_quat turn)
{
    pose.position = zsb_add(pivot, zsb_rotate(turn, zsb_sub(pose.position, pivot)));
    pose.orientation = zsb_mul(turn, pose.orientation);
    return pose;
}

static struct zsb_pose wheel_grip(const struct zsb_definition *def, bool left,
                                  double turn, double fit)
{
    const struct zsb_wheel *wheel = &def->wheel;
    const struct zsb_control *grip = left ? &def->left_grip : &def->right_grip;
    /* Angular grip adjustment in radians per unit of relative limb scale. */
    const double fit_radians = 0.2;
    double angle = turn + (left ? -fit_radians : fit_radians) * fit;
    zsb_vec spoke = zsb_scale(wheel->left_spoke, left ? wheel->radius : -wheel->radius);
    struct zsb_pose pose = {zsb_add(wheel->center, spoke), grip->rest.orientation};
    return around(pose, wheel->center, zsb_turn(wheel->axis, angle));
}

static struct zsb_targets road_targets(const struct zsb_definition *def,
                                        const struct zsb_motion *motion, double fit)
{
    double angle = -motion->steer * def->wheel.steering_ratio;
    struct zsb_control right = motion->brake > 0.0 ? def->brake_pedal : def->right_pedal;
    double pressure = motion->brake > 0.0 ? motion->brake : motion->throttle;
    return (struct zsb_targets){
        .mask = ZSB_LEFT_HAND | ZSB_RIGHT_HAND | ZSB_LEFT_FOOT | ZSB_RIGHT_FOOT,
        .left_hand = zsb_world_pose(motion, wheel_grip(def, true, angle, fit)),
        .right_hand = zsb_world_pose(motion, wheel_grip(def, false, angle, fit)),
        .left_foot = zsb_world_pose(motion, contact(def->left_pedal, 0.0, fit)),
        .right_foot = zsb_world_pose(motion, contact(right, pressure, fit))
    };
}

static struct zsb_targets air_targets(const struct zsb_definition *def,
                                       const struct zsb_motion *motion, double fit)
{
    zsb_quat pitch = zsb_turn((zsb_vec){0, 1, 0}, motion->pitch * def->stick_pitch_rad);
    zsb_quat roll = zsb_turn((zsb_vec){1, 0, 0}, motion->roll * def->stick_roll_rad);
    zsb_quat turn = zsb_mul(pitch, roll);
    struct zsb_pose left = around(contact(def->left_grip, 0, fit), def->stick_pivot, turn);
    struct zsb_pose right = around(contact(def->right_grip, 0, fit), def->stick_pivot, turn);
    struct zsb_pose throttle = contact(def->throttle_lever, motion->throttle, fit);
    if (def->right_hand_on_throttle)
        right = throttle;
    return (struct zsb_targets){
        .mask = ZSB_LEFT_HAND | ZSB_RIGHT_HAND | ZSB_LEFT_FOOT | ZSB_RIGHT_FOOT | ZSB_THROTTLE_HAND,
        .left_hand = zsb_world_pose(motion, left),
        .right_hand = zsb_world_pose(motion, right),
        .throttle_hand = zsb_world_pose(motion, throttle),
        .left_foot = zsb_world_pose(motion, contact(def->left_pedal, -motion->rudder, fit)),
        .right_foot = zsb_world_pose(motion, contact(def->right_pedal, motion->rudder, fit))
    };
}

struct zsb_targets zsb_controls(const struct zsb_definition *def,
                                 const struct zsb_motion *motion,
                                 const struct zsb_actor *actor)
{
    double fit = actor->height_m * actor->limb_ratio / 1.75 - 1.0;
    if (def->kind == ZSB_CAR_DRIVER)
        return road_targets(def, motion, fit);
    if (motion->air)
        return air_targets(def, motion, fit);
    return (struct zsb_targets){0};
}
