/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGEARBOX_H
#define ZGEARBOX_H

typedef enum { ZG_ICE, ZG_ELECTRIC } zg_motor;
typedef enum { ZG_OPEN, ZG_HELICAL, ZG_VISCOUS, ZG_LOCKED } zg_diff;
typedef enum { ZG_CLUTCH, ZG_CONVERTER } zg_coupling;
typedef enum { ZG_FL, ZG_FR, ZG_RL, ZG_RR } zg_corner;

typedef struct {
    double rpm, torque, slope;
} zg_knot;

typedef struct {
    zg_motor motor;
    int count;
    zg_knot table[16];
    double idle, cutoff, drag;
} zg_curve;

typedef struct {
    int gears;
    double reverse, forward[8], final_drive, efficiency;
    double down_rpm, up_rpm;
} zg_box;

typedef struct {
    int gear;
    double torque, speed;
} zg_shaft;

typedef struct {
    zg_coupling kind;
    double engine_speed, input_speed, engagement, capacity, stiffness, stall_ratio;
} zg_link;

typedef struct {
    double engine_load, input_torque;
} zg_transfer;

typedef struct {
    zg_diff kind;
    double torque, left_speed, right_speed, bias_ratio, viscosity;
} zg_axle;

typedef struct {
    double left, right, carrier_speed, left_speed, right_speed;
} zg_split;

typedef struct {
    double dt, speed, radius, track, throttle, brake, brake_limit;
    double yaw, target_yaw, yaw_gain, wheel_speed[4];
    bool abs_on, tcs_on, esp_on;
} zg_input;

typedef struct {
    double pressure[4], slip[4], throttle, yaw_moment;
} zg_control;

bool zg_torque(const zg_curve *curve, double rpm, double throttle, double *torque);
bool zg_transmit(const zg_box *box, int gear, double torque, double axle_speed, zg_shaft *shaft);
bool zg_shift(const zg_box *box, int gear, double rpm, int *next);
bool zg_couple(const zg_link *link, zg_transfer *out);
bool zg_distribute(const zg_axle *axle, zg_split *out);
bool zg_update(const zg_input *input, zg_control *state);

#endif
