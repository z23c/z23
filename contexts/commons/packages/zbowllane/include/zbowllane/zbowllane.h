/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBOWLLANE_H
#define ZBOWLLANE_H
#include <stdint.h>
#include <stddef.h>

#define ZB_LENGTH 18.288
#define ZB_WIDTH 1.0668
enum { ZB_ROWS = 240, ZB_BOARDS = 39, ZB_HOLES = 5 };
typedef struct { double x, y, z; } zb_vec;
typedef struct { double a[3][3]; } zb_mat;
typedef struct {
    zb_vec center, axis;
    double radius, length;
} zb_hole;
typedef struct {
    double radius, shell, filler, cover_density, core_density;
    zb_vec axes, offset;
    size_t count;
    zb_hole holes[ZB_HOLES];
} zb_design;
typedef struct {
    double mass, radius;
    zb_vec com;
    zb_mat inertia;
    double moment[3], rg[3], differential;
} zb_ball;
typedef struct { double film[ZB_ROWS][ZB_BOARDS]; } zb_lane;
typedef enum { ZB_SPORT, ZB_HOUSE } zb_pattern;
typedef struct {
    zb_vec position, velocity, omega;
} zb_launch;
typedef struct {
    zb_vec center, velocity, omega, axis_body;
    double slip, friction, flare, absorbed;
} zb_sample;
typedef struct {
    size_t count;
    double angle, entry_y, exit_angle;
    unsigned mask;
    unsigned fallen;
    uint64_t digest;
} zb_result;

bool zb_build(const zb_design *design, zb_ball *ball);
bool zb_oil(zb_lane *lane, zb_pattern pattern, double length, double film);
double zb_mu(const zb_lane *lane, double x, double y);
bool zb_throw(const zb_ball *ball, zb_lane *lane, const zb_launch *launch,
              zb_sample *samples, size_t capacity, zb_result *result);
unsigned zbowllane_value(unsigned x);
#endif
