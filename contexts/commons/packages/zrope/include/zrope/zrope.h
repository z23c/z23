/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROPE_H
#define ZROPE_H

#include <stdbool.h>
#include <stddef.h>

typedef struct { double x, y; } zr_vec;
typedef struct { double a, x0, y0; } zr_curve;

bool zr_catenary(zr_vec left, zr_vec right, double length, size_t count,
                 zr_vec *points, size_t capacity, zr_curve *curve);
bool zr_capstan(double load, double mu, double radians, double *hold);
bool zr_pulley(size_t strands, double efficiency, double *advantage);

typedef struct {
    zr_vec position, velocity;
    double payload;
    bool fixed;
    double rest, tension;
    bool broken;
    /* Projection workspace */
    zr_vec predicted;
    double weight, stretch, bend;
} zr_node;

typedef struct {
    double young, area, density, rigidity, snap_tension;
    bool inextensible;
} zr_material;

typedef struct { double length, speed; } zr_drum;

bool zr_winch(zr_drum *drum, double target_speed, double acceleration,
              double dt, double max_delta);
bool zr_step(zr_node *nodes, size_t capacity, size_t count, zr_material material,
             zr_vec gravity, double dt, unsigned iterations);

#endif
