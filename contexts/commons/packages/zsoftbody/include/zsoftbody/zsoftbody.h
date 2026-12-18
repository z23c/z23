/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSOFTBODY_H
#define ZSOFTBODY_H
#include <stddef.h>

typedef struct { double x, y, z; } zs_vec;
typedef struct { zs_vec x, v; double inv_mass; } zs_node;
typedef struct { size_t a, b, c; } zs_face;
typedef enum { ZS_STRETCH, ZS_BEND, ZS_TET, ZS_PRESSURE } zs_kind;
typedef struct {
    zs_kind kind;
    size_t id[4];
    double rest, compliance, lambda;
    zs_vec bend_lambda;
} zs_rule;

typedef struct { zs_vec x, v, old, gradient; } zs_work;
typedef struct {
    zs_node *nodes;
    size_t count;
    zs_rule *rules;
    size_t constraints;
    const zs_face *faces;
    size_t triangles;
    zs_work *work;
    size_t capacity;
    zs_vec gravity;
    double pressure, damping, friction, floor_y;
    bool ground;
} zs_world;

typedef struct {
    double kinetic, potential, volume;
    size_t inverted;
} zs_report;

/* The arrays must be disjoint. A failed step leaves positions and velocities intact.
   Work entries and multipliers are scratch. Zero inverse mass fixes a node. */
bool zs_step(const zs_world *world, double dt, unsigned substeps, unsigned iterations);
bool zs_measure(const zs_world *world, zs_report *out);
#endif
