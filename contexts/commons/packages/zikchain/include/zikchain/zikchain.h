/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIKCHAIN_H
#define ZIKCHAIN_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zik_vec;
typedef struct { double w; zik_vec v; } zik_quat;
typedef struct {
    double residual;
    uint64_t digest;
    unsigned iterations;
} zik_result;

typedef enum { ZIK_FREE, ZIK_CONE, ZIK_HINGE } zik_kind;
typedef struct {
    size_t parent;
    zik_vec position, target;
    bool driven;
    zik_kind kind;
    double swing, low, high, twist;
    zik_quat frame;
    /* Solver workspace */
    double length;
    size_t votes;
    zik_vec sum, best;
    zik_quat saved;
} zik_node;

bool zik_fabrik(zik_node *nodes, size_t count, size_t capacity,
                unsigned steps, double tolerance, zik_result *out);

typedef struct {
    zik_vec axis, link;
    double angle, rest, low, high;
    /* Solver workspace */
    zik_vec pivot, world_axis;
    double column[6], delta, previous;
} zik_joint;

typedef struct {
    zik_vec position;
    zik_quat orientation;
    double orientation_weight, damping, bias, tolerance;
    unsigned steps;
} zik_goal;

bool zik_dls(zik_joint *arm, size_t count, size_t capacity,
             const zik_goal *goal, zik_result *out);
#endif
