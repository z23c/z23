/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBEAMFEM_H
#define ZBEAMFEM_H

#include <stddef.h>

enum {
    ZB_X = 1, ZB_Y = 2, ZB_Z = 4, ZB_PIN = 7,
    ZB_RX = 8, ZB_RY = 16, ZB_RZ = 32, ZB_FIXED = 63
};

typedef struct {
    double xyz[3], load[6];
    unsigned restraints;
} zb_node;

typedef struct {
    size_t a, b;
    double E, G, A, J, Iy, Iz;
    double cy, cz, K, yield;
    double local_y[3];
    bool truss, removed;
} zb_member;

typedef struct {
    double end[12], axial, normal, mises, critical;
    double yield_ratio, buckling_ratio;
    bool yielded, buckled;
} zb_result;

typedef enum { ZB_OK, ZB_INVALID, ZB_SINGULAR, ZB_RANGE, ZB_CONVERGENCE } zb_status;

size_t zb_workspace(size_t nodes);
zb_status zb_solve(const zb_node *nodes, size_t count,
                   const zb_member *members, size_t total,
                   double *work, size_t doubles,
                   zb_result *results, size_t capacity);

#endif
