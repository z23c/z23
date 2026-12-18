/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPATHFIND_H
#define ZPATHFIND_H
#include <stddef.h>

typedef struct { double x, y; } zp_point;
typedef struct { zp_point left, right; } zp_portal;
typedef struct {
    size_t width, height;
    const unsigned char *walls;
} zp_grid;
typedef struct {
    double cost, priority;
    size_t parent, slot, item;
    bool closed;
} zp_node;
typedef struct {
    double cost;
    zp_point direction;
    size_t queued;
} zp_flow;

typedef enum { ZP_ASTAR, ZP_THETA } zp_mode;

/* Grid indices are row-major. Integer coordinates denote cell centers. */
bool zp_visible(zp_grid grid, size_t a, size_t b);
bool zp_clear(zp_grid grid, const size_t *path, size_t count);
double zp_length(zp_grid grid, const size_t *path, size_t count);
size_t zp_search(zp_grid grid, size_t start, size_t goal, zp_mode mode,
                 zp_node *nodes, size_t capacity, size_t *path, size_t limit);

size_t zp_funnel(zp_point start, zp_point end, const zp_portal *portals,
                 size_t count, zp_point *path, size_t limit);

bool zp_integrate(zp_grid grid, const size_t *goals, size_t count,
                  zp_flow *field, size_t capacity);
bool zp_steer(zp_grid grid, const zp_flow *field, size_t capacity,
              zp_point position, zp_point *velocity);
#endif
