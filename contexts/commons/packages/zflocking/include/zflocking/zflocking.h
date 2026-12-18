/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLOCKING_H
#define ZFLOCKING_H
#include <stddef.h>
#include <stdint.h>

enum { ZF_MAX = 128, ZF_BUCKETS = 257 };
typedef struct { double x, y, z; } zf_vec;
typedef struct {
    zf_vec position, velocity, goal, offset;
    double radius;
} zf_agent;

typedef struct {
    double dt, speed, horizon, response, bias;
} zf_motion;

typedef struct {
    zf_vec low, high;
    double range, view_cos, separation, alignment, cohesion, containment, acceleration;
} zf_flock;

typedef struct {
    zf_vec a, b;
    double radius;
} zf_obstacle;

typedef struct { zf_vec normal; double bound; } zf_plane;
typedef struct {
    zf_agent next[ZF_MAX];
    int head[ZF_BUCKETS], link[ZF_MAX], cell[ZF_MAX][3];
    zf_plane planes[2 * ZF_MAX], projected[2 * ZF_MAX];
    size_t fallbacks;
} zf_workspace;

bool zf_boids(zf_workspace *work, zf_agent *agents, size_t count,
              zf_motion motion, zf_flock flock);
bool zf_orca(zf_workspace *work, zf_agent *agents, size_t count,
             zf_motion motion, unsigned dimensions,
             const zf_obstacle *obstacles, size_t total);
uint64_t zf_digest(uint64_t seed, const zf_agent *agents, size_t count);
unsigned zflocking_value(unsigned x);
#endif
