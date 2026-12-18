// SPDX-License-Identifier: Apache-2.0
#ifndef ZBOWL_INTERNAL_H
#define ZBOWL_INTERNAL_H

#include <zbowl/zbowl.h>
#include <math.h>

#define ZB_WIDTH 1.054
#define ZB_LENGTH 18.288

static inline zb_vec add(zb_vec a, zb_vec b)
{
    return (zb_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zb_vec scale(zb_vec a, double k)
{
    return (zb_vec){a.x * k, a.y * k, a.z * k};
}

static inline double dot(zb_vec a, zb_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline zb_vec cross(zb_vec a, zb_vec b)
{
    return (zb_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}

static inline double norm(zb_vec a)
{
    return sqrt(dot(a, a));
}

static inline bool valid(zb_vec a)
{
    return isfinite(dot(a, a));
}

static inline zb_vec mul(zb_tensor t, zb_vec v)
{
    double r[3];
    for (int i = 0; i < 3; ++i)
        r[i] = t.a[i][0] * v.x + t.a[i][1] * v.y + t.a[i][2] * v.z;
    return (zb_vec){r[0], r[1], r[2]};
}

bool zb_valid_ball(const zb_ball *b);
bool zb_valid_state(const zb_state *s);
void zb_transfer(zb_lane *lane, zb_state *s, zb_vec position, int ring, double dt);

#endif
