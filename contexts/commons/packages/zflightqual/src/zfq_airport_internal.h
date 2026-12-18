/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZFQ_AIRPORT_INTERNAL_H
#define ZFQ_AIRPORT_INTERNAL_H

#include "zflightqual/zflightqual.h"
#include "zaircraft/zaircraft.h"
#include "zcontrol/zcontrol.h"

#include <math.h>

enum { ZFQ_HZ = 50 };
static const double zfq_dt = 1.0 / ZFQ_HZ;

struct angles {
    double pitch, bank, heading;
};

static inline struct angles attitude(struct zair_quat q)
{
    return (struct angles){
        asin(2 * (q.x*q.z - q.w*q.y)),
        atan2(2 * (q.w*q.x + q.y*q.z), 1 - 2 * (q.x*q.x + q.y*q.y)),
        atan2(2 * (q.w*q.z + q.x*q.y), 1 - 2 * (q.y*q.y + q.z*q.z))
    };
}

static inline struct zct_pid pid(double kp, double ki, double kd, double lo, double hi)
{
    return (struct zct_pid){
        .kp = kp, .ki = ki, .kd = kd, .derivative_hz = 2, .tracking_rate = 5,
        .out_min = lo, .out_max = hi, .integral_min = lo, .integral_max = hi
    };
}

/* Hash octets in wire order, independent of padding and host byte order. */
static inline uint64_t mix(uint64_t hash, uint64_t word)
{
    for (int i = 0; i < 8; ++i) {
        hash ^= word & 255;
        hash *= UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

struct axis {
    double east, north;
};

struct route {
    const struct zfq_route_cfg *cfg;
    struct zair_params plane;
    struct zair_state state;
    struct zct_pid vertical, speed, bank, yaw;
    struct axis departure, arrival, course;
    double length, ground_speed, rotation, descent_start;
    enum zfq_phase phase;
    unsigned tick;
};

static inline double clamp(double value, double lo, double hi)
{
    return fmax(lo, fmin(hi, value));
}

static inline double along(struct axis a, double east, double north)
{
    return a.east * east + a.north * north;
}

static inline double lateral(struct axis a, double east, double north)
{
    return a.east * north - a.north * east;
}

static inline double smooth(double x)
{
    x = clamp(x, 0, 1);
    return x * x * (3 - 2 * x);
}

bool zfq_fly_step(struct route *r, double station, double ground,
                  struct zair_aero_out *sample);

#endif
