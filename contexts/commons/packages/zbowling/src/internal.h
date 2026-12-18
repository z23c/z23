// SPDX-License-Identifier: Apache-2.0
#ifndef ZBWL_INTERNAL_H
#define ZBWL_INTERNAL_H
#include <math.h>
#include <stddef.h>
#include <zbowling/zbowling.h>

typedef zbwl_body Body;
typedef zbwl_lane Lane;

typedef struct {
    double x, y, z;
} V;

static const double tick = 1. / 480, radius = .109, deg = .017453292519943295;
static const V up = {0, 1, 0};

static inline V read3(const double *p) {
    return (V){p[0], p[1], p[2]};
}

static void put(double *p, V a) {
    p[0] = a.x;
    p[1] = a.y;
    p[2] = a.z;
}

static inline V mul(V a, double s) {
    return (V){a.x * s, a.y * s, a.z * s};
}

static inline V add(V a, V b) {
    return (V){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline V sub(V a, V b) {
    return add(a, mul(b, -1));
}

static inline double dot(V a, V b) {
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline V cross(V a, V b) {
    return (V){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}

static inline double norm(V a) {
    return sqrt(dot(a, a));
}

static inline V rotate(const Body *b, V a, double sign) {
    V q = read3(b->quat + 1);
    return add(a, mul(cross(q, add(cross(q, a), mul(a, sign * b->quat[0]))), 2));
}

static inline bool between(double x, double a, double b) {
    return x >= a && x <= b;
}
void zbwl_spin(Body *b);
void zbwl_floor_half(Lane *l);
void zbwl_push(Body *b, V r, V j);
double zbwl_compliance(const Body *b, V r, V n);
#endif
