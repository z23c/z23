/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCF_INTERNAL_H
#define ZCF_INTERNAL_H
#include "zclothfem/zclothfem.h"
#include <math.h>
#include <stdint.h>

typedef zcf_vec V;
static inline V add(V a, V b) { return (V){a.x+b.x,a.y+b.y,a.z+b.z}; }
static inline V sub(V a, V b) { return (V){a.x-b.x,a.y-b.y,a.z-b.z}; }
static inline V mul(V a, double s) { return (V){a.x*s,a.y*s,a.z*s}; }
static inline double dot(V a, V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static inline double norm(V a) { return sqrt(dot(a,a)); }
static inline bool valid(V a) { return isfinite(a.x) && isfinite(a.y) && isfinite(a.z); }
static inline V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static inline V project(const zcf_node *a, V b)
{
    return (V){dot(a->S[0],b),dot(a->S[1],b),dot(a->S[2],b)};
}

typedef struct {
    const zcf_mesh *m;
    zcf_step step;
    bool product;
    double energy;
} Assembly;

bool zcf_assemble(Assembly *a);
#endif
