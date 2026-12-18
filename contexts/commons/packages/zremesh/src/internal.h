/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZR_INTERNAL_H
#define ZR_INTERNAL_H
#include "zremesh/zremesh.h"
#include <math.h>

typedef zr_point vec;
typedef struct {
    unsigned a, b, c, d, left, right;
    double length;
} edge;

typedef struct {
    edge e[ZR_EDGES + 1];
    uint16_t id[ZR_VERTICES][ZR_VERTICES];
    unsigned count, degree[ZR_VERTICES];
    bool boundary[ZR_VERTICES], fixed[ZR_VERTICES];
} graph;

static inline vec sub(vec a, vec b) { return (vec){a.x - b.x, a.y - b.y, a.z - b.z}; }

static inline vec add(vec a, vec b) { return (vec){a.x + b.x, a.y + b.y, a.z + b.z}; }

static inline vec scale(vec a, double t) { return (vec){a.x * t, a.y * t, a.z * t}; }

static inline double dot(vec a, vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }

static inline double norm(vec a) { return sqrt(dot(a, a)); }

static inline vec cross(vec a, vec b)
{
    return (vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}

static inline vec normal(const zr_mesh *m, zr_face f)
{
    vec a = m->p[f.v[0]];
    return cross(sub(m->p[f.v[1]], a), sub(m->p[f.v[2]], a));
}

static inline bool has(zr_face f, unsigned a) { return f.v[0] == a || f.v[1] == a || f.v[2] == a; }

bool zr_graph(const zr_mesh *m, graph *g);
void zr_measure(const zr_mesh *m, const graph *g, zr_quality *q);
#endif
