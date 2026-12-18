/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLIPFLUID_H
#define ZFLIPFLUID_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    double mass, x[3], v[3], c[3][3];
} zff_particle;

typedef struct {
    double mass, v[3], old[3];
} zff_node;

typedef struct {
    unsigned dim;
    size_t extent[3];
    double dx;
    zff_node *nodes;
    size_t capacity;
} zff_grid;

typedef struct {
    size_t index;
    double weight, offset[3], gradient[3];
} zff_sample;

typedef struct {
    double linear[3], angular[3], energy;
    uint64_t digest;
} zff_stats;

/* Returns 3^dim samples, or zero on invalid input. */
size_t zff_kernel(zff_grid g, const double x[3], zff_sample *out, size_t capacity);
bool zff_p2g(zff_grid g, zff_particle *p, size_t count);
bool zff_g2p(zff_grid g, zff_particle *p, size_t count, double flip, double apic);
bool zff_advect(zff_grid g, zff_particle *p, size_t count, double dt);
bool zff_measure(zff_grid g, const zff_particle *p, size_t count, zff_stats *out);
#endif
