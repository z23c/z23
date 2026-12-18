// SPDX-License-Identifier: Apache-2.0
#ifndef ZGARMENT_H
#define ZGARMENT_H

#include <stdbool.h>
#include <stdint.h>

enum { ZGRM_POINTS = 256, ZGRM_LINKS = 2048, ZGRM_FACES = 512, ZGRM_CAPSULES = 32 };
typedef struct { double x, y, z; } zgrm_vec;
typedef struct {
    zgrm_vec x, v, target;
    double mass;
    bool pinned;
} zgrm_point;

enum zgrm_kind { ZGRM_EDGE, ZGRM_TETHER, ZGRM_BEND };
typedef struct {
    enum zgrm_kind kind;
    unsigned i, j, k, l; // Bend around i->j, opposite vertices k and l
    double rest, compliance;
} zgrm_link;
typedef struct { unsigned i, j, k; } zgrm_face;
typedef struct {
    zgrm_vec a, b, next_a, next_b;
    double radius, friction;
} zgrm_capsule;

typedef struct {
    unsigned count, links, faces, capsules, max_capsules;
    unsigned substeps, iterations;
    zgrm_vec gravity, wind, gust;
    double time, frequency, damping, drag, lift, strand_drag;
    zgrm_point point[ZGRM_POINTS];
    zgrm_link link[ZGRM_LINKS];
    zgrm_face face[ZGRM_FACES];
    zgrm_capsule capsule[ZGRM_CAPSULES];
} zgrm_world;

typedef struct {
    zgrm_point point[ZGRM_POINTS];
    zgrm_vec old[ZGRM_POINTS], force[ZGRM_POINTS];
    double lambda[ZGRM_LINKS];
} zgrm_work;

// Supply disjoint storage. Failure leaves world unchanged.
bool zgrm_step(zgrm_world *world, zgrm_work *work, double dt);
// Diagnostic fingerprint of time, positions and velocities.
uint64_t zgrm_digest(const zgrm_world *world);
#endif
