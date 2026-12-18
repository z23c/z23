/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPTC_INTERNAL_H
#define ZPTC_INTERNAL_H

#include "zparticle/zparticle.h"

#include <stdbool.h>

/* One caller buffer, for overlap checks. */
typedef struct {
    const void *base;
    size_t bytes;
} zptc_span;

#define ZPTC_POOL_SPANS 12

/* A particle in flight: p(t) = p + (v + c) t + a t^2 / 2. */
typedef struct {
    double p[3];
    double v[3];
    double a[3];
    double c[3];
} zptc_motion;

bool zptc_finite_all(const float *values, size_t count);
bool zptc_spans_disjoint(const zptc_span *spans, size_t count);
void zptc_pool_spans(const zptc_pool *pool, zptc_span out[ZPTC_POOL_SPANS]);
zptc_status zptc_desc_check(const zptc_emitter_desc *desc);
/* Unchecked spawn for validated inputs; returns the number spawned. */
size_t zptc_spawn(zptc_pool *pool, const zptc_emitter_desc *desc,
                  zptc_emitter_state *state, size_t count);
zptc_status zptc_forces_check(const zptc_forces *forces);
/* Fill motion->a and motion->c from the fields, and damp over seconds. */
void zptc_fields(const zptc_forces *forces, double seconds, zptc_motion *motion);
zptc_status zptc_colliders_check(const zptc_world *world);
/* Advance p and v by seconds. Returns the inward impact speed, or -1. */
double zptc_advance(const zptc_world *world, double seconds,
                    zptc_motion *motion, double contact[3]);

#endif
