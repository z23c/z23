/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBLENDSHAPE_H
#define ZBLENDSHAPE_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zb_vec;
typedef struct { zb_vec position, normal; } zb_vertex;
typedef struct { size_t index; zb_vertex offset; } zb_delta;
typedef enum { ZB_PRODUCT, ZB_MIN } zb_mode;
typedef struct {
    const zb_delta *deltas;
    size_t count;
    const size_t *drivers;
    size_t arity;
    zb_mode mode;
} zb_shape;

typedef struct {
    size_t channel;
    double start, peak, end, strength;
} zb_cue;

typedef struct { double yaw, pitch, closure; } zb_eye;
typedef struct { zb_eye left, right; } zb_eyes;

/* All spans are borrowed. Outputs must be disjoint from inputs.
   Discard output on false. Base normals must be unit length. */
bool zb_compose(const zb_vertex *base, size_t vertices,
                const zb_shape *shapes, size_t count,
                const double *weights, size_t channels,
                zb_vertex *out, size_t capacity);
bool zb_visemes(const zb_cue *cues, size_t count, double time,
                double *weights, size_t channels);

/* Eye midpoint origin, +Z forward, +Y up, angles in degrees.
   For z <= 0 both eyes aim at yaw 0 if |x| <= 1e-12, otherwise
   copysign(35, x), using the target x relative to the midpoint.
   A target coincident with either eye is invalid.
   Sample from fixed initial angles over normalized progress [0,1].
   Blink time in seconds from onset, negative for idle. */
bool zb_track(zb_eyes initial, zb_vec target, double separation,
              double progress, double blink_time, zb_eyes *out);
bool zb_digest(const zb_vertex *mesh, size_t count, zb_eyes eyes, uint64_t *out);

#endif
