/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPLINEIK_H
#define ZSPLINEIK_H

#include <stddef.h>

typedef struct { double x, y, z; } zsi_vec;
typedef struct { zsi_vec p, q, m, n; } zsi_cubic;
typedef struct { zsi_vec p, d1, d2; double curvature; } zsi_sample;
typedef struct { zsi_cubic curve; double end; } zsi_span;
typedef struct { zsi_vec p, t, n, b; } zsi_frame;
typedef struct { zsi_frame frame; double u; } zsi_joint;

/* Hermite endpoint derivatives are with respect to local u in [0,1]. */
zsi_cubic zsi_hermite(zsi_vec p, zsi_vec q, zsi_vec m, zsi_vec n);
bool zsi_catmull(zsi_vec a, zsi_vec p, zsi_vec q, zsi_vec b, zsi_cubic *out);
bool zsi_eval(zsi_cubic c, double u, zsi_sample *out);

/* Build once, then keep the n spans unchanged. Global u = span index + local u. */
bool zsi_build(const zsi_cubic *curves, size_t n, zsi_span *table, size_t capacity);
bool zsi_inverse(const zsi_span *table, size_t n, double s, double *u);
bool zsi_at(const zsi_span *table, size_t n, double u, zsi_sample *out);

/* Pass the preceding untwisted frame to transport. Angles are radians. */
bool zsi_start(zsi_sample point, zsi_vec up, zsi_frame *out);
bool zsi_transport(zsi_frame previous, zsi_sample next, zsi_frame *out);
bool zsi_twist(zsi_frame frame, double angle, zsi_frame *out);

/* bones positive lengths require bones+1 joints. Twist follows cumulative bone length. */
bool zsi_chain(const zsi_span *table, size_t n, const double *lengths, size_t bones,
               zsi_vec up, double twist, zsi_joint *joints, size_t capacity);

#endif
