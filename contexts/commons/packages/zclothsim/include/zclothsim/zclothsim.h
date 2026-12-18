/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCLOTHSIM_H
#define ZCLOTHSIM_H

#include <stddef.h>

enum { ZC_POINTS = 256, ZC_LINKS = 1536, ZC_FACES = 512, ZC_FOLDS = 768 };
enum { ZC_WARP, ZC_WEFT, ZC_SHEAR, ZC_SEAM, ZC_KINDS };

typedef struct { double x, y, z; } zc_vec;
typedef struct { zc_vec p, v; double inv_mass; } zc_point;
typedef struct { size_t a, b, kind; double rest, lambda; } zc_link;
typedef struct { size_t a, b, c; } zc_face;
typedef struct { size_t id[4]; double rest, compliance, lambda; } zc_fold;
typedef struct { bool valid; double angle; zc_vec gradient[4]; } zc_angle;

typedef struct {
    size_t points, links, faces, folds;
    zc_point point[ZC_POINTS];
    zc_link link[ZC_LINKS];
    zc_face face[ZC_FACES];
    zc_fold fold[ZC_FOLDS];
    zc_vec gravity, wind;
    double compliance[ZC_KINDS];
    double drag, lift, damping, thickness, friction;
} zc_cloth;

/* Directed edge a to b, opposite vertices c and d. Flat is zero radians. */
zc_angle zc_dihedral(zc_vec a, zc_vec b, zc_vec c, zc_vec d);
/* Advance dt seconds. On failure the input remains unchanged. */
bool zc_step(zc_cloth *cloth, double dt, unsigned substeps, unsigned iterations);
#endif
