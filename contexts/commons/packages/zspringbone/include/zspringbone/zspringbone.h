/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPRINGBONE_H
#define ZSPRINGBONE_H

#include <stdbool.h>
#include <stddef.h>

#define ZSB_MAX_BONES 64
#define ZSB_MAX_BODIES 32

typedef struct { double x, y, z; } zsb_vec;
typedef struct { zsb_vec origin, xyz; double w; } zsb_pose;
typedef struct { zsb_vec axis; double length, cone; } zsb_bone;
typedef struct { zsb_vec a, b; double radius; } zsb_body;
typedef struct {
    zsb_pose parent;
    zsb_vec gravity, wind;
    double dt, time, frequency, turbulence;
    double stiffness, drag, inertia, max_lag;
} zsb_frame;

typedef struct {
    size_t count;
    double last_dt;
    zsb_pose parent;
    zsb_bone bones[ZSB_MAX_BONES];
    zsb_vec point[ZSB_MAX_BONES + 1], previous[ZSB_MAX_BONES + 1];
} zsb_chain;

typedef enum { ZSB_OK, ZSB_INVALID, ZSB_BLOCKED } zsb_result;

/* Unit quaternion and unit rest axes in parent space. Cone angles in radians. */
zsb_result zsb_init(zsb_chain *chain, zsb_pose parent,
                    const zsb_bone *bones, size_t count);
/* Equal body endpoints describe a sphere. Failure preserves the chain. */
zsb_result zsb_step(zsb_chain *chain, const zsb_frame *frame,
                    const zsb_body *bodies, size_t count);

#endif
