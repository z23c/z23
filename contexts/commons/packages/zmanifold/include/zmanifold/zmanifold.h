/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMANIFOLD_H
#define ZMANIFOLD_H

#include <stddef.h>
#include <stdint.h>

enum { ZM_FACE = 16, ZM_LIMIT = 2 * ZM_FACE };
typedef struct { double x, y, z; } zm_vec;
typedef struct { zm_vec origin, x, y, z; } zm_pose;
typedef struct { size_t count; zm_vec vertex[ZM_FACE]; } zm_face;
typedef struct {
    zm_vec a, b, normal, local_normal;
    double depth;
    uint64_t feature;
    double impulse, tangent[2];
} zm_contact;
typedef struct { size_t count; zm_contact point[4]; } zm_patch;
typedef struct { zm_vec centroid; double area, span; } zm_stats;

zm_pose zm_identity(void);
int zm_clip(const zm_face *ref, zm_pose a, const zm_face *incident, zm_pose b,
            zm_contact *out, size_t capacity);
bool zm_reduce(zm_patch *out, const zm_contact *points, size_t count);
bool zm_refresh(zm_patch *patch, zm_pose a, zm_pose b, double threshold);
bool zm_match(zm_patch *incoming, const zm_patch *cache, double radius);
bool zm_measure(const zm_patch *patch, zm_stats *stats);
uint64_t zm_digest(const zm_patch *patch);

#endif
