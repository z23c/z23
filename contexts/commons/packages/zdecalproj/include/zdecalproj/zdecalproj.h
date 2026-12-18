/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDECALPROJ_H
#define ZDECALPROJ_H

#include <stddef.h>

typedef struct { double x, y, z; } zdp_vec3;
typedef struct {
    zdp_vec3 position[3], normal[3];
} zdp_triangle;

typedef struct {
    zdp_vec3 center, right, up, forward;
    double half_extent[3];
    double cos_angle_cutoff, normal_offset, depth_fade;
} zdp_box;

typedef struct {
    zdp_vec3 position, normal;
    double u, v, alpha;
} zdp_vertex;

/* Counts and capacity are in vertices for the output triangle list.
   All four storage ranges must be separate. Failure leaves output intact. */
bool zdecalproj_project(const zdp_box *box, const zdp_triangle *mesh,
                        size_t triangles, zdp_vertex *out, size_t capacity,
                        size_t *count);

#endif
