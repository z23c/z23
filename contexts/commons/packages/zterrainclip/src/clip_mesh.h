/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTC_CLIP_MESH_H
#define ZTC_CLIP_MESH_H

#include "ztc_internal.h"

struct ztc_point {
    unsigned x, z;
};

struct ztc_triangle {
    struct ztc_point point[3];
};

struct ztc_point ztc_stitch(unsigned end, bool stitched, struct ztc_point p);
struct ztc_triangle ztc_cell_triangle(unsigned x, unsigned z, unsigned half);
int ztc_triangle_area(struct ztc_triangle triangle);
struct ztc_triangle ztc_stitch_triangle(unsigned end, bool stitched,
                                       struct ztc_triangle triangle);

#endif
