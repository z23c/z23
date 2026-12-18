/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhumanmesh/zhumanmesh.h"
#include <inttypes.h>
#include <stdio.h>

enum { MAX_VERTS = 16384, MAX_TRIS = 32768 };
static struct zhm_vertex verts[MAX_VERTS];
static struct zhm_tri tris[MAX_TRIS];

int main(void)
{
    struct zhm_params p;
    struct zhm_mesh m = {verts, tris, MAX_VERTS, MAX_TRIS, 0, 0};
    if (!zhm_default_params(&p) || !zhm_build_humanoid(&p, &m)
        || !zhm_validate_mesh(&m, p.height_m)) return 1;
    printf("vertices %" PRIu32 " triangles %" PRIu32 "\n", m.vert_count, m.tri_count);
    return 0;
}
