/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zobjmesh/zobjmesh.h"

#include <stdio.h>

static const char OBJ[] =
    "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\n"
    "vt 0 0\nvt 1 0\nvt 1 1\nvt 0 1\n"
    "usemtl flat\n"
    "f 1/1 2/2 3/3 4/4\n";

int main(void)
{
    static float pos[32 * 3], uv[32 * 2], nrm[8 * 3];
    static double smooth[32 * 3];
    static zom_corner corners[64];
    static zom_vertex verts[64];
    static uint32_t index[64];
    static zom_material mats[4];
    static zom_group groups[4];
    zom_buffers b = {
        .pos = pos, .pos_cap = 32, .uv = uv, .uv_cap = 32, .nrm = nrm,
        .nrm_cap = 8, .smooth = smooth, .corners = corners, .corner_cap = 64,
        .verts = verts, .vert_cap = 64, .index = index, .index_cap = 64,
        .materials = mats, .material_cap = 4, .groups = groups, .group_cap = 4,
    };
    zom_mesh m;
    size_t mc = 0;
    int st = zom_parse_obj(OBJ, sizeof OBJ - 1, &b, &mc, &m);
    if (st != ZOM_OK) {
        fprintf(stderr, "zobjmesh: %s\n", zom_status_text(st));
        return 1;
    }
    printf("vertices=%zu triangles=%zu materials=%zu\n", m.vertices,
           m.indices / 3, m.materials);
    return 0;
}
