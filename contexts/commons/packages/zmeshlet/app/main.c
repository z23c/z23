/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshlet/zmeshlet.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const struct zmsh_vec3 positions[] = {{-1,-1,0}, {1,-1,0}, {1,1,0}, {-1,1,0}};
    const uint32_t indices[] = {0,1,2, 0,2,3};
    const struct zmsh_frustum view = {.planes = {
        {1,0,0,4}, {-1,0,0,4}, {0,1,0,4}, {0,-1,0,4}, {0,0,1,4}, {0,0,-1,4}
    }};
    struct zmsh_meshlet mesh[2];
    struct zmsh_indirect_cmd draws[2];
    uint32_t ids[6], n, vertices, bytes, count;
    uint8_t local[6];
    if (!zmsh_build_meshlets(positions, 4, indices, 6, 64, 124, mesh, 2,
                             ids, 6, local, 6, &n, &vertices, &bytes)) return 1;
    if (!zmsh_select_lod_cut(mesh, n, (struct zmsh_vec3){0,0,5}, 500, 1,
                             &view, draws, 2, &count) || count != 1) return 1;
    printf("%" PRIu32 " meshlet, %" PRIu32 " vertices, %" PRIu32 " indices, "
           "radius %.6f, %" PRIu32 " draw\n", n, vertices, draws[0].index_count,
           mesh[0].bounds_radius, count);
    const struct zml_cluster_view cluster = {positions, 4, ids, vertices, local, bytes / 3};
    struct zml_bounds bounds;
    struct zml_packed_meshlet packed;
    uint64_t words[4];
    uint8_t triangles[6];
    if (!zml_compute_bounds(&cluster, &bounds) ||
        !zml_pack_meshlet(&cluster, positions, &packed, words, 4, triangles, 6)) return 1;
    _Alignas(double) unsigned char scratch[1024];
    uint32_t coarse[6];
    struct zml_simplify_result lod;
    if (!zml_simplify(positions, 4, indices, 6, 1, scratch, sizeof scratch,
                      coarse, 6, &lod)) return 1;
    printf("front %d, back %d, %zu packed bytes, %" PRIu32 " coarse indices\n",
           zml_cone_visible(&bounds.cone, (struct zmsh_vec3){0,0,5}),
           zml_cone_visible(&bounds.cone, (struct zmsh_vec3){0,0,-5}),
           zml_packed_bytes(vertices, bytes / 3), lod.index_count);
    return 0;
}
