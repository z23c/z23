/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zscenegraph/zscenegraph.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zsg_scene scene;
    zsg_node nodes[4];
    uint32_t traversal[4];
    if (!zsg_init(&scene, nodes, 4, traversal, 4)) return 1;
    zsg_handle world, object;
    if (!zsg_node_create(&scene, ZSG_HANDLE_NULL, &world) ||
        !zsg_node_create(&scene, world, &object)) return 1;
    zsg_trs local = zsg_trs_identity();
    local.translation = (zsg_vec3){{1.0e7, -2.0e6, 3.0e6}};
    if (!zsg_set_local(&scene, world, &local)) return 1;
    local.translation = (zsg_vec3){{1.25, 0.0, 0.0}};
    local.scale = (zsg_vec3){{2.0, 2.0, 2.0}};
    zsg_aabb bounds = {{-0.5, -0.5, -0.5}, {0.5, 0.5, 0.5}, true};
    if (!zsg_set_local(&scene, object, &local) ||
        !zsg_set_local_bounds(&scene, object, &bounds) ||
        !zsg_update_transforms(&scene) || !zsg_update_bounds(&scene)) return 1;
    double origin[3] = {1.0e7, -2.0e6, 3.0e6};
    zsg_gpu_mat4 gpu;
    zsg_aabb world_bounds;
    uint64_t digest;
    if (!zsg_camera_matrix(&scene, object, origin, &gpu) ||
        !zsg_get_world_bounds(&scene, world, &world_bounds) ||
        !zsg_digest(&scene, &digest)) return 1;
    printf("relative: %.6f %.6f %.6f\n", gpu.m[12], gpu.m[13], gpu.m[14]);
    printf("bounds x: %.6f %.6f\n", world_bounds.min[0], world_bounds.max[0]);
    printf("digest: %016" PRIx64 "\n", digest);
    return 0;
}
