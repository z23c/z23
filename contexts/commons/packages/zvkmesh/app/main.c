/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <stdio.h>
#include <zvkmesh/zvkmesh.h>

int main(void)
{
    printf("VK_EXT_mesh_shader reference: %u task lanes, %u vertices, "
           "%u primitives, %zu-byte indirect command\n",
           ZVKMS_TASK_LANES, ZVKMS_MAX_VERTS, ZVKMS_MAX_PRIMS,
           sizeof(struct zvkm_indirect_cmd));
    return 0;
}
