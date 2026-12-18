/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbvhbuild/zbvhbuild.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zb_tri mesh[] = {
        {{{0,0,0}}, {{1,0,0}}, {{1,1,0}}},
        {{{0,0,0}}, {{1,1,0}}, {{0,1,0}}}
    };
    zb_node nodes[3];
    uint32_t ids[2];
    zb_tree tree;
    if (!zb_build(&tree, mesh, 2, nodes, 3, ids, 2)) return 1;
    zb_ray ray = {{{0.5,0.5,1}}, {{0,0,-1}}, 0, 2};
    zb_hit hit = zb_closest(&tree, ray);
    if (!hit.hit) return 1;
    printf("cost %.2f, triangle %" PRIu32 ", t %.2f, digest %016" PRIx64 "\n",
           tree.cost, hit.prim_id, hit.t, zb_digest(&tree, &ray, 1));
    return 0;
}
