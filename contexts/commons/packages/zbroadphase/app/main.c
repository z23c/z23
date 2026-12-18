/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <zbroadphase/zbroadphase.h>
#include <stdio.h>

int main(void)
{
    zb_tree tree;
    zb_node nodes[3];
    if (!zb_init(&tree, nodes, 3, 0.1, 1)) return 1;
    zb_vec velocity = {{1,0,0}};
    zb_id a = zb_insert(&tree, (zb_box){{0,0,0},{1,1,1}}, velocity);
    zb_id b = zb_insert(&tree, (zb_box){{2,0,0},{3,1,1}}, (zb_vec){0});
    if (a.slot == ZB_NONE || b.slot == ZB_NONE) return 1;
    printf("Before motion %zu\n", zb_pairs(&tree, NULL, 0));
    if (zb_move(&tree, a, (zb_box){{1,0,0},{2,1,1}}, velocity) != ZB_CONTAINED)
        return 1;
    printf("After motion %zu\n", zb_pairs(&tree, NULL, 0));
    return 0;
}
