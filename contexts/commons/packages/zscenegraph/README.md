# zscenegraph

A standalone ISO C23 hierarchical transform package using double-precision
translation, normalized `xyzw` quaternions, and positive non-uniform scale.
The caller supplies all node and traversal storage. Hierarchies may contain
multiple roots and are traversed without recursion.

## Setup and handles

```c
zsg_scene scene;
zsg_node nodes[64];
uint32_t traversal[64];
if (!zsg_init(&scene, nodes, 64, traversal, 64))
    return 1;

zsg_handle root, child;
if (!zsg_node_create(&scene, ZSG_HANDLE_NULL, &root) ||
    !zsg_node_create(&scene, root, &child))
    return 1;
```

The traversal array must have at least the node capacity. The scene, node
array, and traversal array must not overlap. Handles contain a slot index and
generation. Destroying a node destroys its subtree; reused slots receive a new
generation. A generation-wrap retires the slot.

## Transforms and reparenting

```c
zsg_trs local = zsg_trs_identity();
local.translation = (zsg_vec3){{2.0, 0.0, 1.0}};
local.scale = (zsg_vec3){{2.0, 3.0, 4.0}};
if (!zsg_set_local(&scene, child, &local) ||
    !zsg_update_transforms(&scene))
    return 1;

zsg_mat4 world;
if (!zsg_get_world(&scene, child, &world))
    return 1;
```

World matrices are row-major affine matrices. Each world matrix is the parent
world matrix multiplied by the local matrix. Transform edits mark the edited
subtree and the aggregation path to its root. Updates visit only marked paths;
clean nodes perform no matrix arithmetic. Querying a pending world matrix
fails rather than returning stale data.

`zsg_node_reparent` accepts `ZSG_REPARENT_PRESERVE_LOCAL` or
`ZSG_REPARENT_PRESERVE_WORLD`. A null handle makes the node a root. Direct and
multi-hop ancestry cycles are rejected before any edit. Preserve-world mode
requires current input matrices and computes a new local TRS through the
inverse parent matrix. Singular inverses, pending transforms, and results with
shear or reflection are rejected without changing links or local transforms.
Positive scales and unit rotations cannot represent those cases.

## Camera-relative conversion

```c
double origin[3] = {10000000.0, -2000000.0, 3000000.0};
zsg_gpu_mat4 gpu;
if (!zsg_camera_matrix(&scene, child, origin, &gpu))
    return 1;
```

The output is column-major and single precision. Translation subtraction is
performed in double precision before conversion. Linear values and relative
translations must fit the destination range. Camera orientation is identity;
apply a separate view rotation when needed.

## Hierarchical bounds and digest

A node has an optional local `zsg_aabb`. Use `zsg_aabb_empty()` for no local
volume. `zsg_set_local_bounds` validates ordered finite endpoints.
`zsg_update_bounds` transforms local corners and combines child volumes in
postorder along marked paths. The resulting world volume includes the node's
own volume and every descendant volume. Empty results have `valid == false`.

`zsg_digest` hashes live handles, parent links, local and world transforms, and
local and world bounds in slot order using explicit integer byte order. It
excludes traversal state and update counters. Update transforms and bounds
first when a digest of current derived values is needed.
`zsg_get_stats` reports the number of matrix and bounds recomputations.

## Build and verify

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zscenegraph.c src/zsg_decompose.c src/zsg_math.c src/zsg_query.c \
  src/zsg_update.c tests/test_zscenegraph.c -lm -o zscenegraph-test
./zscenegraph-test

cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zscenegraph.c src/zsg_decompose.c src/zsg_math.c src/zsg_query.c \
  src/zsg_update.c app/main.c -lm -o zscenegraph-demo
./zscenegraph-demo
```

The tests cover an analytical eight-level chain, clean-subtree skipping,
cycle rejection, both reparent modes, large-origin conversion, hierarchical
bounds, stale handles, capacity limits, invalid numbers, arithmetic overflow,
input aliases, empty scenes, and repeatable digests.

## License

Apache-2.0. See `LICENSE`.
