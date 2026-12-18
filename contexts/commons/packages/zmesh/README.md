# zmesh

Procedural triangle meshes in ISO C23. No heap allocation and no
dependencies beyond libc and libm. The caller owns the vertex array and
the index array.

A vertex is twelve floats: position xyz, normal xyz, uv, and tangent
xyzw. Tangent w is the handedness, either -1 or +1.

## Generators

`zmesh_gen_box` writes 24 vertices and 36 indices, six faces with
distinct normals. `zmesh_gen_uv_sphere` writes
`(stacks - 1) * slices + 2` vertices and `(stacks - 1) * slices * 6`
indices, with one shared pole at each end and a wrapped seam. `zmesh_gen_cylinder` is a capped tube along Y.
`zmesh_gen_plane` is an XZ grid. `zmesh_gen_torus` wraps both rings.

Counts that overflow `uint32_t` or exceed the caller capacities fail
closed and leave the buffer counts unchanged. Non-finite or non-positive
sizes are rejected.

## Processing

`zmesh_compute_normals` writes area-weighted smooth normals.
`zmesh_compute_tangents` accumulates UV tangents, orthogonalizes them
against the normals, and stores handedness in `tan[3]`.
`zmesh_compute_bounds` returns the AABB and a bounding sphere centered
on that box, computed in double, and rejects a non-finite float result.
`zmesh_weld_vertices` merges positions that quantize to
the same epsilon cell and rewrites indices. `zmesh_simplify_lod` welds
on a coarser grid only when `ratio` is below 1. Every ratio, including 1,
drops non-manifold triangles and keeps a deterministic manifold prefix
of at most `triangle_count * ratio` triangles.

Every call returns 0 or -1.

## Digest

`zmesh_digest` is FNV-1a over the live vertices and indices. The same
mesh bytes produce the same value on every host with IEEE-754 float32.

## Build

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -I include src/zmesh.c tests/test_zmesh.c -lm
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -I include src/zmesh.c app/main.c -lm
```

The demo prints triangle counts for a box, a sphere, and a torus, then
LOD0 through LOD2 of the sphere, then a digest.

## License

Apache-2.0. See `LICENSE`.
