# zmeshlet

A standalone ISO C23 meshlet builder, visibility test and indexed draw selector.
Link with the standard math library. The demo builds a quad and emits one draw.

```sh
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -Iinclude src/*.c tests/test_zmeshlet.c -lm -o test
./demo
./test
```

## Buffer contract

Supply distinct typed arrays and count pointers. Capacities count elements.
The builder accepts a nonempty triangle list, 3–64 vertices and 1–124 triangles
per cluster. It preserves triangle order and winding, assigning local indices
in first-use order. Worst-case storage is one meshlet per triangle and one
entry per input index in each of the two index arrays. Failure zeros returned
counts or visibility and clears any written prefix. Unused storage is untouched.

Bind the byte indices as an unsigned 8-bit index buffer and the global vertex
IDs as a vertex lookup table. Each command starts at tri_offset, draws
3 × tri_count indices with base_vertex equal to vert_offset, and uses the
source meshlet number as first_instance. Fetch positions through the lookup
table at the resulting vertex index. Each command has one instance.

## Visibility and detail

The sphere uses the box midpoint and the farthest vertex distance rounded
outward. The cone uses the normalized sum of unit face normals and the sine of
their largest angle from that axis. Degenerate faces or a spread reaching
90 degrees disable cone rejection. The apex stores the center used for the
view direction. The center-based test approximates perspective for large or
nearby clusters. A coincident camera skips the cone. Supply six inward planes
with nonzero normals, which need not be normalized.

New meshlets have level and error zero and parent error FLT_MAX. For a hierarchy,
supply compatible child and parent errors and centers. The selector evaluates
error × projection scale / center distance for each record in input order.
The pixel budget must be at least the projected error and strictly less than
the projected parent error. At zero distance only zero-error records with
positive parent error qualify. The level is metadata. The caller owns hierarchy
construction and GPU submission.

## Geometry pipeline

All storage is caller-owned and nothing allocates.

`zml_compute_bounds` computes the smallest enclosing sphere and the narrowest
normal cone of one meshlet. The apex lies behind every triangle plane, so
`zml_cone_visible` rejects a meshlet only when all its triangles face away.
It costs two three-term dot products and three multiplies. It is separate from
the older center-based cone in `zmsh_meshlet`. A zero-area or sliver triangle
makes the cone uncullable. Pack and unpack refuse a frame that could decode
outside finite float32. Simplification drops triangles whose cross-product norm
is at most 1e-12, so scale very small models up first.

`zml_pack_meshlet` stores a 28-byte frame, one 64-bit word per vertex (12-bit
position per axis, 14+14-bit octahedral normal) and one byte per corner. Against
float positions, float normals and 32-bit indices for the same meshlet-local
vertices it saves about 3.1 times on 45-vertex, 64-triangle clusters. Against a
whole mesh that shares boundary vertices the saving is lower, about 2.6 times on
the test sphere, and tiny meshlets save less because of the frame. Each meshlet
has its own box, so neighbours may quantize a shared vertex differently; the
difference is at most about one step and can open hairline cracks.

`zml_simplify` simplifies by quadric half-edge collapse and builds a discrete
whole-mesh level chain. Duplicated vertices (attribute seams) are treated as
open borders. It does not build a per-cluster hierarchy with locked group
borders.

Licensed under Apache-2.0.
