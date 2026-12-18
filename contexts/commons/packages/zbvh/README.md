# zbvh

A C23 bounding volume hierarchy for finite 3D boxes and two-sided triangles.
The library uses caller storage and has no external dependencies.

## Usage

Include `<zbvh/zbvh.h>` and compile all `src/*.c` files with `-Iinclude`.
Reserve separate arrays of 2N nodes and N indices for N primitives. Pass their
capacities in elements. A zero-length build succeeds with null arrays. Failure
clears the tree. Retain the arrays and leave the topology and permutation intact
while using the tree. Primitive indices always refer to original input order.

Build from boxes or triangles. A 16-bin surface area heuristic scores each
axis. Small spans, unprofitable splits and depth 63 terminate in leaves.
Each binary triangle query uses a fixed stack of 64 entries. Parents precede their adjacent
children, so refit recomputes bounds in reverse order in linear time. Supply
one updated box per original primitive, enclosing its current geometry.
Refit validates all boxes before making changes.

Use the same count and primitive order for queries. Boxes and ray intervals
are closed. Zero-size boxes are valid. Nonfinite coordinates, inverted bounds,
zero directions and inverted ray intervals are invalid. Degenerate triangles
can be indexed but give no ray hit. Ray distances parameterize origin + t dir.
Slabs and triangle intersections use double intermediates. Ties favor the
lowest index. Batch success means the inputs were processed, with a cleared
hit for each miss or invalid ray. Use separate ray and hit arrays. For a
count-only overlap query pass a null output and zero capacity.

## Verification

Compile either `tests/test_zbvh.c` or `app/main.c` with the library and
`-std=c23 -Iinclude -lm`. The tests compare seeded queries with exhaustive
search. The demo refits 512 triangles and checks 512 primary and 512 shadow
rays. Its FNV-1a-64 digest consumes hit flag, original index, user ID and
binary32 t, u and v as little-endian 32-bit words, excluding padding.

Licensed under Apache-2.0.

## Incremental and wide queries

The dynamic tree is declared in `<zbvh/zbvh.h>`. Supply 2N−1 nodes
and a nonnegative margin to `zbvh_dyn_init`. Save the handle returned from
each insert for moves and removal. The tree chooses branches by surface
area growth and rotates to maintain height balance. Moves inside the
expanded box only update the tight leaf. Queries use tight bounds at leaves.
Pair output is ordered within each pair by ID. A ray hit gives the handle
in prim_index and the supplied ID in user_id. Equal distances favor lower IDs.
Frusta use six inward planes and reject boxes entirely outside any plane.
Sphere queries include tangencies. Batch rows are contiguous with a fixed
capacity and separate totals. Invalid volumes give empty rows.

Use `zbvh_wide4_build` to collapse two binary levels at a time.
Supply an aligned array of N wide nodes and retain the original permutation.
Both box raycasts require the same bounds used for construction or refit.
Reconvert after changing those bounds. Each node visit counts one node
record examined, including rejected records. Four lane tests share one
wide record. This metric measures traversal work, not elapsed time.
Compare `zbvh_sah_cost` before and after refit to track quality. Empty trees
cost zero and zero-area trees fall back to the primitive count.

Run the demo with `--bench` for mean and peak process CPU time over 20
frames of 200 moves and eight removals and reinserts each. The timed
region includes pair collection and frustum culling. Exhaustive checks
run outside the timer. Use an optimized build for performance measurements.
