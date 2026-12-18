# zradidx

Radix-sorted Morton cluster index in ISO C23: exact 30-bit and 63-bit 3D
Morton codes, a stable least-significant-digit radix sort, a binary radix tree
(LBVH) linked over the sorted codes with a bottom-up tight refit, and bounded
overlap and k-nearest queries. Every array belongs to the caller; nothing
allocates, locks or keeps hidden state.

## Usage

Include `<zradidx/zradidx.h>` and compile `src/*.c` with `-Iinclude`. Reserve
`2 * count - 1` nodes and two arrays of `count` records, pass their sizes in
a `zradidx_workspace`, and call `zradidx_build` with the object boxes, the
code width (`ZRADIDX_BITS_30` or `ZRADIDX_BITS_63`) and a domain box. A
zero-object build succeeds with null arrays. Failure clears the tree, unless
the tree overlaps an array the build would use; nothing is written then. Keep
the node array and call `zradidx_refit` after objects move; it re-reads the
boxes in the build's order and tightens the tree again.

- `zradidx_morton30_encode` and `zradidx_morton30_decode` interleave 10-bit
  axes into a 30-bit code; the 63 variants interleave 21-bit axes. Bit i of
  x, y and z lands on bits 3i, 3i+1 and 3i+2, and every code decodes back to
  its exact inputs.
- `zradidx_quantize` maps a point to a cell of the domain, clamped to the
  outer cells; a zero-width axis maps to cell 0. The build quantizes each box
  centre and encodes the cell.
- `zradidx_radix_sort` orders records by `(morton, id)` with eight-bit digits
  and 256-bucket prefix sums, for any width from 1 to 64 bits. It is stable:
  equal codes order by id and fully equal records keep their input order.
- `zradidx_query_overlap` returns the total objects whose closed box touches a
  query box, writing at most `cap` ids in tree order; `out` may be null when
  `cap` is 0.
- `zradidx_query_knn` returns up to k objects by squared distance from a
  point to their closed box, ascending by `(distance, id)`, zero when the
  point is inside. Both output arrays must hold k entries.

Both queries walk an explicit stack of at most `ZRADIDX_MAX_DEPTH` levels, so
no query recurses or allocates. An invalid tree, box, point or output array
yields `UINT32_MAX` instead of a count, and so does an output array that
overlaps the node array.

## Sort and tree

The sort key is `(morton, id, position)`. Internal node i separates sorted
leaves i and i+1: its range is the widest run around that pair whose adjacent
codes share a longer prefix than the pair itself, found by doubling and a
binary search over prefix depths. Each child is a leaf when its half holds
one slot, otherwise the node whose own split is the shallowest inside that
half. Positions break full ties, so duplicated codes still give a well-formed
tree ordered by id. Leaves sit at `count - 1 + slot`, internal nodes come
first, and the root is the node with the shallowest split. Boxes are then
tightened from the leaves up with an explicit stack.

The tree is a pure function of the boxes, their indices and the width: the
same inputs give the same nodes and the same `zradidx_digest`, an FNV-1a-64
over little-endian words (basis 14695981039346656037, prime 1099511628211):
object count, node count, root, then per node lo[0], hi[0], lo[1], hi[1],
lo[2], hi[2] as binary64 bit patterns, left and right.

## Cost

| Operation | Cost |
| --- | --- |
| Morton encode or decode, quantize | O(1) |
| radix sort | 8 passes for 30-bit and 12 for 63-bit, each O(count) |
| hierarchy | O(count) nodes, each with at most four prefix searches of O(log count) probes |
| refit | O(count) |
| overlap query | O(visited nodes), about the candidates plus the path down to them |
| k-nearest query | O(visited) plus O(k) per candidate |
| digest | O(count) |

## Verification

Compile either `tests/test_zradidx.c` or `app/main.c` with `src/*.c` and
`-Iinclude -lm`. The tests check both widths against plain bit-loop encoders
on every x value with y and z strided, the quantizer against integer
arithmetic, the sort against its defining order with duplicated keys at
widths 1, 8, 30, 63 and 64, the tree shape and tight boxes, and 300 overlap
plus 60 k-nearest queries per scene against full scans of random, clustered
and all-identical boxes, along with empty, single, full, NaN, overflow,
aliasing and null guards. They print one deterministic digest.

Licensed under Apache-2.0.
