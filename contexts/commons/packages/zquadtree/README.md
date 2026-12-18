# zquadtree

Bounded spatial indices and eviction metadata in ISO C23. Every structure
lives in arrays the caller owns and sizes; nothing allocates, locks or
keeps hidden state. All functions return an `enum zqt_status`, a slot
index or a digest, and write output parameters only on `ZQT_OK`.

## Terrain quadtree tile index

Tiles are `(lod, tx, ty)` on a `2^lod x 2^lod` grid over a world box; the
root is `(0, 0, 0)` and covers the world exactly. `tx` grows east, `ty`
north. Node storage is one caller array; slot 0 is the root.

- `zqt_quad_split` gives a resident leaf its four children (SW, SE, NW,
  NE). It fails with `ZQT_ERR_STATE` when already split, `ZQT_ERR_RANGE`
  at `max_lod` and `ZQT_ERR_CAPACITY` without four free slots.
- `zqt_quad_merge` drops every descendant and makes the tile a leaf again.
- `zqt_quad_find` returns the slot of an exact resident tile;
  `zqt_quad_cover` returns the resident leaf covering a tile, which is the
  tile itself or its nearest leaf ancestor.
- `zqt_quad_neighbor` returns the same-lod N/E/S/W neighbour and never
  wraps: leaving the `2^lod x 2^lod` grid is `ZQT_ERR_RANGE`.
- `zqt_quad_query` lists the resident leaves overlapping a closed box,
  touching edges included, in root-first depth-first order.
- `zqt_quad_bounds` gives the world box of any in-grid tile, resident or
  not. Adjacent tiles share a seam because it is computed once.

A slot index of `UINT32_MAX` means none.

## Fixed-bucket spatial hash

`zqt_hash_insert`, `zqt_hash_find` and `zqt_hash_remove` map a 3D integer
cell `(cx, cy, cz)` to a `uint32_t` handle. The table is an open-addressed
array whose capacity is a power of two. Each key's home slot comes from
scaling the three coordinates by odd constants and avalanching the result,
so small and negative coordinates spread across the whole table.

Probing is linear. Removal leaves a tombstone so probes still reach keys
stored behind it; an insert reuses the first tombstone on its probe path.
The load cap is 7/8 of the capacity, rounded down, counting occupied and
tombstone slots together: an insert that would exceed it fails with
`ZQT_ERR_CAPACITY` and changes nothing. Call `zqt_hash_compact` to drop
every tombstone by shifting keys back toward their home slots, then
retry. Iteration with `zqt_hash_next` follows slot order, so it is
deterministic.

## 1D interval tree

`zqt_it_insert` and `zqt_it_remove` store closed spans `[lo, hi]` with a
`uint32_t` handle; the key is `(lo, hi, handle)`. The tree is a search
tree ordered by that key and augmented with the largest `hi` of each
subtree. Node priorities derived from the key keep it balanced in
expectation, so updates and queries take O(log n) expected time. Every
operation is iterative and uses constant stack. `zqt_it_query(a, b)` lists
the spans overlapping `[a, b]` in tree pre-order; a stabbing query for `x`
passes `a == b == x`.

## Eviction metadata

The tracker holds resident assets `(asset_id, byte_size, last_used_tick,
pin_count, priority_tier)` under `max_budget_bytes`. `zqt_evict_insert`
admits an asset only when it fits; otherwise select and commit victims
first.

`zqt_evict_select` lists victim indices in eviction order: unpinned
entries (`pin_count == 0`) with a non-zero `byte_size`, by lowest
`priority_tier`, then oldest
`last_used_tick`, then lowest `asset_id`. It stops at the first victim
after which `used_bytes + needed_bytes` fits the budget. It fails closed
with `ZQT_ERR_BUDGET` when `needed_bytes` exceeds the whole budget or the
pinned residents leave too little to free, and with `ZQT_ERR_CAPACITY`
when the output is too small, writing no output. Select also returns a
generation token. `zqt_evict_commit` takes it and removes the listed
entries, or removes none and returns `ZQT_ERR_STATE` when the tracker was
mutated after that select or a victim is pinned. The token is not valid
across a re-initialization or on another tracker. `pin_count` saturates at
`ZQT_PIN_MAX`.

## Outputs, errors and digest

A query first counts its matches. If they exceed `out_cap` it returns
`ZQT_ERR_CAPACITY` with the required size in `*out_count` and leaves `out`
alone; with `out == NULL` and `out_cap == 0` it only counts. Every other
failure leaves outputs untouched. `ZQT_ERR_ARG` covers NULL pointers, zero
capacity, non-finite or inverted boxes and spans.

`zqt_digest` is an order-independent 64-bit digest of the resident set;
the header states the exact recipe and the digest of an empty tracker.

## Cost

| Operation | Cost |
| --- | --- |
| quadtree split, merge, find, cover, neighbor, bounds | O(depth) |
| quadtree query | O(overlapping tiles) |
| hash insert, find, remove | O(1) expected, probe-length bounded |
| hash compact, clear, full iteration | O(capacity) |
| interval insert, remove, query | O(log n) expected, plus matches |
| evict insert, touch, pin, remove, find | O(n) |
| evict select | O(n x victims), two passes |
| evict commit | O(n x victims) |
| digest | O(n) |

## Example and tests

From this directory, compile `src/*.c` with `-std=c23 -Iinclude` and
either `app/main.c` or `tests/test_zquadtree.c`, linking with `-lm`. The
test seeds a split/merge churn and compares 500 random rectangles with a
brute-force scan that computes tile bounds independently, mirrors 2000
hash cycles against a linear reference table, churns the interval tree
against a reference list before 500 range queries, and walks the eviction
scenarios. The app checks the deterministic contract and prints a demo;
both exit nonzero on any mismatch.
