# zinterval

A C23 broad-phase index for 3D boxes or 1D intervals with generational
handles, sweep-and-prune pair finding and an augmented interval tree for
exact stabbing queries. The library uses caller storage and has no external
dependencies.

## Usage

Include `<zinterval/zinterval.h>` and compile every file in `src/` with
`-Iinclude`. Reserve `cap` slots, `3 * cap` order entries and `4 * cap` tree
nodes, pass them to `zinterval_init` with 1 or 3 dimensions, and keep them
alive while using the index. Init refuses overlapping storage.

Entries are named by 64-bit handles: a slot index and a generation. Insert,
update and remove each touch one slot in constant time and never re-sort.
A handle from before a removal, from an earlier occupant or a forged one is
rejected by every call. Bounds on used axes must be finite with min <= max.
A 1D index reads only x and stores y and z as [0, 0]; use the interval
functions for it. Bounds are closed, so touching boxes overlap.

The next pairs or query call restores the three sorted axis rows with an
incremental insertion sort, linear in the entry count plus the distance
entries moved, and rebuilds the tree in one linear pass. Calls made between
mutations skip both steps.

`zinterval_pairs` sweeps the axis whose entry centers are spread widest and
returns every overlapping pair with a < b, sorted by a then b.
`zinterval_query_box` and `zinterval_query_point` return matching handles
ascending. The tree prunes on x by lower bound and by the greatest upper
bound below each node, then applies the full box test.

The three output functions count first. `out` may be NULL only with
`out_cap` 0, which just counts. When more than `out_cap` results exist they
return `ZINTERVAL_E_OVERFLOW` with the total in `*count` and leave `out`
untouched. Pair totals above `UINT32_MAX` return the same error with
`*count` capped at `UINT32_MAX`, even for count-only calls. NULL arguments,
nonfinite or inverted queries and forged handles give `ZINTERVAL_E_ARG`. An
output or count that overlaps the index or its storage gives
`ZINTERVAL_E_ALIAS`.

## Verification

Compile either `tests/test_zinterval.c` or `app/main.c` with the library and
`-std=c23 -Iinclude -lm`. The tests check every pairs, box and point result
on random inserts, moves and deletes against a brute-force oracle over an
integer grid, where touching boundaries are common, in 3D and in 1D. They
also cover stale and forged handles, a full and an empty index, overflow
that leaves the output untouched, nonfinite bounds, aliasing and NULL
arguments. Their FNV-1a-64 digest consumes each result count and handle.

The demo moves 96 bodies for 60 steps, finds all pairs with a buffer that
overflows on every step and recovers by retry, probes a point and a box, and
prints its digest. Both exit nonzero on any unexpected status.

Licensed under Apache-2.0.
