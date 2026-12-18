# zspatialidx

A C23 63-bit Morton spatial cell index for integer cells on three 21-bit axes.
The library uses caller storage only and has no external dependencies.

## Usage

Include `<zspatialidx/zspatialidx.h>` and compile every file in `src/` with
`-Iinclude`. A cell is a triple of coordinates from 0 to 2097151. Its Morton
code interleaves the three axes, so cells that share an octree node share a
code prefix, and codes stay below 2^63. Coordinates past an axis wrap into the
domain; `zspatialidx_cell_valid` reports whether a cell needed no wrap.

Fill one array of entries (code and entity identifier) and a scratch array of
the same capacity, then call `zspatialidx_sort`. The stable radix sort orders
entries by code, keeps equal codes in input order, and moves entry bytes
untouched. It refuses null arrays, short capacities and overlapping arrays
without writing. Wrap the sorted array in a `struct zspatialidx_index`.

`zspatialidx_range` locates the entries with codes in an inclusive range by
binary search. `zspatialidx_query_aabb` and `zspatialidx_query_sphere` return
every entry whose cell lies in a box or within a radius of a center, in code
order, by descending the octree: a node wholly inside the query is taken as one
range, and a node on its boundary is split until it holds few entries, which
are then tested one by one. Results are exact and do not depend on where the
descent stops. The box is intersected with the domain; the sphere center may
lie outside it and the distance test is integer arithmetic. Pass an output
buffer and its capacity, and receive the full match count even when the buffer
is short. Null with zero capacity counts only.

`zspatialidx_neighbors` lists the codes of the face, edge and corner neighbors
of a cell that lie in the domain, ascending.

Every function that can reject its arguments returns false and writes nothing.

## Verification

Compile either `tests/test_zspatialidx.c` or `app/main.c` with the library and
`-std=c23 -Iinclude`. The tests check the codec against a bit-loop reference
for every axis value, then compare box, sphere and range queries with brute
force over random rounds, including empty, full, aliased, duplicate and
out-of-domain cases. Each prints an FNV-1a-64 digest of the results.

Licensed under Apache-2.0.
