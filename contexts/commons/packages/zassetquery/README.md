# zassetquery

Keep asset metadata in a caller-owned array and select assets by kind, tag bits
and inclusive byte bounds. The package uses ISO C23 and has no dependencies.

## Build and run

```sh
cc -std=c23 -O2 -Iinclude src/zassetquery.c tests/test_zassetquery.c -o test_zassetquery
./test_zassetquery
cc -std=c23 -O2 -Iinclude src/zassetquery.c app/main.c -o demo
./demo
```

The demo selects a tagged root, budgets a cyclic diamond and prints the remaining
orphan. It feeds the sorted closure IDs, byte total and sorted orphan IDs to
FNV-1a-64 as eight little-endian octets per value.

## Contract

Initialize with positive capacity. Upsert keeps entries sorted, so entry addresses
can change. IDs and references must be nonzero. Forward references and repeated
edges are allowed. Self references and more than eight outgoing edges are rejected.
Failed initialization clears the catalog descriptor. Failed upserts leave it intact.

Use separate buffers for inputs and outputs. A query requires all required bits
and excludes any forbidden bit. Zero kind and maximum disable those constraints.
Reverse lookup includes each direct referrer once, even for a missing target.
All results use ascending ID order. Only the returned prefix is meaningful.
On failure supplied result arrays, counts and totals are zeroed.

Closure includes the roots. Both graph operations reject missing reachable IDs.
An empty root set reaches nothing. Budgeting rejects sums above UINT64_MAX.
Orphan detection ignores byte sizes. Supply one output slot per catalog entry
for orphan detection. Other operations need only enough slots for the result.

The iterative breadth-first traversal uses the output as its queue and visited
set. Linear duplicate checks and insertion sorting take quadratic time in the
worst case for distinct reachable assets with bounded fan-out. Auxiliary space
is constant. No recursion or dynamic allocation is needed.
