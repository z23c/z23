# zmeshopt

Caller-owned indexed-triangle reorder, post-transform cache measurement,
vertex-fetch remap, and duplicate weld. Every buffer belongs to the caller.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zmeshopt.c src/zmeshopt_cache.c src/zmeshopt_forsyth.c \
  src/zmeshopt_remap.c src/zmeshopt_weld.c app/main.c -o demo
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zmeshopt.c src/zmeshopt_cache.c src/zmeshopt_forsyth.c \
  src/zmeshopt_remap.c src/zmeshopt_weld.c tests/test_zmeshopt.c -o test
```

## Cache measurement

`zmeshopt_cache_analyze` walks an index buffer and simulates a post-transform
vertex cache of size 1 through 64. FIFO leaves a hit where it is. LRU moves a
hit to the newest slot. ACMR is misses per triangle. ATVR is misses per
distinct referenced vertex. Both ratios are integer thousandths.

## Triangle reorder

`zmeshopt_reorder` permutes triangles with the linear-speed vertex-cache
method (Forsyth) on a 32-entry LRU model. Each output triangle keeps the
input corner order, so the oriented triangle multiset and counterclockwise
winding stay exact. Scratch lengths are listed on `zmeshopt_reorder_scratch`.
Input and output ranges must not overlap.

## Vertex fetch

`zmeshopt_fetch_remap` assigns new vertex ids in first-reference order and
rewrites the index buffer to match. `zmeshopt_gather_vec3` copies positions
into that order. The first time each new id appears it is the next integer
0, 1, 2, and so on, so the gathered positions are read forward.

## Weld

`zmeshopt_weld` maps each vertex to the lowest index with identical binary32
coordinates and drops triangles whose corners collapse to fewer than three
ids. An index outside the vertex buffer, an index count that is not a
multiple of three, a missing buffer, overlapping input and output, and a
short output are rejected. On those failures the index output is left
unchanged.

## Results

Zero means success. The other codes are null, range, count, capacity, alias,
and cache.

Licensed under Apache-2.0.
