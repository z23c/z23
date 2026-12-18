# zterridx

Terrain tile metadata index with 4/8-neighbor connectivity and crack-free LOD edge constraints

A caller-owned C23 store for the terrain quadtree of a renderer. Tiles are
keyed by `(lod, tx, ty)`. Splitting is balanced automatically, so tiles that
share an edge never differ by more than one level of detail and no tile
corner meets the middle of a neighbor edge. Each leaf reports a four-edge
stitch mask, and leaves can be enumerated by the footprint of a frustum or
by a radius. The store never allocates.

## Build and run

From this directory:

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude app/main.c src/*.c -lm -o demo
./demo
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude tests/test_zterridx.c src/*.c -lm -o test
./test
```

The test prints one line, `d90f81b0c869d9dc`: the FNV-1a-64 digest of every
scenario. The test checks that value itself, so a changed result fails.

## Tiles

- Level 0 holds one root tile covering `[0, extent] x [0, extent]`. Every
  level doubles the tiles per axis: tile `(lod, tx, ty)` is the square cell
  `[tx, tx + 1] x [ty, ty + 1]` in units of `extent / 2^lod`, with `tx` and
  `ty` below `2^lod` and `y` growing north. The deepest level is
  `cfg.max_lod`, at most 15.
- A tile is a leaf until `zterridx_split` replaces it with four children.
  Only leaves cover the terrain; a split tile stays in the store as an
  internal node. Children inherit the payload, which is the only field the
  caller writes.
- `zterridx_store` is a value type of about 64 KiB. Define it statically or
  inside another object and call `zterridx_init` once. Nothing in it points
  outside it. `cfg.capacity`, at most 4096, bounds the tiles in use.

## Splitting and balance

`zterridx_split` inserts the four children, then splits every leaf that the
new children would leave more than one level behind, and likewise for the
tiles those splits create. One split therefore refines a neighborhood, not
one tile. A probe pass counts what the cascade needs before anything
changes, so a split that would exceed the capacity is refused with
`ZTERRIDX_E_CAPACITY` and the store stays as it was.

There is no merge. Build a new selection with `zterridx_reset` and a new
sequence of splits.

## Neighbors

- `zterridx_edge` lists the leaves across one edge: none at the border, one
  at the same or a coarser level, two at the finer level.
- `zterridx_corner` lists the distinct leaves touching a corner.
- `zterridx_ring` lists the eight-neighborhood clockwise. Even sectors hold
  the edge lists; odd sectors hold the leaf across each corner when it
  shares no edge with the tile.

Indices returned by these functions address `store->tiles` through
`zterridx_at` and stay valid until the next split or reset.

## Stitch mask

`zterridx_stitch` returns two bits per edge: north in bits 0..1, east in
2..3, south in 4..5 and west in 6..7. `zterridx_stitch_edge` reads one edge.

| code     | neighbors across the edge        | index buffer of this tile              |
| -------- | -------------------------------- | -------------------------------------- |
| 0 `SAME`    | one, at the same level         | plain edge                             |
| 1 `FINER`   | two, one level finer           | add the midpoint to follow both        |
| 2 `COARSER` | one, one level coarser         | plain edge; the neighbor adds the midpoint |
| 3 `BORDER`  | none: the edge of the domain   | plain edge                             |

The codes are symmetric: a `FINER` edge faces two `COARSER` edges, a
`COARSER` edge faces a `FINER` one and `SAME` faces `SAME`. A renderer that
picks the index buffer of each leaf from this mask gets a crack-free
surface.

## Enumeration

`zterridx_query_rect` and `zterridx_query_radius` store the indices of the
tiles whose closed world box meets a closed box or disk, in store order:
level, then row, then column. Touching counts. `ZTERRIDX_LEAVES` restricts
the result to leaves. With `out` set to `NULL` and `cap` to 0 the call only
counts. One slot short is refused with `ZTERRIDX_E_CAPACITY` and nothing is
written. The geometry is evaluated in integer cells of the finest level, so
rounding does not move a tile boundary.

## Digest and failure

`zterridx_digest` folds the configuration and every tile, field by field,
into an FNV-1a-64 value; equal stores digest alike. Every entry point
returns `ZTERRIDX_OK` or a negative code described by `zterridx_strerror`,
and leaves its outputs untouched on failure. Outputs that lie inside the
store or inside each other are refused with `ZTERRIDX_E_ALIAS`, and so is
a configuration that lies inside the store being initialized. Memory that
never went through `zterridx_init`, all zeros or garbage, is refused with
`ZTERRIDX_E_STATE`.

## Tests

`tests/test_zterridx.c` holds the scenarios. `tests/zterridx_ref.h` is an
independent reference model that finds neighbors by interval arithmetic on
the finest grid. After every scene the test compares the package with the
model for all leaves, which proves the balance invariant, exact edge,
corner and ring lookup, and the stitch-mask symmetry. Other scenarios cover
the guards, enumeration and the digest.
