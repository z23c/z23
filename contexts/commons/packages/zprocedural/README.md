# zprocedural

A deterministic ISO C23 dungeon generator with no external dependencies.
Build from the package directory with a C23 compiler.

```sh
cc -std=c23 -O2 -Iinclude src/zprocedural.c app/main.c -o dungeon
./dungeon
cc -std=c23 -O2 -Iinclude src/zprocedural.c tests/test_zprocedural.c -o test_zprocedural
./test_zprocedural
```

The demo draws walls (#), rooms (.), corridors (:), doors (+), spawn (S)
and exit (E). Coordinates start at the upper left. Pass separate caller-owned
buffers for width × height tile bytes, at least target_rooms room records
and one result. Each axis spans 16–128 tiles, with at most 8192 tiles total.
Choose 2–32 rooms and an inclusive dimension range from 3 through the
smaller axis minus two. The minimum keeps centers away from doorways.

SplitMix64 drives up to 64 placement attempts per requested room in total.
Rooms have a one-tile gap and leave a solid outer wall. If fewer than two
fit randomly, the generator tries minimum-size rooms in opposite corners.
Generation reports false for bad arguments or impossible placement. Use
outputs after success. The actual room count can be below the target.

Prim's algorithm starts at room zero with Manhattan edge weights. Extra
edges use the shortest unused pairs until the budget or pairs run out.
L-shaped paths can share segments. Doors mark the room side of crossings.
Four-neighbor breadth-first searches check connectivity and select the
most distant pair of centers by shortest walking distance, breaking ties
by ascending room indices. The digest is FNV-1a-64 over the final row-major
tile bytes including markers. The floor_tiles count includes every nonwall.

The standalone verifier accepts the same grid sizes and treats every
nonzero byte as walkable. It reports false for bad arguments. On success
it writes the total walkable count and whether there is exactly one
component. An empty map has zero components. Search scratch consists of
two fixed 8192-entry arrays of 16-bit integers on the stack.

Licensed under Apache-2.0.
