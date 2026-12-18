# zcity

Generate a seeded city using only ISO C23 and caller-owned typed arrays.
See `app/main.c` for a 4×4 example. Build from this directory with
`cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo`.
Replace `app/main.c` with `tests/test_zcity.c` or `tests/test_layout.c` to run each suite separately.

## Geometry and storage

Each grid dimension counts blocks (2–16). Downtown is a zero-based block
coordinate. Road centerlines are 24–10000 meters apart (`block_size_m`).
Road width ranges from 2 meters to half that pitch. Pitch and half-width
are rounded to the nearest millimeter. The block bounds exclude the roads.
Each parcel leaves a further 500–1000 mm setback on every side.

For X by Z blocks, supply (X+1)(Z+1) nodes, 2XZ+X+Z edges and XZ blocks.
Budget up to four buildings per block and 32 rooms per building. The
header gives global maxima. Use separate arrays and accurate element
capacities. Failed generation clears all counts and may overwrite array
contents. Only the counted prefixes of a successful plan are valid.

Downtown commercial blocks have four parcels with six to eight floors.
Other developed blocks have one or two parcels with two to four floors.
Parks are empty. Rooms are grouped by building then ascending floor.
Each floor has a front room, hall, stair and rear room in that order.
The front room is a lobby at grade. Neighbor bits are floor-local and
reciprocal. Stair rooms connect vertically at the same position.

## Transport and reproducibility

Node and block IDs increase along X first. Each building links to a corner
of its block. Generated roads are two-way. Set bidirectional to zero for
a one-way edge from source to destination. BFS tests reachability from
node zero. Dijkstra minimizes seconds, visiting lower node IDs first on
ties. Routes include both endpoints. Failure clears length and seconds
and leaves the node buffer untouched.

The FNV-1a digest covers the five counts followed by all records in header
order, each field encoded as four little-endian bytes. The JSON summary
quotes the decimal digest to preserve all bits and returns an empty string
on failure when space permits. Seed 197 in the demo yields 968441086878074268.

## Detailed layout

Use `zcity_layout_generate` for the street, lot and massing model. Its
embedded plan supports the same route, connectivity and summary functions.
The storage estimates above for buildings and rooms apply to legacy
generation only. Supply two lanes per edge and two rows of lots per block.
Each lot needs space for at most one building and 56 rooms.

Even-numbered streets are arterial. Local widths round to the nearest
4 mm. Arterial width must be a multiple of 4 mm at least as wide as a
local street. All additional dimensions are positive whole millimeters
up to 10000000. Each road has two opposing right-hand lanes. Lane
endpoints identify the intersections where vehicles can turn. Sidewalks
separate both curbs from the adjacent block boundaries.

Subtract both half-road widths and both sidewalks from the rounded pitch
to get the buildable span W. Each row has ceil(W / max_lot_w) lots.
Recursive cuts distribute the remainder in whole millimeters. Width is
the X frontage. Lots meet at shared boundaries and touch the north or
south sidewalk. Generation rejects an infeasible width range or a setback
leaving less than 2 mm across or 3 mm deep for the four-room floorplate.

The downtown block contains towers. Its immediate neighbors have mixed
uses. Seeded outer districts contain houses, parks or hangars. Parks
retain their lot records. On developed lots the door meets the lobby,
and the entrance node is the nearer corner on the front street.

`zcity_layout_digest` extends the plan checksum with lane and lot counts,
then lane and lot records in declaration order using the same 32-bit
encoding. The detailed demo yields 11504154410541587668. Both checksums
are reproducibility aids only.
