# zbuilding

A bounded C23 package with two independent parts: a floor-plan model for
comparing preliminary layouts, and a deterministic generator of enterable
interiors (see Interior generator). The model checks
implement a fixed example policy. Neither part certifies local code compliance,
structural adequacy or safe occupancy.

Run the example and tests from this package directory.

```sh
cc -std=c23 -Iinclude src/*.c app/main.c -o house
./house
cc -std=c23 -Iinclude src/*.c tests/test_zbuilding.c -o test_house
LC_ALL=de_DE.UTF-8 ./test_house
```

The last command requires the German UTF-8 locale. The test compares the
summary against the C locale and prints its FNV-1a-64 digest.

## Model

Start with `zbuilding_example_house` or initialize a caller-owned
`struct zbuilding_plan`. Use separate storage for each output. No heap
allocation is required. Malformed input returns false and clears all supplied
output bytes. A successful validation can report multiple violations.

- Use zero-based IDs and ground floor 0. The plan holds 1–4 floors, 1–64 rooms,
  128 walls, 64 openings, 16 stairs, 32 columns and 32 beams at most.
- Each rectangular floor spans the same increasing x and y grid coordinates
  starting at zero. Use at least two lines per axis. Column ID is y index
  times nx plus x index. Use metres, square metres and kPa. Positive dimensions,
  section and footing areas, and soil capacity accept 0.001 through 1000 in
  their respective units. A missing guard has height zero.
- Supply non-overlapping room rectangles and wall runs once. Each wall links
  two rooms on one floor or one room to ZBUILDING_OUTSIDE. Openings reference
  walls. The caller supplies adjacency and non-overlapping opening locations
  implicitly. The model checks extents and available wall area, without
  reconstructing intersections or checking complete floor coverage.

## Checks

All rooms need 2.4 m head height. Habitable rooms require 6.5 m² and exterior
window area of at least 8% of floor area. Other rooms require 2 m². Residential
doors and stair guards require 0.813 m and 0.914 m respectively. Office and
assembly use 0.914 m and 1.067 m. Stair risers span 0.10–0.197 m, treads
start at 0.254 m, twice rise plus tread spans 0.60–0.66 m and minimum
headroom is 2.03 m.

Breadth-first search starts at unblocked ground-level exterior doors. Stairs
and unblocked internal doors connect both ways. Geometric violations are
reported independently of connectivity. A violation identifies the owning
room (lower room for stairs) and the affected element. Bearing failures use
room −1 and the footing's column ID.

## Quantities and loads

Gross floor area includes all slab footprints. Net wall area deducts every
door and window. Volumes include full slabs, roof, columns, beams, net walls
and 6 mm window glass. Densities in kg/m³ are 2400 concrete, 600 timber,
7850 steel, 2500 glass and 1800 masonry. Door leaves, stair mass, finishes,
footings and connection details are excluded.

The model converts mass to weight at 9.81 m/s². Each floor distributes its
non-column dead load and occupancy load uniformly over tributary rectangles
bounded by grid midspans. Residential, office and assembly live loads are
1.92, 2.40 and 4.79 kPa. Each column adds its own weight and the reaction
from above. Equal footing areas give individual bearing pressures. Safety
factor is soil capacity divided by peak pressure. Each pressure above capacity
raises ZB_BEARING. This calculation omits load combinations, lateral effects,
member strength and settlement. JSON rounds summary values to six decimals.

## Interior generator

`zbld_generate` fills caller-owned arrays with rooms, doorways, windows,
stairs and fixtures for a rectangular footprint of 1 to 4 floors. The same
parameters and seed give the same `zbld_digest`, an FNV-1a-64 drift
fingerprint. It is not a signature. The generator does not feed the
preliminary-plan model above.

Coordinates are metres in the plane: x along the street, y back from it.
Room rectangles run to wall centre lines. Every input length must be a whole
number of millimetres.

- **Limits.** Footprint sides up to 100 m, at most 96 rooms in total,
  `door_width` 1.0 to 1.2 m, floor height 2.3 to 5.0 m, slab 0.05 to 0.6 m.
  `min_room_dim` must be at least twice the door width plus two 0.1 m jambs,
  and `max_room_dim` at least twice the minimum.
- **Rooms.** Guillotine cuts keep both sides of every room within the two
  limits. Multi-floor plans reserve one back-left stairwell on every floor.
  The ground-floor room with the widest street frontage is the entry hall.
  The next two largest are the living room and kitchen. Other rooms are
  hallways (1.75 to 1 or narrower), arcade rooms (16 m² and up) or bedrooms.
- **Doorways.** One front door, then a breadth-first spanning tree per floor,
  so every room is reached by exactly one door path. Upper floors start at
  the stairwell, which opens only on its street-facing landing. Door width is
  the clear opening, at least 0.1 m from each end of the shared wall.
- **Windows.** At most one per exterior wall, never on the front-door wall or
  in a stairwell, with a 0.9 m sill and 2.1 m header.
- **Stairs.** A switchback with two 1.0 m flights. Risers are at most 190 mm,
  treads 250 to 320 mm, and headroom is floor height less slab, at least 2.1 m.
- **Fixtures.** TV frame, sofa, arcade cabinets and tables stand against
  walls, outside every door swing square, at least 0.7 m from each other. An
  item with no clear spot is left out.

A single storey needs floor height less slab of at least 2.1 m, the window
header height.

Failure returns a `zbld_status` and zeroes the building, including when params
or storage is null. An aliased call writes nothing.
