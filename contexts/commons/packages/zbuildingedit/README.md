# zbuildingedit

Model a rectangular building in metres with 1 to 32 stories, a common slab
footprint and a flat, gable, hip or mansard roof. Each story starts with a
single lobby, which can be divided along X or Z and assigned room uses.

- Allocate a blueprint and an array of blueprint snapshots. Call `zbe_init`
  and `zbe_history_init` before editing. Use disjoint storage, and keep a
  history attached to one blueprint. A new edit after undo replaces the
  redo branch. A full history rejects edits until a slot is available.
- Room IDs are local to each floor. A split retains the low room's ID and
  use and assigns the high room a new ID and use. Fixtures transfer to the
  child that contains them. A cut through an opening or landing is rejected.
- Opening offsets start at the low coordinate of the specified room edge.
  West and east run along Z, and south and north run along X. An opening
  must fit inside the full height and width of the wall and lie either on
  the building perimeter or entirely on a shared wall. Two openings on the
  same wall can touch at their edges.
- A stair or elevator occupies an aligned landing rectangle contained in
  rooms on two successive stories. Removing stories removes their rooms,
  openings and connectors. Undo restores the entire prior blueprint.
- Call `zbe_validate` to evaluate egress. Ground-floor exterior doors seed
  the search, and doors, archways, stairs and elevators connect reachable
  rooms. A geometrically valid draft can have unreachable rooms. Structural
  validation covers footprint and slab alignment. The model has no load
  calculations or jurisdiction-specific egress rules.
- Floor area includes every slab. Exterior wall area is gross perimeter
  times story height and count. Glazing ratio counts exterior windows
  divided by that gross wall area. Door count counts doors only.
- The FNV-1a-64 digest covers dimensions, story count, roof, each floor's
  room and opening lists, and the connector list, in blueprint order.
  Padding, unused slots and history do not enter the digest. Integers
  are eight-byte little-endian words. Dimensions are a 53-bit significand
  scaled from the fraction returned by `frexp`, followed by its signed
  exponent in a second word. Both representations of zero hash identically.
