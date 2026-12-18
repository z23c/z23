# zcloth

A caller-owned ISO C23 XPBD solver for cloth and tetrahedral soft bodies.
The only link requirement is the standard math library.

```sh
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -Iinclude src/*.c tests/test_zcloth.c -lm -o test_zcloth
./demo
./test_zcloth
```

## Storage and coordinates

Supply distinct, writable arrays of the declared types. Keep them alive through
each call. A grid of C columns and R rows needs C × R entries in each vertex
array. Both dimensions must be at least two. The exact link count is

    (C-1)R + C(R-1) + 2(C-1)(R-1) + (C-2)R + C(R-2)

The first two terms count structural links, the third counts both diagonals
and the last two count two-edge bending links. Invalid grid parameters leave
all buffers unchanged. Row zero starts at the origin along +X. Rows descend
along −Y. Pin a vertex with zero inverse mass and supply a positive inverse
mass when releasing it. Pinning and release clear its velocity.

For a custom mesh, initialize all vertex arrays, copy initial positions into
previous positions and zero unused fields. Attach mutable constraint arrays.
For vertices A, B, C, D the signed rest volume is
`dot(B-A, cross(C-A, D-A))/6`. Volume alone permits shear. Add distance links
to retain shape. Zero compliance gives a hard constraint. Multipliers reset
each substep and accumulate across solver iterations.

## Stepping

Use positive seconds, substeps and iterations. Gravity is acceleration and
wind is air velocity. Each particle experiences quadratic drag based on its
relative air speed with coefficient 0.1. Damping removes a fraction of velocity
per substep. Both damping and contact friction range from zero to one.

A plane uses point a and outward normal b. A sphere uses center a. A capsule
uses endpoints a and b. Rounded shapes require positive radius. Contact
removes a fraction of tangential displacement on penetration. Pins take
priority over contacts. Projection is discrete, so use smaller substeps for
fast motion. Invalid inputs fail before integration. If a computed result
exceeds float range, stepping returns false and earlier updates may remain.
Restore a saved state before retrying in that case.

## Advanced deformables

`zcloth/zcloth.h` also declares four subsystems. All storage is the caller's.
`zcl_cloth_step_advanced` runs the enabled ones in every substep: aerodynamics,
prediction and constraint solving, self contact, then tearing.

- **Self contact** keeps particles `min_thickness` apart using a spatial hash in
  `cell_start` (table_size + 1 entries) and `entries` (one per vertex). Contact
  is between particles only: choose a thickness of at least 0.71 times the grid
  spacing to close the holes of a square grid, and supply `rest_pos` so linked
  neighbours closer than that are skipped. It is discrete, so fast sheets need
  more substeps. A contact whose result leaves float range changes neither of
  its two particles and makes the call return false; earlier contacts remain.
- **Aerodynamics** applies drag and lift to each triangle from its velocity
  relative to `aero.wind`. In the advanced step it replaces `cloth.wind` and the
  per-particle drag. A sheet exactly edge-on to the wind feels no force.
- **Tearing** marks links longer than `rest_len * threshold` in a caller-owned
  `uint8_t torn_flags[constraint_count]` (nonzero = torn). Zero it before first
  use and clear an entry to mend that link. Pass it in
  `zcl_cloth_advanced.torn_flags` (required when `tear_threshold` is set) or to
  `zcl_cloth_tear_links`. The advanced step skips torn links. Plain
  `zcl_cloth_step` takes no flags and solves every link. Released energy is
  ½·stretch²/compliance, so hard links contribute none.
- **Neo-Hookean tetrahedra** (`zcl_nh_tet`) combine a shear and a volume
  constraint on the deformation gradient, with compliances per unit rest volume.
  Build each one with `zcl_cloth_nh_tet_init` from a positively oriented rest
  shape. Attach them through `zcl_cloth_advanced.nh`.

The test hashes the little-endian binary32 position components of 120 windy
frames with FNV-1a-64. The reference digest assumes ordinary IEEE arithmetic
without fast-math or fused contraction.

Licensed under Apache-2.0.
