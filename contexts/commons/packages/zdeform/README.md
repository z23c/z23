# zdeform

A C23 extended position-based dynamics (XPBD) solver for cloth, breakable
links and tetrahedral soft bodies. All storage belongs to the caller.
Coordinates are right-handed with +Y up. Use metres, kilograms, seconds
and newtons. Gravity defaults to (0, -9.81, 0) m/s².

## Run the drop demo or tests

From this directory, link the standard math library.

```sh
cc -std=c23 -O2 -Iinclude src/zdeform.c app/main.c -lm -o drop
./drop
cc -std=c23 -O2 -Iinclude src/zdeform.c tests/test_zdeform.c -lm -o test_zdeform
./test_zdeform
```

The demo measures a unit tetrahedron's volume throughout impact. The tests
also exercise a 4×4 cloth, a breakable cable, friction and rollback. The
FNV-1a-64 digest covers the native double bytes of sampled particle states
and fracture counts. Compare builds on the same floating-point ABI.

## Integrate

1. Zero-initialize a particle array. Set positions, velocities and inverse
   masses in kg⁻¹. A zero inverse mass pins the particle exactly, even below
   the ground. Pass the array and separate constraint storage to
   `zdef_init`. Keep both alive and leave counts, indices, storage pointers
   and private scratch under solver control. Zero capacity permits a null
   constraint buffer.
2. Use `zdef_add_distance` for structural and shear edges. Supply a rest
   length and compliance (m/N). Zero compliance gives a hard constraint.
   Positive `max_strain` breaks the edge permanently when the absolute
   relative length error exceeds it, including in compression. Zero disables
   fracture. The world counts each break once.
3. Use `zdef_add_tet_volume` to capture signed rest volume in vertex order.
   Volume compliance has units m⁵/N. Add edge constraints to resist shear.
4. Optionally call `zdef_set_ground` with plane height and a nonnegative
   coefficient. Contact clamps free particles, removes downward velocity
   and reduces tangential speed by at most the coefficient times the
   accumulated normal correction divided by substep duration.
5. Call `zdef_step(&world, 1.0/60, 4)` per frame. Each substep applies
   linear damping (default 0.2 s⁻¹), integrates gravity and performs 12
   ordered projection passes. Multipliers persist across passes and reset
   each substep. Free particles retain the previous substep's position.

## Limits and failure

Functions return zero on failure. Failed initialization clears the output
world. Failed additions, settings and steps preserve committed state,
including breaks. Use 1–128 substeps, frame duration at most 1 s and
substep duration at least 1e-10 s. Particle components, gravity, damping,
ground height, friction, compliance, strain thresholds, inverse masses and
rest lengths must be finite with magnitude at most 1e10. Rest lengths must
be at least 1e-10 m and absolute rest volumes at least 1e-20 m³.
A step can fail if intermediate values exceed the numerical bounds.
Coincident endpoints use +X as their separation direction. Constraints
with zero effective weight cannot move their vertices.

Apache-2.0. See LICENSE.
