# zcollision

Validated primitive and convex collision for C23.

- AABB, sphere, and capsule overlap with a minimum-translation contact.
- Oriented boxes through the 15-axis separating-axis test.
- Convex point hulls through bounded convex simplex overlap and a fixed-buffer expanding polytope for penetration.
- Continuous swept sphere against an axis-aligned box, with time of impact in `[0, 1]`.
- Caller-owned storage only. No heap allocation and no dependencies beyond libc and libm.

A miss or an invalid argument (non-finite values, a negative radius, a degenerate box or hull, or a non-orthonormal box frame) returns false and zeroes the output.

The contact normal is the direction that moves the first shape out of the second. Depth is the distance of that move. Sweep normals point from the box feature toward the sphere, and `toi == 0` means the sphere already overlaps the box.

## License

Apache-2.0. See LICENSE.

## Stepping a scene

Compile the translation units in `src/*.c` together with `-Iinclude -lm`.
The whole API is declared in `include/zcollision/zcollision.h`.

- CCD casts accept a step displacement for spheres and capsules.
  Convex sweeps take world-space vertices, pivots and velocities, plus seconds.
  The returned point lies on the second shape for an incoming contact.
  The convex distance search uses at most 96 simplex iterations per step and
  512 conservative advances. The contact tolerance is 1e-9 times the larger
  shape scale. Extreme rotation rates can exhaust the budget and return false.
- `zcol_manifold_obb` returns up to four incident points or one edge
  midpoint. Cache impulses by ordered body pair and feature ID. The upper
  six bits of the 12-bit ID encode the first box's local faces.
- Joints use principal frames with coincident axes at zero
  travel or twist. Set inverse mass and inverse moments to zero for a static
  body. Solve velocity once before integrating a step and project position
  afterwards. The projection iterates up to 24 times and leaves bodies
  unchanged on failure. A broken weld also leaves velocities unchanged.
- `zcol_fracture_box` partitions a stationary uniform box by successive
  impact-biased planes along local axes. Supply 4 to 16 output slots. Each
  receives a box, mass and velocity. Scatter has zero net momentum.
