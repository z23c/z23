# zrigidccd

Continuous collision detection for pairs of moving convex bodies in C23.
Compile both sources with the include directory and the math library.
The caller supplies the bodies, hull storage and result. Each query keeps
a simplex of at most four support pairs on the stack.

## Motion and geometry

Use world position, linear velocity and angular velocity in radians per unit
time. Rotation uses (x, y, z, w), with (0, 0, 0, 1) for identity. Each sample
evaluates the initial pose directly. The world rotation exponential multiplies
the normalized initial quaternion on the left.

A sphere uses radius. A capsule adds a segment from −half_length to
+half_length along local X. A box uses local half extents. A hull uses the
convex envelope of 1 to 128 local vertices with count at most capacity and
capacity at most 128. Keep the result disjoint from both bodies and arrays.

## Queries

- `zrigidccd_distance` returns SEPARATED with closest world witnesses a and b,
  their distance and a unit normal from A to B, or HIT for contact or overlap.
- `zrigidccd_sweep` searches the closed interval from zero through dt.
  Pass zero tolerance for surface contact or a positive distance for clearance.
  HIT gives the first contact time to numerical precision and the midpoint
  of the witnesses. INITIAL_OVERLAP includes initial touching. For intersecting
  interiors the normal and midpoint are representative and can be nonunique.
  MISS retains the last separating sample. Iterations count sampled poses.
- INVALID and LIMIT leave the output unchanged. Treat LIMIT as unresolved.
  GJK has 128 iterations per sample and advancement has 4096 samples.
- `zrigidccd_digest` hashes the result fields in a fixed byte order and
  canonicalizes signed zero. It ignores structure padding.

GJK projects the origin onto simplex faces and interpolates paired witnesses.
Sphere and capsule margins are applied after the core distance query.
The projected support gap gives a lower bound on separation along the current
normal. Its closing speed is bounded by the positive part of relative normal
velocity plus each angular speed times its maximum radius about the origin.
Sphere rotation contributes zero. Subtracting clearance and a roundoff
allowance from the gap before dividing by this speed keeps the step within
the separating interval in exact arithmetic.

Use finite inputs. Primitive dimensions range from 1e-30 to 1e30.
Position, vertex, velocity, angular velocity and displacement components
have magnitude at most 1e30. Time and clearance range from zero to 1e30.
Each body must satisfy `||omega|| * dt <= 256.0` radians per step, including
spheres. For distance queries, use `time` in place of `dt`. Larger sweeps
return INVALID without changing the result. This bound keeps pose-angle
roundoff within the contact allowance. Choose units that keep gaps
resolvable relative to body size and travel. The contact allowance is up to
512 times double epsilon times the sum of both radii of extent and the
center separation. World witnesses round to the precision of their coordinates.
