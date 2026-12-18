# zbowldelivery

A caller-owned C23 bowling delivery simulation with an articulated arm, a five-step
script, interactive torque and angle targets, and a two-contact release. The
simulation runs at a fixed 480 Hz. The sole package dependency is
`zcontract/zcontract`.

## Run a delivery

Call `zbd_default_spec` with a ball mass in kilograms, then `zbd_init` with the
bowler's dimensions and release settings. Advance a `zbd_world` with
`zbd_step_scripted` or `zbd_step_interactive`. Both accept elapsed seconds in
the range 0–0.05. Scripted input recomputes its controls every substep.
Interactive input holds its latest targets across the substeps. A release
trigger latches until the downswing reaches thumb exit. The demo runs a
right-handed power delivery and prints footfalls, phases, release metrics and
the final digest.

All positions and velocities are in SI units. +X goes right, +Y goes up and +Z
goes down-lane. The lane is 1.0541 m wide. Board 20 lies at X = 0, and the centre
of board 1 lies 19 board widths to the right. The floor is Y = 0 and the foul
line is Z = 0. The slide foot starts at Z = −4 m. The clearance available for
knee bend follows from shoulder height, limb lengths and ball diameter. A
negative shoulder offset gives a left-handed delivery. Positive swing-plane
yaw turns forward movement toward +X.

## Mechanics and handoff

The shoulder equation uses each segment's parallel-axis inertia, gravity moment
and damping. The ball contributes its own inertia and the inertia of its mass
at the current centre. Elbow flexion, wrist cup, forearm rotation and slide
height are driven by damped actuators. This reduced-order model resolves their
geometry and velocity at each tick. It omits force feedback from separate
finger joints, soft tissue deformation and impacts.

While seated in the grip, the ball follows the hand pose. The centre's
velocity comes from the approach and a cross product for each rotating joint.
The grip load is the resultant force needed to accelerate and support the
ball. After the thumb clears, fingers provide a moving pivot. The contact arc
has zero added velocity at its endpoints. Tangential slip, the opening wrist
and forearm twist drive the ball's spin against an inertia- and
friction-dependent torque limit. The integer contact interval spans 8–16
ticks. The shoulder drops the ball's inertia at finger exit.

At finger exit the release record and ball share the position, velocity,
angular velocity and quaternion of the final constrained sample. The snapshots
remain available during follow-through. Use the handoff vectors directly to
start lane dynamics. The convenience scalars give fractional board, speed,
clearance above the floor after subtracting the radius, heading from +Z toward
+X, elevation from horizontal, spin magnitude in RPM, axis rotation from the
cross-lane axis toward the down-lane axis, and signed axis tilt above
horizontal. The foul flag checks the slide-foot coordinate at separation.
Handoff angles are in degrees. The seven mechanics phases are joined by a
single boundary state, `ZBD_PHASE_RELEASED`, between finger lift and follow-through.
The arm's ball-free dynamics begin on the next substep.

Snapshots can be copied by value. The digest serializes fields explicitly in
schema order, with floating point values rounded to multiples of 10⁻⁸ and
encoded as signed two's-complement integers in little-endian order. It uses
the contract FNV-1a-64 implementation and excludes field padding.
