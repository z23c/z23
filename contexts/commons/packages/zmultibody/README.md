# zmultibody

A double precision rigid body solver. See app/main.c for a motor turning a
hinge through one radian.

## Setup

Zero initialize the world, body and joint arrays. Give the world disjoint
arrays and their lengths n and m. Keep the arrays between steps. Set each
rotation and joint frame to a unit quaternion with scalar w first. Identity
has w equal to one. Positions are centers of mass. Velocity, spin and the
symmetric positive definite inverse inertia matrix use world coordinates.
A fixed body has zero inverse mass, inverse inertia and speeds.

Set a and b to body indices. Anchors and frames use body coordinates.
The frame X axis is the hinge, slider or twist axis. Coincident frames
define zero displacement. Angular coordinates use radians on the principal
branch. Avoid configurations at a half turn where twist can be undefined.
For a hinge or slider, set limited to enable lower and upper stops.
Capacity bounds motor torque or force and target sets relative speed.
Cone joints use swing as the cone half angle and lower and upper as twist
bounds. Supply contact points each step with a world unit normal from
a toward b. Negative normal separation indicates penetration.
Each tangent impulse is bounded by friction times the normal impulse.
Clear cache when replacing a joint or changing its row layout.

## Stepping

Call zm_step once per fixed interval dt. Start with 12 iterations, beta
of 0.2 and four projection passes. Each scalar row stores the linear
direction for b and both angular derivatives. The linear direction for a
is its negative. For a slider the rotating measurement axis contributes
an extra angular term on a. The solver applies cached impulses and updates
each accumulated impulse by subtracting

    (J v + bias + cfm impulse) / (J M^-1 J^T + cfm)

before clamping to its bounds. Bias scales position error by beta over dt.
Projection uses separate displacements after integration and leaves physical
velocities unchanged. Energy conservation is approximate and depends on dt.

Dynamic bodies share an island index when joined through dynamic bodies.
Set sleep_steps to zero to keep all bodies active. Otherwise the whole
island must stay below sleep_speed for that many steps. Clear asleep and
quiet on a member after external pose changes. Motion above the threshold
or a running motor wakes the island.

A false result indicates invalid storage, data or numerical range. Restore
the previous state after a numerical failure during integration. Inputs
and cached impulses are bounded in magnitude by 1e12. Use dt from 1e-12
through 1e6 and at most 10000 sweeps per phase.
