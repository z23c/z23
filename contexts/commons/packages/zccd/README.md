# zccd

Include zccd/zccd.h and compile src/zccd.c as C23 with the math library.
All storage belongs to the caller or the current call.

Start with a zero-initialized body. Set its center, linear velocity and
world angular velocity in radians per second. Geometry is relative to the
center at time zero.

* A sphere uses a positive radius.
* A box uses three positive half extents.
* A capsule uses a radius and a half segment from the center to one endpoint.
* A hull uses one to 64 vertices in any order.
* A plane passes through its center. Its half vector points into the open
  side. It can translate but must have zero angular velocity.

Use distinct bodies and separate output storage. Components, radii, skin and
inverse masses have magnitude at most 1e8. Durations range from 0 to 1e4
seconds. Keep geometry near the origin to preserve precision.

## Queries

zccd_distance samples the gap and unit normal at a given time. GJK works on
the hulls of the core points, then subtracts the round radii. A plane uses
the extreme point along its inward direction. Overlap has zero gap.

zccd_sweep advances by the separating gap divided by the maximum closing
speed along its normal. Spheres contribute zero spin displacement. Other
rotating shapes contribute their angular speed times their outer radius.
The final bracket uses linear interpolation and
bisection to a time width of 1e-10 seconds. The spatial tolerance of 1e-10
can affect timing at low closing speeds.
Near-tangent sphere sweeps use the half chord of the relative trajectory.

zccd_speculate returns the current gap and normal if the motion bound can
reach the requested skin within the interval. This can include false positives.

zccd_step advances both centers to impact, applies a frictionless normal
impulse and integrates the remaining time. Give a fixed wall zero inverse
mass. Restitution ranges from zero to one. Rotation stops at contact for
both shapes. The returned rotation_time gives the interval to apply each
original angular velocity. This pair model omits torque and penetration
correction. Start with separated bodies.

A distance or frame result is available on either hit or miss. A sweep or
speculative contact is written only on hit. Invalid input and exhausted
iteration budgets leave output untouched. A limit result requires a shorter
interval or a better conditioned query before advancing.
