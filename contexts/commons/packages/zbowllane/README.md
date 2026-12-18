# zbowllane

Build a ball with `zb_build`, fill a lane with `zb_oil`, then call `zb_throw`.
The demo in `app/main.c` follows this sequence. Link all files in `src/*.c`
with the math library. The caller supplies separate storage for each argument.
A 1001-element sample array covers ten seconds. Shorter arrays work when the
throw finishes sooner. Failure leaves the lane and result unchanged. Discard
any partial samples.

## Ball

Use metres, kilograms, seconds and radians. Density is mass per cubic metre.
The radius range is 0.08 through 0.13 m and mass range is 1 through 12 kg.
Set shell thickness, cover density and filler density. An optional ellipsoid
with body-aligned semiaxes and centre offset replaces filler. Leave its
fields zero for a spherical design.

Each hole has a midpoint relative to the geometric centre, a unit direction,
a radius and a full length. A cylinder within the filler can have any tilt.
For a bore through the cover, point the axis along a radius and place its
outer end at the surface. The solver integrates the curved ends separately
for each density. Conservative clearance checks exclude cuts into the core
and potentially overlapping holes.

The inertia matrix refers to the shifted mass centre in the original body
axes. Principal moments and radii of gyration are in ascending order. The
differential is the largest radius of gyration minus the smallest.

## Throw

Positive x runs down the lane, positive y toward pin ten and positive z
upward. Launch position is the geometric centre, velocity is that of the
mass centre and angular velocity is in world coordinates. Body and world
axes initially coincide. Set the starting height to the ball radius for
immediate contact.

The 240 by 39 film grid stores normalized amounts from zero to one.
Friction varies linearly from 0.22 dry to 0.04 fully covered. A house
pattern thins the outside boards. Surface bands exchange oil with each
contacted cell. Reuse the lane to keep the changed pattern across throws.

Each millisecond the solver advances world angular momentum and reconstructs
spin from the rotated inertia. A friction impulse cancels slip when the
normal load permits. Samples record the trajectory every ten milliseconds
and at termination. Flare measures the angle between initial and current
spin axes in body coordinates. Entry angle is signed in degrees at the
18.288 m line on the undisturbed trajectory. A gutter exit ends play early.

The rack branches from the approach 0.20 m before the headpin. Pins have
a 1.55 kg mass, a centre 0.149 m above the deck, transverse and axial
moments of 0.016 and 0.0027 kg m², five contact spheres and a base rim.
Impulses use a restitution coefficient of 0.55. The simulation counts
pins tilted past 45 degrees or dropped below the deck threshold within
1.2 seconds. Bit zero of the mask represents the headpin. Exit angle
reports the final ball heading in degrees.

The trajectory digest folds sample positions rounded to micrometres and
the fallen count scaled by one million into a 64-bit FNV-1a value, low
byte first. The contact shapes, oil exchange rates and time stepping are
approximations. Results describe this model and have no experimental
calibration.
