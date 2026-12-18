# zbowldyn

Build the demo from this directory with
`cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo`.
Substitute `tests/test_zbowldyn.c` for the demo to run the analytical checks.

## Mass properties

Use metres, kilograms, seconds and radians. Set the outer and inner radii
and shell density in kg/m³. An inner radius of zero gives a solid sphere.
The optional ellipsoid uses body-aligned semiaxes, a mass and a center
relative to the sphere center. A displaced center models mass bias.
Each of up to three holes specifies its midpoint, axis, length, radius
and removed density. Supply complete, disjoint cylinders of removed
material. The model sums signed solids without clipping intersections.

`zb_build` shifts the tensor to the combined center of mass and computes
ascending principal radii of gyration in metres. Differential is high
minus low. Intermediate differential is high minus middle.

## Motion and oil

Start with a zeroed state and set `q.w = 1` for the identity attitude.
The quaternion maps body to world. Position, velocity and angular
momentum about the mass center are in world coordinates. The lane runs
along x from 0 to 18.288 m, with y measured from center and z up.
Use planar releases and a fixed normal load of mg. A null lane selects
torque-free drift. The solver integrates quaternion attitude by normalized
RK4 at fixed spatial momentum between tangential impulses. Use small
steps such as 0.0001 s. Steps above 0.01 s or 0.25 rad are rejected.

The house, flat and reverse patterns taper to dry at 13 m. Film depth is
in metres. The empirical friction curve uses grit from 100 to 10000,
slip speed and local film. The friction coefficient is capped at 0.65.
The lane cell under the contact point exchanges oil with one ball track
bin. Track bins store equivalent lane-cell depths, so each exchange
conserves the sum of depths across both grids up to roundoff. Multiply
that sum by lane-cell area and oil density to obtain modeled oil mass.
Reuse the lane across shots to retain depletion and carrydown.

The body-frame positive axis point (`pap`) follows angular velocity.
`flare` accumulates its surface travel in metres during each drift,
excluding instantaneous axis changes from impulses. Sample `zb_ring` over
one turn at successive times to trace the crossing flare rings through
the contact point. The demo measures the breakpoint at minimum y and
reports the finish for one release. Breakpoint ordering depends on the
release, core orientation and film.
