# zwindfield

Include `zwindfield/zwindfield.h` and link `src/zwindfield.c` with the math
library. The demo in `app/main.c` combines mean flow along x, local eddies,
a descending wake and a gust impulse. All storage belongs to the caller.

## Field and shear

`zw_curl` uses a seeded four-dimensional lattice with unit spacing in space
and time. Each vector potential component uses quintic Hermite interpolation
with zero first and second derivatives at the knots along each axis.
The spatial curl is evaluated analytically. Continuous mixed derivatives
cancel in the divergence, up to rounding in numerical evaluations.

Pass a zeroed wall for open air. For a terrain or obstacle plane, supply a
point on it, a normal toward the fluid and a positive ramp width. The ramp
R rises from zero to one over that width using the same quintic. The field
is R curl(A) + grad(R) × A. It vanishes on and behind the plane. This
condition applies to the curl field alone. Keep the plane fixed across
samples when evaluating spatial derivatives.

`zw_log_wind` returns friction velocity divided by kappa times
log(1 + height / roughness). Height is nonnegative. Use consistent length
units and positive roughness, friction velocity and kappa.

## Wakes

`zw_filament` integrates a straight segment from start to end. Positive
circulation follows the right hand rule. At perpendicular distance r the
Vatistas factor is r² / sqrt(r⁴ + core⁴), giving zero induction on the axis.
`zw_ring` sums 3 to 65536 closed polygon edges about the given normal.
Increase the count to resolve a narrow core. Circulation has units of
length squared per time.

## Longitudinal gusts

Zero a separate `zw_gust` per stream. Call `zw_step` with a positive time
increment, airspeed and scale length, and nonnegative target standard
deviation sigma. Read `state.value` after each step. Supply fresh independent
standard normal samples each time. Dryden uses one sample for an exact
first-order transition with time constant length / speed. Von Kármán uses
ZW_MODES samples for a finite approximation to the continuous spectrum
(1 + (1.339 ω length / speed)²)^(-5/6). Logarithmic quadrature mixes
independent first-order processes with unit stationary variance. Each
process uses the exact exponential transition for the given time step.

## Input ranges

Functions return false without changing outputs on invalid arguments.
Vector inputs are passed by value. The gust input can overlap the mode
array because all samples are read before the state is replaced.
Supply the available sample count and initialize the entire state.
Use finite inputs of magnitude at most 1e30, with positive scales, segment
lengths and active normal lengths in [1e-30, 1e30]. Curl coordinates and
time are limited to ±2^48. Keep coordinates local enough to resolve
distances such as the core radius in double precision.
