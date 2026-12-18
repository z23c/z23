# zhydro

A two-dimensional finite-volume Saint-Venant solver for a rectangular basin
with reflecting walls. All quantities use double precision and SI units.

## Basin

Provide a row-major array of `nx * ny` cells and a separate work array
twice that size. Capacities count cells. Keep both arrays and the grid
descriptor disjoint. Set `dx`, `dy`, gravitational acceleration and the
nonnegative Manning coefficient. Zero friction gives inviscid flow.

Each cell stores depth `h`, discharges `hu` and `hv`, and fixed bed elevation.
For a still lake set depth to the positive part of the water level minus
bed elevation and set both discharges to zero. Dry cells require zero
discharge. Depths at or below 1e-12 m retain water but lose momentum
during integration.

Call `zhydro_step` with a finite positive time ceiling and accumulate its
returned duration. Zero indicates rejection and leaves the basin intact.
Work contents are temporary. Lengths and gravity must lie between 1e-30
and 1e30. Depth, absolute bed elevation, speed components and roughness
are bounded by 1e30.

## Method

Audusse hydrostatic reconstruction cuts both columns at the higher bed.
The Rusanov flux uses the faster reconstructed signal. Subtracting each
cell's own pressure leaves a factored difference of squared depths.
Resting face differences within four rounding units of the larger column
are treated as zero.

Each SSP-RK2 stage limits the directional Courant numbers to 0.4.
Reconstructed depths never exceed the original columns, so the combined
outgoing depth fraction is bounded by 0.8. A tighter second stage bound
restarts the step. A split Manning update integrates quadratic drag at
fixed depth after the transport step.

## Hull motion

Call `zhydro_wake` to move a positive thickness of water from a hull
cell into a face neighbor. The remaining water retains its velocity.
The transferred portion arrives with the specified velocity, allowing
the hull to impart momentum while conserving volume. The function
returns false on rejection. See `app/main.c` for a single impulse.
