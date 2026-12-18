# zwaveeq

A cell-centered scalar acoustic wave solver on a uniform cubic mesh.
Link the source with the math library. The demo emits a sampled response
as time and pressure columns.

## Storage and timing

Supply three contiguous grids of doubles to `zwaveeq_init`. Capacity is
in elements. Use distinct storage for the state, fields and optional
read-only obstacle mask. Keep them alive throughout the run. Index each
grid as `(z*ny + y)*nx + x`. Nonzero mask bytes mark rigid solids.

Initialization clears all three grids on success. Each axis needs at
least three cells. Positive speed, time step and spacing must give
`lambda = c*dt/h <= 1/sqrt(3)`. A rejected configuration leaves the
state and buffers unchanged. Set initial values in `previous` and
`pressure` at times -dt and 0. Leave solids at zero and keep the grid
parameters and pointers intact. Each successful step rotates the buffers.
A numerical failure may alter the scratch grid only.

Pass a null source for free evolution or add a pressure increment to one
fluid cell at the new time. Gaussian width is the standard deviation in
seconds. Ricker frequency is in cycles per second. Choose a wavelet well
below the grid's spatial and temporal sampling limits. For a unit impulse,
inject one once, then sample `zwaveeq_probe` after each step into a
caller-owned array. Fractional coordinates interpolate between cell
centers numbered from zero. Invalid coordinates return NaN.

## Boundaries and energy

A missing or solid neighbor contributes zero normal flux. With Mur enabled
the outer cells instead use the first-order outgoing update along the
inward neighbor direction, including diagonal distances on edges and
corners. Keep sources and obstacles inside this shell. The optional sponge
uses a quadratic increase in damping toward the outer faces. Reflection
depends on incidence angle, layer width and frequency.

For consecutive fields u and v, the normalized half-step energy is

    E = (sum_cells (u-v)^2 + lambda^2 sum_edges (u_i-u_j)(v_i-v_j)) / 2

Each fluid pair sharing a face contributes once. Multiplying the leapfrog
equation by the difference between the new and previous fields and summing
by parts gives E(new,u) = E(u,v) for a closed, undriven, undamped box.
The test checks the cell-centered cosine mode against the discrete
dispersion relation and compares squared late pressure at a fixed probe
with and without absorption.
