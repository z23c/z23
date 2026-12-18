# zwaterwake

Use a row-major array of width × height cells, with both dimensions at least
two. Set capacity in cells, fill positive still-water depths and start with
zero surface elevations and face fluxes. Distances are metres and time is
seconds. The array stays with the caller. Each operation returns false on
invalid input and leaves its destination unchanged.

## Ripples

Each step advances the linear shallow-water equations on a square mesh.
The positive face fluxes qx and qy (square metres per second) advance a
half step ahead of elevation eta. Pressure gradients use the arithmetic
mean of adjacent depths. Each shared flux enters the two cells with opposite
signs. The fastest cell must satisfy sqrt(gravity × depth) × dt / dx ≤ 1/√2.

A zero sponge width gives rigid walls. A positive width in cells leaves
at least one interior row and column. Both flux and elevation decay
exponentially at a rate proportional to squared penetration into the layer.
Allow several wavelengths for gradual absorption. Residual reflection varies
with resolution, wavelength and incidence.

## Hull and wake

Stamp positive displaced volume in cubic metres at the initial position.
For each move stamp its negative at the old position and its positive at
the new one, then step. Four bilinear weights distribute the volume.
Measure into a separate sample to get elevation, slopes, upward unit normal
and forward and port tilt in radians. At interior grid lines the derivative
averages both sides. Drag in newtons estimates uphill wave resistance from
density in kg/m³ times volume, gravity and positive forward slope. It is
zero at rest. Speed affects the moving disturbance through hull motion.

The independent deep-water Kelvin field takes a positive speed and a crest
amplitude. Rotate the observation point into aft and lateral coordinates.
For absolute lateral to aft ratio r, the two stationary directions have
tangents solving 2r t² − t + r = 0. They merge at r = 1/√8, giving the
half-angle asin(1/3). The divergent weight increases from zero on axis to
match the transverse weight at the cusp. Add the result to the displayed
surface once per frame.

## Numerical limits

Use finite inputs. Positive physical scales (depth, spacing, time step,
gravity, density and wake speed) range from 1e-30 to 1e30. Volume magnitude
and hull speed are bounded by 1e30, coordinates and amplitudes by 1e60.
Stepping checks all depths and reserves arithmetic headroom using conservative
bounds of 1e60 for elevation and 1e100 for flux. Sampling and stamping
inspect only their local surface values.

Build from this directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/zwaterwake.c app/main.c -lm`.
Substitute `tests/test_zwaterwake.c` for the demo to run the analytical checks.
