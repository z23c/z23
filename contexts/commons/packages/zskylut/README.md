# zskylut

A double-precision spherical atmosphere for unit white sunlight and a black
ground. Distances are kilometres. RGB values are linear and exclude the solar
disk. Ground and outer radii are 6360 and 6460. Rayleigh and Mie scale heights
are 8 and 1.2. The aerosol phase follows Henyey–Greenstein with g = 0.8.
Ozone density rises linearly from zero at 10 to one at 25 and falls to zero
at 40.

## Generating tables

1. Fill a caller-owned `zsky_trans` with `zsky_transmittance`. For radius r,
   let p be the tangent distance to the ground and H its value at the outer
   radius. Rows use p/H. Columns normalize the distance to the outer boundary
   between the vertical distance and p + H. Use `zsky_sample` for bilinear
   lookup by altitude and zenith cosine. Ground interception returns zero.
2. Pass that table to `zsky_scattering` with a separate `zsky_multi` destination.
   Columns span solar zenith cosines from −1 to 1. Rows are uniform in the
   square root of altitude. An equal-solid-angle quadrature averages direct
   scattering and the response f to uniform incident radiance. Each channel
   stores f and the isotropic estimate psi = mean direct scattering / (1 − f).
   Deep shadow can yield zero.
3. Use both tables in `zsky_panorama` or `zsky_aerial`. Each pixel contains
   in-scattered light and transmission. Composite a surface by adding its
   radiance times transmission to the in-scattered light.

Azimuth starts at zero towards the sun and spans one turn, excluding the
repeated endpoint. Elevation runs from nadir to zenith inclusive. The index
is (slice × height + row) × width + column. A panorama uses one slice ending
at the first boundary. A volume samples distances uniformly from zero to
far_km inclusive, stopping each ray at the first boundary.

Pass separate storage and capacity in pixels. Width must be positive, height
and volume depth at least two, altitude in [0, 100], solar cosine in [−1, 1]
and far distance finite and nonnegative. Functions return false for invalid
arguments. See `app/main.c` for a complete example. Link with the math library.
