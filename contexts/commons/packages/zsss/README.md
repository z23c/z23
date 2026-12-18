# zsss

Double precision subsurface scattering for path tracing and screen-space filtering.
Compile `src/zsss.c` with `-std=c23 -Iinclude` and link with `-lm`.

## Radial diffusion

For diffuse albedo A in [0, 1] and mean free path L, use
`d = L / zsss_scale(A)`. The scale is 1.9 − A + 3.5(A − 0.8)².
Use the same length unit for d and radius r. The area profile
`zsss_profile(A, r, d)` is singular at the origin. Its annular density
2πrR(r) is a mixture of exponentials with means d and 3d and masses
A/4 and 3A/4, so the integrated reflectance is A.

Draw u uniformly in [0, 1), take `r = zsss_sample(u, d)`, and draw an
independent uniform azimuth. The radial probability density is
(exp(−r/d) + exp(−r/(3d))) / (4d). `zsss_cdf(r, d)` returns its integral
from zero. The sampler and CDF both include the origin.

## Screen-space diffusion

Supply positive RGB distances in pixels to `zsss_kernel`. For example,
try (2, 0.8, 0.35) for skin or (2, 1.9, 1.8) for pale marble.
Reserve radius + 1 RGB entries. Entry zero is the center and each
remaining entry applies at both signs of its offset. The kernel integrates
two symmetric exponential lobes over pixel bins and normalizes each channel
over the chosen support. This separable approximation has square support.

`zsss_filter` takes distinct input, intermediate and output planes of
width × height RGB values. Capacity is the available pixel count per plane.
Pass the number of kernel entries as count. A single row gives a 1D pass.
Use finite nonnegative linear irradiance. Optional linear depth is a plane
of nonnegative doubles. Set depth_sigma to a positive length in depth units.
Each pass multiplies tap weights by exp(−0.5(Δdepth / depth_sigma)²) and
renormalizes at edges. A null depth plane gives ordinary convolution.

## Transmission and errors

Apply `zsss_transmission(extinction, thickness)` per channel to backlight.
Extinction is measured in inverse thickness units. Both inputs are nonnegative.
Scalar functions return NaN for invalid arguments or unrepresentable large
results. Array functions return false on invalid inputs before writing.
All buffers belong to the caller.
