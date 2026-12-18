# zcaustics

Trace a circular collimated beam along +z onto a square receiver. The
caller supplies all storage. Use consistent length units and wavelengths
in nm. Power is the total incident flux.

## Optics

zc_index evaluates n² = 1 + Σ Bᵢ λ² / (λ² − Cᵢ) with λ in micrometres
for representative crown glass and flint glass, diamond (Peter) and pure
water at 20 °C (Daimon and Masumura).
The interval is 380 through 780 nm. The diamond fit extrapolates above
760 nm. Invalid inputs yield NaN.

zc_snell normalizes both vectors and faces the normal toward the incident
medium. Supply indices in [0.001, 1000]. Total internal reflection gives a
zero transmitted vector and unit reflectance.

zc_emit samples disk area, azimuth and wavelength using Halton bases 2,
3 and 5. Equal spectral endpoints give a monochromatic beam. Distance
is the receiver z coordinate. For aperture radius a and shape p, use

* ZC_FLAT for a single air to medium interface at z = 0 with p = 0.
* ZC_WAVE for z = p sin(πx/a) cos(πy/a), entering the medium.
  Use 0 ≤ p ≤ a and distance > p.
* ZC_LENS for a plano-convex element with exit radius p ≥ a and
  vertex at z = 0. The paraxial focus is at p / (n − 1).
* ZC_PRISM for a triangular wedge with exit face z = −px and entrance
  at z = −pa. Use 0 ≤ p ≤ 10 and distance > pa.

Both solid elements have normal incidence on the flat entrance. Direct
transmission includes both Fresnel factors. Reflected paths leave the
calculation. Rays without forward transmission have zero flux.

## Reconstruction

zc_render replaces a row-major image with y increasing by row. The
receiver spans ±half_width on each axis and must contain every hit.
Each positive hit searches expanding grid rings for its k nearest other
positive hits. Bandwidth is the farthest selected distance with a
one-pixel minimum. If fewer neighbors exist, all available neighbors
contribute. Each cone or Epanechnikov footprint is normalized over the
covered pixel centers, including clipped footprints at the edges.

Multiply summed irradiance by pixel area to recover transmitted power.
RGB channels use analytic two-degree color matching fits followed by
the linear sRGB matrix. Signed out-of-gamut values are preserved.

Use 1 to 8192 hits, 1 to 1024 pixels per side and 1 to 32 neighbors.
Aperture, distance and half_width lie in [1e-12, 1e12]. Lens radius is
at most 1e12. Power and hit flux lie in [0, 1e60]. Capacities count
elements. Supply disjoint buffers. Invalid requests return false before
modifying output.

## Example

Build from this directory and write the wave image as a portable pixmap.

    cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
    ./demo > waves.ppm
