# zbloom

The pipeline operates on row-major planes of linear luminance. All sizes and
capacities count doubles. Each call returns true on success. Keep separate
planes and scratch disjoint. Samples range from zero through DBL_MAX / 64.

1. Use `zbloom_bright` to extract highlights into a second plane of equal
   size. For excess d above threshold and half-width k, the response rises
   from zero to d through (d+k)²/(4k) between −k and k. Choose k between
   zero and the threshold. Zero selects a hard knee.
2. Run `zbloom_chain` on the highlights. Both dimensions must halve evenly
   at each requested level. Supply the sum of the reduced pixel counts as
   scratch capacity. Three reductions of an 8 by 8 plane use 16+4+1 doubles.
   The reconstructed highlights replace the original highlights.
3. Use `zbloom_glare` to generate a unit-sum diffraction kernel per band.
   The caller chooses the convolution extent and how to mix the result.

## Sampling and energy

The 13 bilinear samples in `zbloom_down` surround the center of a two by two
source footprint. Four overlapping boxes on a grid of spacing two each
carry 1/8. The inner box carries 1/2. Optional Karis weighting normalizes
inverse luminance weights 1/(1+L) within and across boxes on the first
reduction. This preserves a uniform field and attenuates isolated peaks.

Periodic edges preserve the mean even for highlights near a border.
A reduced pixel covers four times the area. The separable tent in
`zbloom_up` uses [1,2,1]/4 per axis with bilinear reconstruction.
At every step the fine plane becomes (1−alpha) fine + alpha reconstructed
coarse, with alpha from zero through one. For a pyramid built from one
plane the final sum equals the input sum up to rounding in linear mode.
Karis weighting can reduce that sum.

## Lens parameters

Zero blades select the circular Airy intensity (2 J₁(x)/x)². For 3 through
64 blades the kernel integrates the complex Fraunhofer amplitude along the
edges of a regular polygon of unit circumradius. Rotation sets the first
edge normal in radians within ±2π. Scale is phase per pixel at the aperture
rim in the central band, from 1e−6 to 1e6.

Channels −1, 0 and +1 use relative wavelength 1 + channel × dispersion,
with dispersion from zero to 0.5. This ratio scales the diffraction width
and the radial ghost vector together. Set ghost_x and ghost_y in pixels
from the kernel center, each within ±1e6. Each sampled kernel is normalized
over its finite window.

Build the example from this directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/zbloom.c app/main.c -lm`.
