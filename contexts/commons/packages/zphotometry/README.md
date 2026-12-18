# zphotometry

Double precision photometry for caller-owned data. Link the source with the
math library and include `zphotometry/zphotometry.h`. Distances are metres,
areas are square metres and angles are radians. Scalar errors return NaN.
The camera and colour calls return false on error and preserve the output.

## Lighting

A uniform beam of full width w spans 4π sin²(w/4) steradians. Use
`zphotometry_cd` to divide lumens by this angle, then `zphotometry_ray_lux`
to apply the incidence cosine and inverse square falloff. A point source
uses 4π steradians. A directional source takes normal illuminance in lux
and applies only the incidence cosine. Cosines range from zero to one.

A surface receiving one lumen per square metre has one lux. A one-sided
Lambertian emitter has luminance Φ/(πA) in nits and intensity LA cos(θ)
in candela. The hemisphere spans 2π steradians and its projected solid
angle is π.

## IES web

Supply decoded candela values in row-major order. Use 2 to 4096 increasing
vertical angles in [0, π] and 1 to 4096 increasing horizontal angles starting
at zero and below 2π. Expand any horizontal symmetry first. A single column
is rotationally symmetric. The last column wraps to the first. Intensity is
zero beyond the vertical coverage. Capacity is the number of available
candela values. The three read-only arrays may overlap.

Sampling validates the axes and the four contributing values. Flux visits
every sample, integrates each linear azimuth segment, then integrates the
linear ring means against sin(θ) analytically. Accuracy for a continuous
source also depends on the spacing of the measured angles.

## Camera and colour

Supply positive f-number, shutter seconds, ISO speed and a transmission
factor q in (0, 1]. At q = 0.65 the multiplier is 1/(1.2 × 2^EV100).
Multiply scene luminance in nits by this value before tone mapping.

The temperature model uses the Kang Planckian fit from 1667 K up to
4000 K and CIE daylight from 4000 K through 25000 K. These are distinct
loci with a small step at the switch. The xy chromaticity is converted at
unit Y to linear sRGB without clipping. Channels can exceed one or become
negative near the gamut boundary.
