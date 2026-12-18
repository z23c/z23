# zlensoptics

A centred camera lens model in ISO C23. Compile the source with the include
directory on the header path and link the math library. See `app/main.c`
for a two-metre focus pull and a ray intercept.

## Prescription

Lengths are in millimetres. Light travels along positive z from the first
vertex at zero. Each surface gives its signed radius (positive for a centre
to the right, zero for a plane), distance to the next vertex, clear radius
and following medium. Set the last distance to zero. A plane between like
media acts as an iris. Supply physically ordered, nonintersecting caps.

The lens borrows an array with `count` active entries and `capacity` slots.
Keep result storage separate from that array. Functions publish results only
on success. Rays pass by value, so the same variable can receive the result.

`zl_index` fits a two-term Cauchy curve to the d-line index and Abbe number.
Zero Abbe number selects a constant index. Wavelengths are in nanometres.

## Imaging

`zl_abcd` maps height and angle in radians between vertex planes, including
for afocal systems. `zl_analyse` gives image-side focal length, principal
planes and pupils. Front positions use the first vertex and rear positions
use the last, all signed along z. Infinite focal or pupil positions return
`ZL_RANGE`. The smallest projected aperture for axial parallel light sets
the stop. The f-number uses the absolute focal length and entrance diameter.

`zl_pull` takes positive object distance measured left of the first vertex,
sensor distance right of the last vertex and acceptable blur diameter.
It returns the sharp sensor setting, geometric blur diameter at the supplied
sensor and object distance for which infinity just meets the blur tolerance.
`zl_thin` places both vertices at the thin lens. These calculations assume
a fixed stop and a real image. For closer subjects or off-axis clipping,
use `zl_trace` to sample the actual transmitted bundle. It returns the last
intersection and unit direction, distinguishing a miss, clipping and total
internal reflection.

`zl_rgb` reports conjugate distances and signed image heights at each
colour's own focus for 656.27, 587.56 and 486.13 nm, in that order.
Longitudinal and lateral differences are blue minus red.
