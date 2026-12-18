# zvoxelao

Sample ambient visibility and a bent lighting direction at one pixel of an
orthographic depth image. The caller supplies all storage. Link with -lm.
See app/main.c for a four-slice example.

## Coordinates and sampling

Depth increases away from the viewer. The normal uses increasing column,
increasing row and toward-viewer axes. Supply a finite front-facing normal
with positive z. Depth is a contiguous row-major array of positive finite
doubles. Capacity counts elements. Pitch is the side of a square pixel in
the same units as depth and radius.

Use 1 to 4096 slices and 1 to 65536 steps. Each slice traces opposite rays
at one-pixel intervals, rounding to the nearest pixel. The first slice runs
along columns. Rays stop at image edges. Off-screen geometry contributes
no occlusion. Full strength extends to half the radius, then the angular
obstruction fades linearly to zero at the radius. Two to four slices are
useful for fast estimates. More slices reduce directional sampling error.

The result must be disjoint from the view and depth storage. Invalid settings,
coordinates or visited depths return false and leave the result unchanged.

## Integral

For each half slice, let s be the normal component along its screen ray and
c the component toward the viewer. The projected cosine is c cos(t) + s sin(t).
Integrating against sin(t) from zero to the clipped horizon h gives

    (c sin²(h) + s (h - sin(h) cos(h))) / 2

The ratio of summed visible and open integrals gives visibility. The bent
direction is the normalized first moment of the visible cosine distribution,
with the input direction as fallback. The angular integral is analytic.
Depth sampling and azimuth quadrature are discrete approximations.

zvoxelao_slice takes signed limits straddling zero within [-π, π] and a
projected unit normal tilt within [-π/2, π/2]. It clips to the facing
hemisphere. A level normal with limits -π/2 and π/4 gives 0.75.
A symmetric opening from -π/4 to π/4 gives 0.5.

gtao_multibounce applies the cubic approximation per linear RGB channel.
Supply visibility and reflectance in [0, 1]. The digest rounds visibility
and bent x, y, z to billionths and folds signed 32-bit words low byte first
using 64-bit FNV-1a.
