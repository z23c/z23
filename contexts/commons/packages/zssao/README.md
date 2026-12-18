# zssao

A double-precision CPU reference for ground-truth horizon-based ambient
occlusion. Link the source with the C math library. The demo computes a
visibility image, filters it and evaluates three linear albedo channels.

## Geometry and storage

Use tightly packed row-major arrays with x increasing across columns, y
increasing down rows and positive z pointing toward the orthographic camera.
Depth is positive distance away from the camera. Supply finite unit normals
with nonnegative z. Pixel size is the distance between adjacent pixel centers
in the same units as depth.

The view capacity covers each geometry array. The other capacity covers
each remaining array in that call. Both count pixels. Provide separate,
nonoverlapping storage for every array. Image functions return false on
invalid input before writing results. Radius is 1 through 65535 pixels and
slice count is 2 through 65535.

## Integration

Each slice uses two opposing rays. At each whole pixel distance, bilinear
depth gives the elevation of a possible blocker. Search ends at the image
boundary or the radius. Missing samples leave the horizon open. Only
geometry captured by the depth image can contribute.

For each ray let p be the normal component along the ray and q its component
toward the camera. The polar angle h runs from the view axis to the nearest
horizon, capped at atan2(p,q) + π/2. Reversing the ray gives the opposite
limit of the projected hemisphere.

The visible arc contributes p A + q B, where A = (h − sin(h) cos(h))/2 and
B = sin²(h)/2. These integrate the projected cosine with the spherical area
element. Divide the sum over both sides by the number of slices. Only the
azimuth and depth search are sampled. The solid-angle first moment adds A
along the ray and B toward the camera. Normalize the sum for the bent normal,
using the surface normal if the moment vanishes.

## Bounce and filtering

Call zssao_bounce separately for each albedo channel. Both arguments range
from zero to one. Invalid arguments yield NaN. Zero albedo and the visibility
endpoints are unchanged. For positive albedo and interior visibility the
cubic fit has a lower bound one representable step above the input to keep
the gain strictly positive even where the fitted curve dips below it.

zssao_filter takes visibility in [0,1]. It runs horizontal then vertical
normalized Gaussian passes through caller scratch. Supply positive finite
standard deviations in pixels, depth units and Euclidean distance between
unit normals. Both passes use the original geometry.
