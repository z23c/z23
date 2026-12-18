# zmotionfield

Unified screen-space motion and temporal reconstruction for camera motion,
rigid objects, wind-driven vegetation, and skinned meshes.

## Motion

Load current and previous unjittered view-projection matrices using row-major
storage and column-vector multiplication. Camera motion projects the same
world position twice. Rigid motion also transforms the same local position
by each frame's model matrix. Wind adds a local displacement of
`amplitude * sin(angular_frequency * time + phase)` before each model
transform. Supply an amplitude and phase for each surface sample. Skinned
motion applies both bone palettes to the same bind position and then applies
the corresponding model transforms.

The returned velocity is current UV minus previous UV. U increases rightward
and V increases downward. Off-screen projections can have valid velocities.
A nonfinite or degenerate projection or a point behind either camera returns
zero velocity with `valid == false`.

Use `zmf_reprojection_pixels` for the backward pixel offsets consumed by
`ztaa` and the packed motion plane in `zdenoise`. Use
`zmf_blur_velocity` for the forward pixel offset consumed by `zmotionblur`.
The full forward offset already includes camera motion.

## Temporal reconstruction

Supply current linear RGB, matching scene geometry, a motion vector for
each pixel, and the previous resolved frame. Depths must be positive,
linear, and comparable between frames. Normals must use a shared coordinate
space. Keep object IDs stable across frames and give different surfaces
distinct IDs when they can uncover one another.

The reprojected nearest sample must pass the object ID, relative depth, and
normal alignment tests. Each bilinear tap is tested independently. The
confidence combines geometric agreement and surviving bilinear coverage.
The resolver clamps the resulting history color to the variance bounds of
compatible current samples in a 3×3 YCoCg neighborhood. It then increases
the current-frame contribution with motion speed and declining confidence,
using the supplied `alpha_min` and `alpha_max` as the limits on the blend
factor before confidence weighting.

Pass the output as history on the next frame. Initialization, disocclusion,
and camera cuts use the current color with an age of one. A cut clears the
history mask and accepts null motion. The optional mask reports validity and
confidence for each output. All buffers are caller-owned.

The package checks exercise analytic displacements, uncovered background,
hard cuts, and motion offsets passed to the existing temporal and blur
filters. The app runs the same core scenarios and prints their digest.

Reprojection, geometry validation, and variance clipping follow the
techniques described in [A Survey of Temporal Antialiasing Techniques](https://diglib.eg.org/items/cfa6a05c-53b3-4ee1-979d-48abc6225f6b).
