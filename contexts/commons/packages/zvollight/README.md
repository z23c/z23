<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# zvollight

`zvollight` is an ISO C23 CPU implementation of frustum-aligned volumetric
lighting for participating media. It uses caller-owned buffers and the C
standard library. The application demonstrates a sunlit window shaft and a
warm point light on a 16 × 9 × 24 grid over six frames.

## Rendering a frame

1. Describe a perspective camera with `zvl_grid`. Set its orthonormal right,
   up and forward axes, the tangents of the horizontal and vertical half
   fields of view, and positive near and far view depths. Coordinates are
   Y-up for height fog. `zvl_world_to_froxel` and `zvl_froxel_to_world`
   use continuous cell-edge coordinates, with cell centers at `i + 0.5`.
2. Call `zvl_grid_sizes` and allocate two `nx * ny * nz` arrays for raw
   and filtered cells plus an `nx * ny * (nz + 1)` array for integrated
   samples. Pass the element capacities to `zvl_step_frame`. For temporal
   filtering, retain the previous filtered array and grid, and alternate
   between two filtered arrays. Pass NULL history on a camera cut or other
   discontinuity. Alpha weights the current frame, so 1 uses only the current
   frame and 0 gives eligible, clamped history full weight.
3. Supply height fog and optional spherical fog volumes, directional lights,
   point lights and spotlights. The visibility callback receives the world
   position, the unit direction toward the light, and the distance to it
   (infinity for directional lights). Return a visibility from 0 to 1. For
   example, trace toward the light and return 0 when the ray intersects an
   opaque wall outside its window opening. A NULL callback gives full
   visibility.
4. At each opaque pixel, pass normalized screen coordinates and linear
   camera-forward depth to `zvl_sample_volume`. Composite in linear color
   as `sample.rgb + sample.a * opaque_rgb`.

The integrated array is packed RGBA float data in X-fastest order, ready for
conversion or upload to an RGBA16F 3D texture. R, G and B store accumulated
in-scattering and A stores transmittance. Samples lie at the centers of XY
tiles and at exponential Z slice boundaries, including the near plane
(identity) and far plane. For normalized texture coordinates, use screen
`(u, v)` with clamp-to-edge and map depth to
`(0.5 + nz * log(clamp(view_z, near_z, far_z) / near_z) / log(far_z / near_z)) / (nz + 1)`.
Use `1 - v` if the source screen coordinate increases downward. Use sufficient
texture precision for the chosen radiance and optical depths.

## Model and units

- View-depth boundaries follow `near_z * (far_z / near_z)^(k / nz)`.
  The material and light pass shares a sub-froxel Halton offset in bases 2,
  3 and 5. The frame index selects the offset.
- Density is scalar extinction per world unit. Multiplying it by RGB albedo
  gives the scattering coefficients. The remaining extinction is absorption.
  Height fog has constant density below its base and exponential decay above.
  Local spheres add density using a squared radial falloff with zero density
  at the boundary.
- The Henyey–Greenstein phase uses positive `g` for forward scattering. The
  cosine is the dot product of the outward view ray and the direction toward
  the light. Directional lights use constant incident RGB. Local lights use
  softened inverse-square attenuation and a smooth finite-range cutoff.
  Spotlights also smooth between their outer and inner cone cosines.
- Reprojection projects each current cell center into the previous camera.
  It rejects points outside that frustum and clamps sampled history against
  the current raw cell and its six face neighbors before blending. The
  integration pass applies Beer–Lambert extinction along the length of each
  tile-center ray. Its segment weight uses `expm1` near zero extinction
  and exactly equals the segment length at zero extinction.

The public API reports failure through its Boolean return values. Initialize
descriptors and provide valid, disjoint frame buffers. Array capacities count
`zvl_rgba` elements. Scene pointers may be NULL when their counts are zero.
Keep scene data stable during the call, including from a visibility callback.
Discard frame outputs if the frame step fails. Very opaque media can round
transmittance to zero in the output format.

## Build and run

From the package directory:

```sh
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zvollight.c -lm -o test_zvollight
./demo
./test_zvollight
```

The demo prints a quantized FNV-1a digest of all six integrated frames in
canonical byte order, plus CPU milliseconds per frame. Timing is excluded
from the digest.

## References

- Sébastien Hillaire, SIGGRAPH 2015, [Physically Based and Unified Volumetric Rendering in Frostbite](https://www.slideshare.net/slideshow/physically-based-and-unified-volumetric-rendering-in-frostbite/51840934).
- Epic Games, [Volumetric Fog in Unreal Engine](https://dev.epicgames.com/documentation/en-us/unreal-engine/volumetric-fog-in-unreal-engine).
