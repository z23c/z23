# zssr

Screen-space specular reflections in C23. Link the source with the math
library. All storage belongs to the caller. Vector components and depth
calculations use double precision.

## Depth and projection

Pass a row-major depth image in [0, 1] and a separate array of
`zssr_size(width, height)` doubles to `zssr_build`. Counts are in doubles.
A size of zero indicates invalid dimensions or overflow. Keep the resulting
map and its dimensions unchanged while tracing. Each level halves both
dimensions, rounding up. Standard depth uses the minimum and clears to 1.
Reversed depth uses the maximum and clears to 0. Clear values mean empty space.

## Sampling and tracing

Use a tangent frame with +Z along the surface normal. Supply the direction
toward the viewer with positive Z, GGX alpha in [0, 1] and two independent
uniform variates in [0, 1). The visible-normal sampler stretches the view,
warps a disk sample and unstretches the normal. The result contains the
sampled half vector, the exact reflection and a tracing direction with a
positive grazing floor. The floor biases rays below the horizon.

Transform the tracing direction into the scene frame. Project a segment
starting beyond the originating surface into pixel coordinates with centers
at half integers and affine device depth. Start inside the viewport. The end
may lie outside. Coordinates and vector inputs have magnitude at most 1e12
per component. Set a positive edge fade width in pixels and a positive cell
budget. Use linear mode to visit individual pixels.

The tracer clips the segment, skips empty cells at their exact boundaries
and descends for possible intersections. At a pixel, a secant step solves
the front crossing. A ray entering behind the surface must be within the
specified thickness in device depth units. Each depth lookup costs one step.
A miss or exhausted budget returns zero confidence. Invalid input clears
the valid flag.

## Lighting

Use the hit pixel as a row-major color index. Confidence combines a smooth
edge fade with attenuation by projected cone radius. For a box centered at
the probe, pass a strictly interior world position, world reflection direction,
probe center and positive half extents to `zssr_parallax`. Sample the cubemap
along the returned unit vector. A zero vector indicates invalid input.
Use `zssr_blend` with the screen color, cubemap color and confidence to mix
linear light. The caller supplies the texture samples.
