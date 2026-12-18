# zlightfield

A caller-owned light field for tracing rays through an array of point probes.
Compile the sources with C23, the include directory and the math library.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o demo
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zlightfield.c -lm -o test
```

## Capture

Supply one center per probe and a contiguous square image per center in
the same order. Side lengths are multiples of four from 4 to 65536.
Decode pixel centers at ((x + 0.5) / side, (y + 0.5) / side). Each row
runs along increasing u, starting with the row nearest v = 0. The positive
z pole maps to the center and the negative pole maps to the corners.
Within a hemisphere the diamond radius is sqrt(1 - abs(z)) and the
fraction along each edge is linear in azimuth. This gives equal solid
angle per unit image area. The lower hemisphere folds into the corners.

Store first-surface radial distance, world-space unit normal facing the
probe and nonnegative linear RGB. Give zl_build distinct buffers for the
volume, centers, texels and one minimum distance per 4 by 4 tile.
Capacities count elements. Keep all buffers alive and unchanged during
queries. Rebuild after editing a capture. Invalid builds return false.
Coordinates, radiance and distances are limited to magnitude 1e30.
Use zl_sample for bilinear radiance with reflected edge addressing.

## Tracing

zl_trace normalizes the direction and returns the nearest front-facing
hit in (0, limit]. Zero contributors means a miss or invalid input.
The ray sweeps an angle around the probe. Equal-area projection bends
the path, so the marcher projects short angular intervals into the atlas.
It skips intervals whose farthest radius plus thickness falls short of
the minimum depth in all covered tiles. Fine steps intersect local
tangent planes and require the resulting point to project into the
source texel. Thickness is the maximum absolute radial difference from
the captured sample, in world units. Start with a few texel widths at
the target distance. Tight tolerances can reject slanted surfaces.

Only probes agreeing on the nearest distance and normal blend their
radiance, weighted by inverse one plus squared distance to the ray origin.
Other probes can fill gaps in a capture. A single depth layer cannot
represent hidden geometry. Thin features, silhouettes and unseen surfaces
can still cause misses or light leaks. Add viewpoints across occluders.

For zl_gather, start on a surface with the incoming direction pointing
toward it. Roughness varies from mirror reflection at zero to cosine
hemisphere sampling at one. Up to 4096 deterministic paths accumulate
up to 32 surface samples each. Gain in [0,1] attenuates successive
bounces. Use direct radiance captures to avoid counting indirect light
twice. Work scales with probe count, angular span, resolution and path
count. zl_digest folds the hit fields in fixed byte order, ignoring
padding and the sign of zero.

## Directional visibility

`zl_visibility` converts a dense byte occupancy grid to reciprocal
first-hit links for nearby transport. Flatten cells as x + nx*(y + ny*z).
Pass the exact cell count and a separate array of six uint32_t per cell.
Three linear sweeps connect consecutive opaque cells along each axis.
A zero byte represents empty space. Even a nonreflecting opaque cell
terminates a ray. The result can go directly to `zgi_near` in zgi.
Keep the table across lighting changes and rebuild after occupancy edits.
