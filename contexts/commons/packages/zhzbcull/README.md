# zhzbcull

Depth runs from 0 at the far plane to 1 at the near plane. Clear the
row-major image to zero and draw triangles in pixel coordinates with
the origin at the bottom left. A triangle covers a pixel only when all four
corners lie inside or on its edges. The rasterizer rounds the minimum corner
depth toward zero and keeps the largest such value across triangles.
Triangles sharing an edge can leave pixels along the seam visible.

Provide separate storage for the base image and pyramid. Count both in
floats. Use `zhzbcull_size` to size the pyramid, then `zhzbcull_build` to
copy the base and append levels through 1 by 1. Keep the resulting data
and image dimensions unchanged during queries.

Each axis halves with rounding down until it reaches one. A parent at i
covers children starting at 2i, taking two on even axes, three on odd
axes and one on singleton axes. Overlapping cells include the extra edge.
The minimum therefore represents the farthest covered sample.

Pass a row-major world-to-clip matrix acting on column vectors and a
world box to `zhzbcull_project`. Clip depth ranges from zero to w.
The eight corners bound the projected coordinates while w stays positive.
The result uses normalized coordinates in [-1,1]. Near-plane contact,
eye-plane crossings and empty projections yield an invalid rectangle,
which `zhzbcull_occluded` treats as visible.

Both rectangle endpoints map to inclusive pixel indices. Halving an
index and clamping to the last parent always picks a cell containing
that pixel. The mapping is monotone, so once the endpoints differ by at
most one on each axis, four samples cover the entire rectangle. Each
minimum must strictly exceed the nearest box depth to report occlusion.
The pixel bounds and depth comparison reserve eight double epsilons for projection rounding.

## Current-camera interiors

Run `zhzbcull_interiors` before each build with the current matrix and
opaque solid boxes. Supply only volumes known to be inside the building.
Bounding boxes around courtyards or open doorways are unsafe. Check both
return values and skip culling on failure.

The pass clears the base to zero and insets each face by 1/32 of the axis
length. It skips eye and near crossings. A pixel must fit entirely inside
one projected face. Its minimum vertex depth bounds that face from below.
Overlapping faces keep the larger bound.
