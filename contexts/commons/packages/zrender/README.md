# zrender — camera, draw queue, and HUD layout

Standalone C23 package. The caller owns every buffer. There is no
allocator, no global state, and no display dependency.

`zrender_camera_perspective` and `zrender_camera_ortho` build a
column-major look-at view and projection. Non-finite or degenerate
fov, aspect, near/far, or up vectors fail closed and leave the camera
unchanged. `zrender_frustum_from_vp` extracts six frustum
planes. Sphere and AABB tests return outside, inside, or crossing.

`zrender_queue` is a draw stream over caller storage. The 64-bit sort
key is `layer << 56 | pipeline << 40 | material << 24 | depth_u24`.
Opaque depth keys sort front-to-back. Transparent keys sort
back-to-front. `zrender_queue_sort` is a stable in-place radix sort
using caller scratch. `zrender_queue_batch` merges consecutive draws
that share pipeline, material, mesh, flags, and a contiguous instance
range. `before` and `after` are the exact draw counts.

`zrender_raster_clear`, `zrender_raster_rect`, and
`zrender_raster_triangle_2d` write a clipped RGBA8 framebuffer.
`zrender_fb_checksum` is FNV-1a over those bytes.

`zui_layout_compute` lays out a topologically ordered node list
(`parent_idx == -1` or a strictly earlier parent) into `{x,y,w,h}`
rects. NaN, negative sizes, and cyclic parents fail without writing
the output. `zui_hit_test` walks reverse index order. `zui_focus_next`
skips hidden and non-focusable nodes.

## Rendering pipeline

Build all `src/*.c` with `-Iinclude` and link with `-lm`. Every declaration is
in `zrender/zrender.h`. The pipeline runs
on the CPU and produces data for upload. It owns no device or heap resources.

* The clustered-light calls partition the negative-Z view frustum. Set the
  half-angle tangents to the reciprocals of projection entries 0 and 5.
  Assign point and spot range spheres, then read each cell's offset and
  count into the index array. Apply spot cones in the shading pass.
  Increase capacity by the reported overflow for a complete list.
* The shadow-map calls map four directional shadow windows to physical tile
  numbers. Begin each frame at the camera's light-space XY position,
  invalidate old and new caster bounds, then request pages in descending
  priority. Render dirty tiles before clearing their dirty flags.
* The Hi-Z pyramid borrows the base depth image. Allocate the number of
  floats returned by `zrender_hiz_storage` for the other levels. Build
  the pyramid from opaque occluders with the same view-projection as the
  candidates. Pass the resulting pyramid to `zrender_cull_indirect`.
  Upload the written prefix of 20-byte commands in its original order.

## Tests

`tests/test_zrender.c` and `zrender selftest` cover culling, sorting,
a 1000-draw collapse into 5 instanced batches, raster checksums, flex
rects, hit testing, focus, and a 10 000-draw plus 1 000-node timing
line. Build with `-std=c23 -Werror -pedantic` and link `-lm`.

## License

Apache-2.0. See `LICENSE`.
