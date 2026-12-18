# zrenderqual

M1 T4 exercises the live C23 mesh, camera, renderer and profiler packages.
The manifest pins their local package roots. The library and demo use no heap.

Call `zrq_render_frame` with a caller-owned frame, a view index from 0 through
3, a nanosecond clock callback, its context and a frame budget in ns. A false
return clears the entire supplied frame. Budget overruns preserve the results
and clear `within_budget`. The demo uses simulated ticks. Supply a monotonic
clock for measurements on a device. The callback runs at four stage boundaries.

## Qualification

1. Build a 12-triangle box and a two-triangle plane with zmesh. Check their
   bounds, positions, indices and unit normals before using either mesh.
2. Orbit an orthographic zcamera at +Z, +X, -Z and -X. Bits 0 through 3
   represent the box, backdrop, behind-camera box and above-frustum box.
   Both visibility and draw masks must equal 3.
3. Rasterize near geometry first. zrender supplies RGBA triangle coverage.
   The package resolves depth per pixel and counts strictly farther fragments
   rejected from the backdrop. The cardinal views keep all covered triangles
   at constant depth. This fixture does not handle arbitrary camera angles.
   Tests check all 64 by 64 colors and depths and FNV-1a-64 over row-major
   RGBA bytes, including transparent black outside the plane.
4. zprofile measures mesh_gen, cull and raster, including digest calculation.
   The frame statistics cover one frame. Memory counters track the lifetime
   of the scene scratch including coverage, excluding the caller's frame.
   Tests inject 1000, 2000 and 3000 ns stage intervals, check both sides of
   the budget boundary and verify zeroed output after a late clock reversal.

## Rendered output

Pass backend readback buffers to `zrq_qualify_hw_frame` as tightly packed,
row-major RGBA8 and optional 16-bit depth. Match the reference dimensions and
row order to the candidate. Depth uses 65535 for clear and includes zero as
a valid sample. A missing or fully cleared depth plane fails when
`require_nonempty_depth` is enabled. Reported depth extrema omit clear samples.

Coverage counts pixels with any nonzero RGB component regardless of alpha.
Mean luma uses weights 0.2126, 0.7152 and 0.0722 on the encoded RGB values and
is normalized to [0, 1]. The saturated fraction counts pixels with weighted
luma at or above 250 on the 8-bit scale. Parity uses all four channels, reports
mean absolute error in 8-bit units and gives infinite PSNR for exact matches.

The default budget sets a 16.7 ms ceiling on the larger of the supplied CPU and
GPU frame times, 256 MiB RAM, 512 MiB VRAM, at least 1% coverage, at most 5%
saturated pixels, at least 35 dB PSNR and at most 4 levels of mean absolute
error. It also requires covered depth and a nonzero draw count. With no
reference, parity metrics are zero and the parity check is omitted. The caller
supplies draw and triangle counts and measures resource use.

A failed qualification still reports measurements and fault bits. Invalid
arguments clear the report. The frame digest hashes 32-bit width and height
in little-endian order, a byte signaling depth presence, then each pixel's
RGBA bytes and optional little-endian depth in scan order. The orbit helper
runs all four software fixture views with the supplied time ceiling, requires
their coverage spread to stay within two percentage points, and hashes their
64-bit digests in little-endian view order using FNV-1a-64.

Run the registered `commons_package_tests` group or build the test from this
directory with a C23 compiler and the four sibling packages.

```sh
cc -std=c23 -Wall -Wextra -Werror -Iinclude src/zrenderqual.c src/zrq_hwqual.c \
  -I../zcamera/include ../zcamera/src/zcamera.c \
  -I../zmesh/include ../zmesh/src/zmesh.c \
  -I../zprofile/include ../zprofile/src/zprofile.c \
  -I../zrender/include ../zrender/src/zrender.c \
  tests/test_zrenderqual.c -lm -o test_zrenderqual
./test_zrenderqual
```

Licensed under Apache-2.0.
