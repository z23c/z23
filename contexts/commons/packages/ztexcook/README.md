# ztexcook

Caller-owned ISO C23 cooker for GPU block textures. It builds mip pyramids
and compresses them to BC1, BC4, BC5, and BC7 mode 6. The library allocates
nothing: every output buffer belongs to the caller.

## What it cooks

- Albedo is RGBA8. Mips decode sRGB to linear light, filter, and encode
  sRGB again. Alpha stays linear.
- Roughness, ambient occlusion, and height are one UNORM channel (BC4).
- Tangent-space normals are RGBA8, or XY only for BC5. Filtering
  reconstructs a unit vector and renormalizes after the sample average.
  A two-channel source rebuilds Z as `sqrt(max(0, 1-x*x-y*y))`.
- BC1 uses a bounding-box candidate and a short principal-axis candidate,
  then keeps the lower error. BC7 mode 6 uses the farthest texel pair and
  the channel bounding box, each with both endpoint p-bits.
- Partial blocks clamp to the edge texel. Dimensions need not be multiples
  of four.

## Container

`ztc_cook_texture` writes a little-endian `ZTC1` header (32 bytes) and then
every cooked mip, base first:

| offset | field |
| --- | --- |
| 0 | magic `ZTC1` |
| 4 | format (`1` BC1, `4` BC4, `5` BC5, `7` BC7) |
| 8 | width |
| 12 | height |
| 16 | mip count |
| 20 | flags (one color space, one filter) |
| 24 | FNV-1a 64 of the payload |

`ztc_parse_header` rejects a short buffer, a bad magic or flag set, a mip
chain that does not match the dimensions, a trailing byte, and a payload
whose hash does not match. On failure the caller's header struct is left
unchanged.

`ztc_cook_scratch_bytes` is the scratch the cooker needs to ping-pong the
next mip. A 1x1 image needs none, and the scratch pointer may be null.

## Build from the package directory

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  tests/test_ztexcook.c src/*.c -lm -o /tmp/test_ztexcook
/tmp/test_ztexcook

cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  app/main.c src/*.c -lm -o /tmp/ztexcook
/tmp/ztexcook
```

The demo cooks 128x128 albedo, roughness, and normal maps through a full
mip chain and prints PSNR, the raw-to-container ratio, and an FNV-1a
digest of each container.
