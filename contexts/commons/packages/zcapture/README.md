# zcapture — semantic visual capture and framebuffer comparison

Standalone ISO C23 library for RGB, depth, and 32-bit object-ID framebuffers.
The caller owns all storage. The library has no allocator, mutable global state,
or dependency beyond the C standard library and `libm`.

Frames must have nonzero dimensions and at most 4,194,304 pixels. All size
calculations are overflow checked. `zcap_clear` and `zcap_draw_rect` reject
non-finite depth values before modifying the frame. Empty and fully clipped
rectangles succeed without changing pixels.

`zcap_draw_rect` clips unsigned rectangle extents and performs a depth test per
pixel. A stamp passes when no depth plane exists or its depth is less than or
equal to the stored depth. A passing pixel updates RGB, depth when present, and
object ID when present together.

`zcap_query_object` reports exact visible pixel count, inclusive screen-space
bounding box, minimum and maximum depth, and coverage fraction. An absent or
fully occluded object succeeds with zero pixels and zero geometry/depth stats.
The depth plane is optional; without it, reported depth bounds are zero.

`zcap_compare_rgb` reports the number of pixels with any channel delta greater
than the supplied tolerance, the maximum delta over every channel, mean squared
error over all RGB channels, and PSNR. Identical bytes set `identical` and use a
PSNR sentinel of 999.0. Tolerance affects only `changed_pixels`, not MSE, PSNR,
maximum delta, or identity.

`zcap_encode_ppm` writes deterministic binary P6 data with the exact header
`P6\n<width> <height>\n255\n` followed by packed RGB bytes. Output reports and
lengths are zeroed on failure. Invalid draws and clears leave frame contents
unchanged, and a short PPM buffer is not modified.

## Build and test

From this package directory:

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zcapture.c \
  tests/test_zcapture.c -lm -o /tmp/zcapture-clang-test
/tmp/zcapture-clang-test

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zcapture.c app/main.c -lm -o /tmp/zcapture-gcc-demo
/tmp/zcapture-gcc-demo selftest
```

The tests cover clipping, depth occlusion and ties, semantic queries, fully
occluded objects, exact MSE/PSNR and tolerance behavior, byte-exact PPM output,
null and dimension guards, non-finite depths, capacity failures, and a pinned
FNV-1a-64 PPM digest shared with the demo.

## License

Apache-2.0. See `LICENSE`.
