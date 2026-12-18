<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->
# zrestirgpu

Resample many direct lights and discrete indirect paths with a C23 reference
and an OpenGL 4.5 compute shader. The renderer supplies visibility, path
throughput and reprojection. No graphics library is needed to run the CPU code.

## Build and run

```sh
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zrestirgpu.c -lm -o test_zrestirgpu
./test_zrestirgpu
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o cedar
./cedar
```

The Cedar Street fixture covers 48 m with 256 road receivers over 128 frames.
The 64 entries comprise 20 storefront emitters, 20 diffuse awning bounces,
16 streetlamps and eight moving truck lights. Each receiver draws four fresh
candidates and reuses the previous frame and up to two neighbors. CPU time
includes light evaluation and the exhaustive reference. Tests compare RGB
means against exact sums under changing visibility. The variance test measures
one fresh uniform draw against that draw plus three already sampled reservoirs
at adjacent positions and times. This uses extra information and merge work.

## CPU integration

1. Supply linear, finite, nonnegative RGB contribution before visibility
   and a visibility fraction in [0,1] for each stable ID at each receiver.
   Include BRDF, geometry and any indirect path throughput in RGB. A bounce
   ID must reconnect to the same patch in each table. For a changing domain,
   reset history. Tables are borrowed for the call.
2. Use `zrestir_generate` with a persistent per-stream seed, or start with
   a zero reservoir and call `zrestir_draw` with a full-support discrete
   proposal, its mass and an independent uniform variate in [0,1). Keep the
   table fixed throughout the stream. The stored weight W is the average of
   target / proposal divided by the selected target. Target is visible
   Rec.709 luminance. A black reservoir still counts its draws.
3. Pass 1 to 16 sources to `zrestir_reuse`, starting with the fresh current
   reservoir. Reproject history and reject depth, normal and object
   mismatches before constructing the list. Choose neighbors independently
   of the winners. Retain the corresponding original light tables even for
   black samples. For candidate y from source i the MIS share is
   `a_i(y) / sum_j a_j(y)` with `a_j = min(count_j,32) * target_j(y)`.
   The shares partition unity over sources with support. The fresh source
   covers newly visible IDs. Resample with mass equal to share times source
   W times current target, then divide total mass by the winning current
   target. This correction assumes discrete, consistently evaluated paths.
4. Call `zrestir_resolve` with the current table. Keep the merged reservoir
   as history. Failed updates preserve the destination but may advance RNG.
   CPU weights above DBL_MAX / FLT_MAX are rejected to keep RGB finite.
   Empty or invalid resolves return black.

## Compute integration

Compile `zrestir_glsl450` as a compute shader. Dispatch ceil(pixels / 64)
groups in X twice. Set positive uint uniforms `pixels`, `lights`, `draws`
and change uint `seed` each frame. Keep indexing within uint range and
all target, mass and color arithmetic within float range.

| std430 binding | Layout |
| --- | --- |
| 0 | vec4 RGB and visibility, pixel-major then light ID, current frame followed by previous |
| 1 | Fresh reservoirs for current pixels |
| 2 | Previous merged reservoirs |
| 3 | ivec4 per pixel with previous pixel index then three current neighbors, -1 to omit |
| 4 | Output reservoirs |
| 5 | Output vec4 RGB and alpha 1 |

GPU reservoirs have 12-byte stride with uint ID, uint count and float W.
Convert the CPU double explicitly. Set `generate=true` for the first pass,
issue a shader storage barrier, bind that output to 1 and distinct storage
to 4, then dispatch with `generate=false`. Use a barrier before consuming
results. Ping-pong history and invalidate links on the first frame.
