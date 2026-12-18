# zgtao

ISO C23 screen-space ambient visibility inspired by the GTAO horizon integral
and XeGTAO. The library allocates no memory and has no mutable global state.
It returns visibility (1 is open) and a signed unit bent normal in view space.
Multiply indirect diffuse lighting by visibility. Use the bent normal for
directional environment sampling.

## Build and reproduce

Run from this package directory with a C23 compiler.

```sh
flags="-std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude"
cc $flags src/*.c tests/test_zgtao.c -lm -o test_zgtao
./test_zgtao
cc $flags -fsanitize=address,undefined -fno-sanitize-recover=all \
  src/*.c tests/test_zgtao.c -lm -o test_san
./test_san
cc $flags src/*.c app/main.c -lm -o zgtao
./zgtao > cedar.pgm
```

The synthetic Cedar Street fixture looks straight down at the gap between
a curb and a parked chassis. The benchmark reports process CPU time for 20
96×64 renders including the bilateral pass, excluding file I/O. Tests compare
the filtered image against 24 tile means with a tolerance of 0.25 gray levels.
The reference CPU path prioritizes reproducibility over interactive frame rates.

## CPU interface

Include `zgtao/zgtao.h`. Supply row-major linear depth with positive Z forward,
X right and Y down. Pixel centers are at half integers. Use square pixels,
centered projection and focal length in pixels. Convert standard perspective
window depth with `zgtao_linear_depth` and explicitly set background to zero.
For reversed depth with finite near and far, convert 1 minus window depth.
Dimensions are 1 through 65536, focal length 1 through 1e8. Depth, positive
radius and positive axial thickness are bounded by 1e10 in scene units.
Use separate full-resolution buffers for all passes.

```c
zgtao_view view = {width, height, focal, 1.0f, 0.6f, depth};
bool ok = zgtao_render(&view, raw) && zgtao_denoise(&view, raw, 0.04f, filtered);
```

Each pixel traces 16 tangent directions with 12 quadratically spaced samples.
A sample spans the angular interval between the surface and its estimated
back face. The normalized integral from the tangent plane to elevation e is
sin²(e). Each bit represents 1/32 of that measure. Unioning masks prevents
double counting, and the first moment of open sectors gives the bent normal.
Falloff starts at half radius. The 5×5 binomial filter uses Gaussian depth
weights truncated at three sigma. Sky stays open. Missing offscreen geometry
and hidden layers cannot occlude. Thin surfaces depend on the thickness
estimate and very small intervals can disappear during quantization.

## Shader integration

The exported C strings contain the visibility pass. Both expect matching
linear R depth and signed unit RGB view normals (for example from
`zgtao_normal`). Store bent XYZ and visibility W in a floating-point target.
Match texture rows to the CPU convention, including the framebuffer origin.
Floating-point rounding at mask boundaries can differ between CPU and GPU.

* GLSL 450 compute uses set 0 bindings 0 and 1 for depthTex and normalTex,
  binding 2 for a 16-byte std140 block (focal, radius, thickness, padding),
  and binding 3 for a write-only RGBA16F image. Dispatch ceil(width/8) by
  ceil(height/8) groups, then synchronize before sampling.
* GLSL 330 core uses sampler uniforms depthTex and normalTex and float uniforms
  focal, radius and thickness. Draw a fullscreen triangle at viewport origin
  (0,0), matching the depth texture extent, with output location 0.
* For DX12 translate the Vulkan module to HLSL and compile to DXIL with DXC.
  Bind t0, t1, b2 and u3 in space 0.

```sh
./zgtao comp > ao.comp
./zgtao frag > ao.frag
glslangValidator ao.frag
glslangValidator -G ao.comp -o gl.spv
glslangValidator -V ao.comp -o ao.spv
spirv-cross ao.spv --hlsl --shader-model 60 --output ao.hlsl
dxc -T cs_6_0 -E main ao.hlsl -Fo ao.dxil
```
