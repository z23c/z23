# zmaterial

Zero-dependency ISO C23 metallic-roughness PBR presets, point-light BRDF
evaluation, and deterministic procedural RGBA8 textures. Every output belongs
to the caller; the package performs no heap allocation.

## Materials and direct lighting

`zmat_pbr` stores linear RGBA base color, metallic, roughness, reflectance,
linear emissive RGB, normal scale, and ambient-occlusion strength. Dielectric
F0 is `0.16 * reflectance * reflectance`, so the default reflectance of 0.5
means F0 0.04. Metals blend that value toward base color.

`zmat_pbr_preset` copies calibrated `STEEL`, `GOLD`, `WOOD`, `CONCRETE`,
`GLASS`, `RUBBER`, `GRASS`, or `WATER` values into caller storage.
`zmat_pbr_validate` rejects non-finite and out-of-range fields.

`zmat_eval_pbr_direct` evaluates a GGX distribution, Schlick Fresnel, and
height-correlated Smith-GGX visibility for one punctual light. Directions must
be unit vectors pointing from the surface toward the light and viewer. The
result is untone-mapped linear radiance plus emissive. Roughness below 0.01 is
clamped for stable point evaluation. Backfaces and zero-intensity lights add
no direct radiance. Normal textures, alpha blending, and ambient occlusion are
applied by the renderer, not by this direct-light function.

## Procedural textures

All generators write tightly packed row-major `width * height * 4` bytes and
return false before writing when dimensions, sizes, pointers, or overflow
checks fail. Integer synthesis makes equal arguments and seeds produce equal
bytes across platforms.

- `zmat_tex_checker` makes a two-color checkerboard; seed bit zero swaps the
  starting color.
- `zmat_tex_value_noise` makes cubically smoothed grayscale value noise with
  alpha 255.
- `zmat_tex_brick` makes running-bond bricks with mortar and seeded per-brick
  shade variation.
- `zmat_tex_wood_grain` makes seeded, noise-warped growth rings in a fixed
  wood palette with alpha 255.
- `zmat_height_to_normal` applies a 3x3 Sobel filter to one-byte heights,
  clamps samples at edges, and emits normalized tangent-space RGBA8 vectors.
  Its source and destination buffers must be distinct.

Colors in `zmat_pbr` and BRDF results are linear, not sRGB. Texture generator
color arguments are bytes and are copied or shaded in byte space.

## Layered materials and HDR

Use the layered BSDF calls in `zmaterial.h` for local-frame shading. Project outward light and
view directions onto an orthonormal tangent, bitangent and normal. Multiply
`zmat_bsdf_eval` by positive incident cosine and incident radiance. The
organic approximation includes its angular weight already. Supply a warm
scatter color for skin or increase transmission for thin foliage. Fiber
shading uses the tangent along the strand and resolves R, TT and TRT paths.

Use the color calls in `zmaterial.h` to accumulate positive luminance into a zeroed
histogram per frame. Keep exposure state between frames, apply the adapted
gain, then tone map and encode for the display. Gamut conversion works on
linear values. PQ uses normalized absolute luminance. The scalar curves
are increasing in real arithmetic and saturate below one at machine precision.

## Verification

Build all `src/*.c` with `tests/test_zmaterial.c` or `app/main.c`, linking
`-lm`. The tests cover presets, reference BRDF values, rejection paths,
repeatability, exact texture cases, Sobel normals, and output bounds. Run the
application as `zmaterial selftest`; success prints `zmaterial selftest ok`.

## License

Apache-2.0. See `LICENSE`.
