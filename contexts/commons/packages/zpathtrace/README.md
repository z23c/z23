# zpathtrace

A C23 reference renderer and RGBA8 image comparator using only the standard
library and math functions. All arrays belong to the caller.

```sh
cc -std=c23 -Iinclude src/*.c tests/test_zpathtrace.c -lm -o test_zpathtrace
./test_zpathtrace
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o room
./room
```

The 32×32 room demo renders four tiles at eight samples per pixel and
checks self-comparison. Its RGBA8 FNV-1a-64 is aa5626b456e12efc on x86-64
on the tested builds. The tests separately compare the exact sums and counts
of a whole-frame render with two four-sample passes in reverse tile order.

## Rendering

Supply finite geometry, positive sphere radii and a valid material for each
primitive. Empty arrays may be null. Linear colors are finite and nonnegative.
Use albedos at most one for passive surfaces. The pinhole camera looks from
origin toward look_at with a nonparallel up vector and vertical FOV strictly
between 0 and 180 degrees. Row zero is at the top.

A jittered path visits at most max_bounces (1 to 16) surfaces or sky.
Triangles are two-sided and degenerate faces are ignored. Emissive geometry
contributes on every hit. The integrator samples only the scattering
distribution, so small lights can be noisy. Residual throughput at the
depth limit is discarded. Each ray scans the geometry linearly.

Metallic is the probability of specular reflection. The diffuse branch
samples the cosine-weighted hemisphere. Zero roughness gives a perfect
mirror on the specular branch. Positive roughness r gives a cosine-power
lobe about the mirror direction with power 2/r² − 1. Directions below the
surface are absorbed. This is an approximate glossy model. Both branches
multiply throughput by the albedo.

## Progressive buffers and failure

Start with zeroed, nonoverlapping arrays of width × height RGB triples
(float sums) and uint32_t counts. Keep scene, camera, dimensions and seed
fixed. SplitMix64 streams depend on pixel and absolute sample index.
Each sample rounds back into the float sum in order. Disjoint tiles can run
concurrently. Subdividing passes preserves the bits on the same floating-point
implementation. Avoid fast-math. Math libraries may differ across platforms.

Use separate buffers of the declared sizes. A failed render clears both
supplied outputs inside the tile, including on count or color overflow.
Invalid frame or tile bounds define no writable tile and leave storage
untouched. Resolve divides by count, scales by nonnegative exposure, applies
x/(1+x) and the sRGB transfer function, and rounds to bytes.
Unsampled pixels are opaque black. Resolve failure clears the supplied
output bytes up to the frame size.

Comparison uses all four channels, including alpha, in byte units. It sums
squared differences in uint64_t, rejecting sizes that could overflow, then
reports MSE, min(200, 10 log10(255²/MSE)) in dB and the largest absolute
byte difference. Identical images score 200 dB. Failure zeros all supplied
metrics.

## Reference sampling and qualification

These entry points are also declared in `zpathtrace/zpathtrace.h`.
Use separate caller-owned arrays. Consume outputs only on success.

* `zpt_march` integrates single scattering along a segment. Use zero falloff
  for a homogeneous medium. Pass the vertical direction cosine as slope and
  the scattering cosine separately. The light callback evaluates incident
  radiance including visibility at each cell midpoint. Composite with
  `radiance + transmittance * background` per channel. For variable cloud
  density, `zpt_track` samples extinction along the ray with an upper bound
  in inverse distance units. Use ratio tracking for visibility or delta
  tracking for the first collision. The caller owns the random stream.
  Tracking fails closed when majorant times distance exceeds 1e5 or when
  4096 samples do not resolve the segment; split longer or denser rays.
* `zpt_env_build_cdf` rejects black maps. Rows run from +Y to −Y, longitude
  from +X toward +Z. The first height doubles store the marginal CDF,
  followed by a conditional CDF per row. Rebuild after changing the map.
  `zpt_env_sample` samples uniformly in solid angle within the selected
  texel. Divide the texel contribution by the returned density per steradian.
* Sample a shutter time, interpolate camera pose, call `zpt_lens_ray`,
  evaluate moving geometry at the returned time and call `zpt_trace_ray`.
  Average samples in linear space. Focus distance is axial. Zero aperture
  gives a pinhole. The existing tile API retains its static pinhole model.
* `zpt_golden_diff` compares resolved linear RGB before tone mapping.
  It reports channel RMSE, RMSE of natural log(1 + luminance), and the
  nearest-rank 99th percentile and maximum of each pixel's largest absolute
  channel error. Luminance weights are 0.2126, 0.7152 and 0.0722.
  Check the maximum to catch isolated defects in frames of 100+ pixels.

## License

Apache-2.0. See LICENSE.
