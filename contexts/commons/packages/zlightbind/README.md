# zlightbind

A C23 surface lighting evaluator for baked rooms with moving lights, character
occluders, reflection cubemaps, and doors or windows. The caller owns every
buffer, texture and visibility callback. The library uses the C standard
library and has zero package dependencies.

## Frame loop

1. Supply a `zlb_world` and its arrays. Bake linear RGB radiance into the probe
   grid. Its axes have uniform spacing, X varies fastest, and lookup clamps
   each grid coordinate at the ends. Use a local origin and distinguishable
   centers. An empty grid has zero dimensions and count.
2. Keep aperture ratios, target outputs, and the update cursor and pending
   count zero initially. Author a contiguous span of up to 16 links per
   affected target. A link carries fully open diffuse irradiance and a weight
   for a fully open lightmap bounce layer. Bake or measure these transfers
   with the source, opening geometry, room materials and form factors used in
   the scene. A probe uses the diffuse term, and a surface uses the lightmap
   term. They may share the same target. IDs are one-based with zero meaning
   no target. Link aperture indices are zero-based.
3. Use `zlb_aperture_set` to change a door or window's transmissive fraction
   and `zlb_aperture_step` to refresh up to the budgeted number of targets.
   Each target is recomputed from current ratios and committed as a unit.
   The sweep continues from its current position when ratios change again,
   so every target gets its turn during continuous motion. A target retains
   its last committed value until visited. A full sweep after closure gives
   exactly zero exterior transfer when every contributing opening is shut.
   Multiple open links add irradiance and saturate the lightmap weight at one.
4. Supply the current transforms of moving lights and sphere or capsule
   proxies, then query `zlb_eval_surface`. Blend the base lightmap and probes
   using `lightmap_mix`. Use a bounce lightmap layer that contains just the
   contribution represented by the target weight. Pass the normal and the
   direction toward the viewer. Apply the material BRDF in the renderer.
   Direct and indirect terms are irradiance, and specular is prefiltered
   environment radiance. Keep caller storage disjoint and stable throughout
   each call. Synchronize updates and queries when using multiple threads.

`zlb_aperture_step` reports how many targets it committed even if a later
target has an invalid link. The next successful step resumes at that target.
Keep authored links and spans stable while a sweep is running.

## Lighting conventions

- Real orthonormal L2 SH runs in the order 1, x, y, z, xy, yz, 3z²−1, xz,
  x²−y². Accumulate incident radiance with its sample solid angle in
  steradians. Rotation integrates products of the basis over a degree-five
  spherical quadrature. Lambertian convolution uses band factors π, 2π/3,
  and π/4. A per-channel bound scales the directional terms when necessary
  to keep irradiance nonnegative and preserve the spherical mean.
- Trilinear weights are multiplied by one-sided Chebyshev moment visibility,
  cubed to suppress small probabilities. Distances and variances use scene
  units and squared scene units. Zero variance rejects samples past the mean.
  Supply consistent region IDs or a static segment-visibility callback to
  reject known wall crossings exactly. A variance bound alone can be
  positive behind a wall. Rejected weights remain dark.
- Directional light intensity is normal-incidence irradiance. Point and spot
  intensity uses power per solid angle. Local lights use inverse-square
  attenuation with a source-radius floor, a squared quartic range window,
  and a smooth cone for spots. A shadow callback can supply geometry
  visibility in [0, 1]. Its distance is `FLT_MAX` for directional lights.
  Capsule shadow rays stop at the emitter for local lights. Near-field
  ambient and bounce visibility use separate smooth capsule falloffs.
- Overlap neighboring reflection AABBs across room transitions. Each probe
  fades with distance from its box boundary. The evaluator intersects the
  reflected ray with the box and samples from the capture point toward
  that intersection. Build cubemap mips at evenly spaced perceptual
  roughness and interpolate fractional mip levels in the sampler.
- Input coordinates, directions, SH coefficients and RGB values are finite
  and bounded in magnitude by 1e12. Radiance inputs are nonnegative, and a
  direction must have length at least 1e-12. Grid spacing, capsule radii,
  local emitter radii and reflection fade widths have a 1e-6 minimum.
  Surface evaluation returns false and clears the result on invalid input
  or invalid contributing data.

See [Godot LightmapperRD](https://github.com/godotengine/godot/blob/master/modules/lightmapper_rd/lightmapper_rd.cpp)
and [LightmapGI](https://docs.godotengine.org/en/stable/classes/class_lightmapgi.html)
for directional baked lighting and light bake modes. See
[Filament CubemapIBL](https://github.com/google/filament/blob/main/libs/ibl/src/CubemapIBL.cpp)
for diffuse irradiance and specular prefiltering. The authored aperture
transfers use the room-to-room lighting and doorway visibility ideas
described in the public [Afterlight article](https://developers.openai.com/blog/building-afterlight-with-astra).

## Acceptance scenario

Build from this directory with a C23 compiler and the platform math library.

```sh
gcc -std=c23 -O3 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o zlb-demo
./zlb-demo
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zlightbind.c -lm -o zlb-test
./zlb-test
```

The demo advances a 195-frame doorway and character walk twice, compares the
quantized lighting digests, and measures the restored closed state after
reopening and closing the aperture. It reports CPU time per surface query for
the room fixture. Application performance depends on scene size and sampler
and visibility callback costs.
