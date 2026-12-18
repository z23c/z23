# zimpostor

Bake distant conifers and box buildings into caller-owned octahedral
billboard atlases. The sampler blends three views, adjusts texture
coordinates using captured depth, and evaluates diffuse sunlight in
linear RGB.

1. Set the capture layout and allocate `grid² × tile_side²` texels.
   Use `HEMI_OCTAHEDRON` for directions at or above the horizon and
   `FULL_OCTAHEDRON` for all directions. The full map shares mirrored
   edge frames. Use a grid of at least 3 to capture directions beyond
   the shared south-pole corners.
2. Call `zimp_bake_atlas` with a bounding sphere and positive half-extents
   that fit inside it. The bake uses the sphere center as its origin
   and scales positions by its radius. Each texel records linear
   albedo, four-sample coverage weighted by material opacity, an
   octahedral surface normal in the bake axes, and signed depth.
3. Call `zimp_make_billboard` for the world-space basis, projected pixel
   diameter, draw command, and distance fade. Use the reported basis
   to form a point on the billboard and express its offset from the
   center in radii. Pass the offset, view direction and sunlight
   direction in bake axes to `zimp_sample_shade`. It returns
   premultiplied color, alpha and signed depth. Divide depth by alpha
   for the conditional depth of a covered sample.

All capacities count texels. The sampler expects the same layout used
by the bake. Pass distinct storage for input and output buffers. The
baker models rigid proxies with one visible surface per ray and uses
the material's base color and opacity.

The program and test both exercise two mapping modes, closed camera
orbits, two 8×8 atlases at 8×8 texels per capture, dynamic light,
distance handoff, and invalid arguments. The test pins a digest over
the explicitly ordered texel fields.

For the underlying capture and depth reprojection approach, see this
[overview of octahedral impostor baking and rendering](https://arycama.github.io/2024/10/05/Imposters.html).
