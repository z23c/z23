# zshadowvsm

A caller-owned C23 virtual shadow map and soft-shadow reference library.
Compile src/*.c with -Iinclude and link the math library. The caller renders
and stores depth layers for each physical page. No heap or global state is
required.

## Frame sequence

1. Initialize a table with levels × side² page entries, levels origins and a
   physical page budget. Origins start at zero. Keep both arrays alive.
2. Call zvsm_sun and pass the accepted table.sun to zvsm_clipmap. Small
   rotations accumulate against the last accepted direction. Use 1–32 levels,
   a positive world texel size, page size in texels and a fixed half-depth.
   Each level doubles texel size. Matrix rows project world positions into
   clip space with light depth centered on the world origin. A camera move
   changes each projected texel coordinate by an integer multiple of page
   size, preserving phase up to floating point roundoff. Use local coordinates
   for large worlds to retain sub-texel precision.
3. Scroll each level by the difference between its new first page and its
   stored origin. Absolute signed page coordinates tag toroidal slots.
   Scroll and lookup are constant time. Offscreen pages stay cached until
   replaced. A full pool scans for an offscreen victim on an empty-slot
   miss and fails if all physical pages are in view.
4. Invalidate both old and new projected caster bounds per affected level.
   Supply inclusive absolute page rectangles and the changed layer.
   Invalidation scans that level, including offscreen entries. Sun changes
   above tolerance dirty both layers on all levels.
5. Request visible pages and inspect dirty flags before sampling. Render
   only dirty layers, then call zvsm_rendered to acknowledge the request.
   Invalidation cancels outstanding requests on affected pages. Serialize
   operations and discard canceled work before requesting again. Borrowed
   page pointers are valid until the next table mutation.

## Filtering and reproducibility

Use a tightly packed row-major map of positive linear light distances.
The square blocker search radius is in texels. Bias is the constant term
plus slope scale times texel size times max(|nx/nz|, |ny/nz|) in light
space. Edge-on planes are rejected. Texel size uses world units. The full
penumbra width depends on the light:

- zvsm_pcss, perspective point and spot lights, depths measured from the
  light: light_size × (receiver − blocker) / blocker, light_size in world
  units. A blocker mean too close to zero is refused.
- zvsm_pcss_directional, the sun and clipmap depths measured from an
  arbitrary origin: angular_diameter × (receiver − blocker), in radians
  (small-angle). Shifting all depths leaves the width unchanged. Depths must
  still be positive, so place the origin upstream of every caster.

The comparison filter uses half that width as radius, fractional edge weights
and clipped map bounds.

Under HASH_PQ_ONLY, zvsm_digest computes SHA3-256 over the exact little-endian
binary64 bits of bias, blocker, penumbra and visibility followed by the
little-endian 64-bit blocker count. Identical bits give identical digests.
The qualification test includes a known-answer vector.
