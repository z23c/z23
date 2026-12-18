# zptbake

Bake a scalar outgoing radiance map from a diffuse triangle mesh. Use a
separate pass for each spectral channel. The caller supplies the mesh and
a contiguous row-major atlas of `width * height` texels in disjoint storage.
Capacity is measured in texels. See `app/main.c` for a complete example.

## Geometry and materials

UV2 coordinates address the whole atlas. Row zero starts at v = 0. The first
triangle covering a texel center supplies its barycentric world position and
winding normal. Give transport-only faces zero UV2 area. Use distinct chart
interiors and keep sample centers away from wall junctions. Secondary hits
shade the side facing the ray. Emission is two-sided and constant per face.

Use scene units comfortably larger than the ray cutoff of 1e-9. Coordinate
magnitudes are limited to 1e10 in world space and 1e6 in UV space. The cross
product of each triangle's edges must have length above 1e-20. UV determinants
below 1e-24 in magnitude are skipped. Reflectance ranges from zero to one,
and emission from zero to 1e100. A closed emitting scene needs some absorption
for finite radiance.

## Accumulation

Set `x, y, w, h` to an atlas rectangle. Start each rectangle with `first = 0`.
Append consecutive sample ranges by setting `first` to the previous total.
Keep the scene, atlas dimensions, seed and estimator unchanged. Each call
retains the Kahan correction. Read `sum / samples` where samples is positive.
An uncovered texel is zero. Invalid inputs return false before writes.

Each texel uses shifted Halton coordinates with distinct prime bases for
the first eight vertices and hashed coordinates thereafter. Cosine sampling
continues the path. With `nee` enabled each vertex also samples one uniformly
chosen emitting triangle uniformly by area. For the cosine to light density
ratio r in solid angle, the two weights are r²/(1+r²) and 1/(1+r²).
From the third scattering event onward, surviving paths divide throughput
by their survival probability. There is no fixed bounce limit.

After completing all tiles, call `zptbake_dilate` once. Each layer copies
the first occupied neighbor in row order from the preceding eight-connected
front. The gutter field records its distance. Leave space between charts for
both gutters. Reinitialize the atlas before resuming a dilated bake.
