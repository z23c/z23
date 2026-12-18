# zlightmap

Offline diffuse HDR lightmaps in ISO C23. All storage belongs to the caller.
Link all source files with the standard math library. Apache-2.0.
HASH_PQ_ONLY. The digest is a reproducibility checksum with no security role.

## Bake a distributed atlas

1. Supply triangles in stable order with front-facing winding and shading
   normals in the geometric normal's hemisphere. Surfaces are opaque and
   emit and reflect on the front side. Use collapsed UVs for transport-only
   geometry. Keep charts disjoint with space for the requested gutters.
2. Describe each nonempty tile by atlas dimensions and half-open bounds.
   Capacities count elements in dense row-major buffers. Supply separate
   input and output arrays. Call `zlm_rasterize` to inspect coverage.
   Center hits take priority at ((x + 0.5)/width, (y + 0.5)/height).
   For partial coverage the sampler averages the vertices of the clipped
   footprint. Scene order breaks ties. Coverage bit zero marks a hit.
3. Call `zlm_bake` for each tile and nonempty [first, end) sample range.
   It samples the same surfaces internally. Keep scene, seed, bounce limit,
   and floating-point environment identical across workers. Each stream
   depends only on the seed, absolute texel coordinates and sample index.
4. Zero an atlas of `zlm_sum` and call `zlm_merge` once per worker result.
   The caller tracks range uniqueness and scene identity. A source must fit
   inside the destination with matching atlas dimensions. The merge checks
   all counts and channels before writing. Each path is rounded once to
   unsigned Q40.24 before addition. Integer sums are order independent up
   to overflow. Bake clears its output on arithmetic overflow. Invalid
   arguments and failed merges leave the destination unchanged.
5. Call `zlm_resolve` then `zlm_dilate_gutters` on the assembled atlas.
   Each synchronous pass extends the nearest valid values one pixel in
   eight directions, breaking ties in row order. Reserve at least twice
   the gutter width between charts. Filter with sufficient padding for
   the intended mip level.

## Transport and limits

The result is linear irradiance divided by pi. Multiply by receiver diffuse
albedo at display time and add any local emission separately. Zero bounces
includes direct light. At each vertex one uniform emissive-triangle area
sample competes with one cosine hemisphere sample. Both use solid-angle
densities and complementary power-two weights. Reflections multiply by
albedo. From reflection two onward, survival probability is the largest
throughput channel clamped to [0.1, 0.95]. Surviving paths divide by that
probability. The hard depth limit (0 through 64) truncates the series.

Use finite components, albedo in [0,1], emission in [0,1e12], absolute
positions and normals at most 1e9, normal length above 1e-10, absolute UV
at most 1e6 and triangle double area at least 1e-12. UV double areas below
1e-18 in texel units are skipped. Nearly cancelling normals fall back to
the face normal. Ray queries scan the triangle list linearly.

## Qualification

From the package directory run

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zlightmap.c -lm -o test_zlightmap
./test_zlightmap
```

The uniform enclosure has unit emission and reflectance 0.5, giving
1 + 0.5 + 0.25 + ... = 2. The suite checks every sampled floor texel
against that limit, verifies colored interreflection, and compares four
16 by 16 tiles in two sample ranges with a single 32 by 32 bake.
See `app/main.c` for the complete single-worker call sequence.

## Contact plates and hemisphere probes

Use a local opaque mesh in metres with Y up. Supply its support plane as
minimum X/Z, width, depth and ground Y. Allow margin around the footprint.
`zlm_contact_bake` accepts power-of-two sizes 16 through 512 and 8 through
2048 cosine samples per pixel. Provide size squared scratch elements and
four output bytes per pixel. R and G encode sharp and broad occlusion.
B and A encode sky moments as 128 + 255 × 1.75 × moment, clamped to bytes.
These pixels can go directly to `zbk_pack`. The implementation scans the
triangles per ray, so keep the scene local to the drawing.

Call `zlm_hemisphere` at each receiver or vertex with a stable seed,
1 through 65536 samples, a positive origin bias smaller than the ray range,
and 0 through 64 diffuse hops. Front and back share the same cosine disc.
Access and reflected RGB use the front hemisphere. A miss above the horizon
sees unit white sky, a miss below sees black. The RGB result excludes
direct sky and can be stored separately for runtime composition.
