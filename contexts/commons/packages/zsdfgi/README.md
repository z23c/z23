# zsdfgi

Apache-2.0 C23 library for dynamic diffuse and glossy global illumination.
It traces object distance fields, caches lighting on six orthographic cards
per object, and keeps temporal radiance in nested world-space grids. The CPU
library and CLI use the standard C library and math functions.

The design draws on the mesh distance fields, merged clipmaps, surface cache,
and world probes described by Daniel Wright, Krzysztof Narkowicz, and Patrick
Kelly in [Lumen, SIGGRAPH 2022][lumen].

## Build and run

Run from the package directory.

```sh
gcc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/*.c app/main.c -lm -o zsdfgi
./zsdfgi --frames 4
gcc -std=c23 -O2 -Wall -Wextra -Werror -Iinclude src/*.c tests/test_zsdfgi.c -lm -o test_zsdfgi
./test_zsdfgi
```

The CLI reports CPU times for full and dirty SDF updates and for lighting.
It checks red and green bias on white receivers, indirect energy gain after
two feedback passes, and changed floor shadow and GI when the occluder moves.

## Field and tracing

Use world-space coordinates and unit-consistent distances. Center objects
with `center` and use `half` for box or grid half extents. A sphere uses
`half.x` for its radius. A sampled object uses x-fastest lattice storage
covering its closed bounding box, including both endpoints along each axis.
Samples express signed distance in world units, with finite, nonnegative
boundary values. Outside the AABB, the field is the clamped boundary sample
plus the distance to the box. Set `grid.slope` to an upper bound on the
gradient magnitude of the trilinear field. A sufficient bound is the
Euclidean length of the three maximum absolute edge slopes, computed in
world units. Use `zsdf_object_valid` to check descriptors and sample contents
before using objects in a scene. Choose a coordinate range where the
geometry, cell spacing, and trace epsilon are resolvable in binary32.

Configure each clipmap level with its world-space lattice origin, spacing,
side length and positive truncation band. Supply `side³` floats per level.
Choose a band wider than one cell diagonal for effective skipping. The
initial update takes a null dirty region. After object changes, update with
bounds enclosing affected old and new object extents, including deleted
objects. The library pads the region by the band, then merges contributors
into the affected samples. Rebuild a level fully after changing its origin,
spacing, band or dimension. The public sample returns the finest covering
level's trilinear signed estimate, clamped at the bake band, with NaN outside
coverage. The marcher subtracts an interpolation error bound before using
the clipmap to skip space. Per-object fields determine contact and identity.

Ray directions are normalized. `t` measures travel on the ray or cone axis,
and `position` estimates the surface point for card sampling. A trace
starting inside geometry hits immediately. Cone slope is the increase in
radius per unit of travel. Sampled-grid cones use conservative clearance
to classify contact, so coarse grids or loose slope bounds may give early
contacts. Local gradient projection estimates the card sample position.
Cone visibility is a heuristic in [0, 1] derived from clearance relative
to the footprint, with zero on penetration. A zero-slope cone is a ray.
Handle `ZSDF_TRACE_LIMIT` separately from
`ZSDF_MISS`. Traces launched on surfaces should use an outward bias. The
lighting helpers use four times the configured epsilon.

## Lighting and history

1. Allocate `zsdf_card_count(side, scene.count)` texels. Capture each object's
   six cards with `zsdf_capture_cards`. The order is +X, −X, +Y, −Y, +Z, −Z,
   then rows of texels, with the two projection axes in cyclic XYZ order.
   Re-capture moved or changed objects. Applications may replace the
   captured material values per texel.
2. Call `zsdf_inject_direct` with linear RGB point-light intensities. This
   refreshes shadowed inverse-square irradiance and seeds outgoing radiance
   with emissive plus albedo times irradiance divided by π.
3. Call `zsdf_bounce_cards` once per additional bounce with a nonoverlapping
   scratch array of one RGB vector per atlas texel. Each pass gathers from
   the previous atlas state before writing new radiance. Use albedo
   components between zero and one, with scene absorption or light escape
   for convergent repeated feedback.
4. Query `zsdf_solve_gi` with point, normal, view direction toward the viewer,
   roughness in [0, 1] and a trace budget. Multiply the returned diffuse
   RGB by receiver albedo to obtain outgoing diffuse radiance. The glossy
   term uses a GGX-derived, hemisphere-limited cone and a dielectric
   Fresnel approximation. Visibility is the fraction of diffuse rays that
   escape the trace range. Sampling is deterministic for a fixed seed.
   Uncovered cards and exhausted traces contribute zero.
5. Use `zsdf_solve_cached` to filter diffuse GI with the settings' hysteresis
   and sigma, or call `zsdf_radiance_store` and `zsdf_radiance_sample`
   directly. Supply `6 × side³` probes per level. The cache
   uses the closest lattice site and six normal bins, checks position and
   normal compatibility, and chooses the finest matching level. History
   uses an exponential moving average of variance-clamped samples.
   Hysteresis zero writes the current sample and sigma zero disables
   variance clamping. Reset with null bounds before first use and after
   recentering. On scene or light changes, reset probes across the affected
   lighting region, which can extend beyond the moved object's geometry.
   `zsdf_temporal` also works with caller-owned history for a single point.

A card captures the frontmost surface along each projection ray. Use smaller
objects or more texels when concavities, narrow features, or grazing normals
leave gaps. Dense clipmap memory, per-object near-hit scans, card resolution,
and ray count determine workload. Keep borrowed arrays disjoint, initialized
as required, and immutable during concurrent reads. Serialize writes
against readers of the same scene or cache. Grid, clipmap, and probe sides
support up to 4096 samples per axis, subject to storage capacity.

## GPU upload

The pack functions return std430 array elements with 16-byte alignment.
Texels use six `vec4` lanes (96 bytes). Probes use four `vec4` lanes (64
bytes). Position W encodes validity in both. Level metadata uses one
`vec4` (origin XYZ and spacing) and one `uvec4` (side, flattened element
offset, zero, zero), with a 32-byte stride. The header asserts sizes,
alignments, and offsets. Flatten each SDF level as x-fastest floats and
each radiance level as x-fastest sets of six probes.

[lumen]: https://advances.realtimerendering.com/s2022/SIGGRAPH2022-Advances-Lumen-Wright%20et%20al.pdf
