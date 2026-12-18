# zassetbind

`zassetbind` imports a glTF 2.0 GLB asset once and binds any number of live
`zscene` instances to its immutable template. Geometry, decoded texture bytes,
PBR materials, skins, and animation clips are shared. An instance owns only its
scene handles, local poses, animation cursor, bone palette, and output arrays.

All storage is caller-owned and fixed-capacity. The library performs no heap
allocation. Registry and template storage must remain alive and at a stable
address while instances are live. A zero instance refcount releases the live
bindings but retains the template in the registry cache for reuse.

## Import

1. Initialize a `zab_registry` with an array of `zab_template` records.
2. Initialize `zab_import_scratch`, including scratch bytes for PNG decoding.
3. Call `zab_import_glb`. The returned `zab_asset_id` owns the 32-byte FIPS 202
   SHA3-256 digest of the complete GLB byte buffer. Reimporting identical bytes
   returns the cached template without decoding another copy.

The importer uses `zassetio` accessor readers for positions, normals, UVs,
joints, weights, indices, inverse bind matrices, and animation data. Indices
must address an imported vertex, and inverse bind accessors must contain exactly
one MAT4 value per joint. PNG images become tightly packed RGBA8 bytes through
`zpngdec`. KTX2 images are copied into the template and retain a parsed container
plus a zero-copy level-zero mip view through `zktx2`. Material descriptors use
`zmat_pbr` and image bindings.

LINEAR tracks become full TRS `zanim_channel` clips on one sorted timeline.
STEP and CUBICSPLINE tracks retain their source interpolation, values, and cubic
in/out tangents; evaluation samples them directly as exact holds and cubic
Hermite curves. Clamp and loop sampling apply consistently to all three modes.

The supported binding profile uses triangle primitives, at most one scene node
referencing each mesh, and rigid unit-scale skinning. Morph targets, morph
animation tracks, unsupported image encodings, capacity overruns, non-orthogonal
matrix transforms, and non-rigid inverse bind matrices are rejected. Malformed
offsets, strides, counts, joint indices, weights, and texture payloads fail the
import without publishing a template.

## Instances

Fill a `zab_instance_desc` with the destination scene, optional parent, root
TRS, clip index, initial time, sample mode, and disjoint position/normal output
arrays. `zab_instantiate` creates the node subtree and typed asset, mesh,
material, skin, primitive, clip, and time properties. It increments the template
refcount only after the first complete evaluation succeeds; partial scene
creation is rolled back.

`zab_instance_evaluate` samples the selected clip at an absolute time in
seconds, synchronizes local transforms, updates world transforms, builds the
joint palette, and calls `zsk_skin_lbs`. Output positions and normals are in
world space. Unskinned primitives use their mesh node transform. Each instance
can use a different clip, timestamp, sample mode, root transform, and output
buffer while reading the same template arrays.

`zab_instance_set_clip` changes the clip and evaluates a new timestamp. A failed
change restores the prior local scene pose, clip/time properties, bone palette,
and output arrays when the scene can be evaluated. `zab_instance_destroy`
removes the complete scene subtree and decrements the refcount. Capacity
constants and record layouts are in `include/zassetbind/zassetbind.h`.

## Acceptance

`app/fixture.h` constructs a complete in-memory GLB containing an indexed
skinned triangle, embedded PNG, metallic-roughness material, three joints,
inverse bind matrices, and a keyframed rotation clip. The test and demo create
instances at different transforms and times, verify loop wrapping and clip
changes, exercise a non-root parent, and check refcounts through destruction.
Additional fixtures verify STEP holds, analytic cubic Hermite evaluation, KTX2
mips, SHA3-256 known answers, malformed containers, out-of-range indices, short
inverse bind accessors, invalid accessors and joints, zero skin weights, corrupt
image data, insufficient vertex capacity, and cache reuse.

The pinned `uint64_t` golden mixes quantized evaluated vertex positions and
normals at multiple timestamps, bone palettes, decoded PNG RGBA8 pixels, KTX2
mip descriptors, and material factors. It does not hash the input fixture.

```sh
./build/bin/z23-capsule check zassetbind --root=.
```

The demo prints the deterministic evaluated-output golden as sixteen hexadecimal
digits:

```text
9acdd7cfec97c356
```
