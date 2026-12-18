# zassetio

Isolated ISO C23 importers for OBJ meshes, MTL materials,
RIFF/WAVE PCM audio, and embedded glTF 2.0 scenes. Every input, scratch array, and output buffer is
caller-owned. The library performs no allocation and has no dependencies
beyond the C standard library.

## OBJ

`zassetio_parse_obj` accepts `v`, `vn`, `vt`, and `f` statements. Faces support
`v`, `v/vt`, `v//vn`, and `v/vt/vn`, with positive or negative relative indices.
Quads and n-gons are fan-triangulated. Identical attribute-index triples share
one output vertex in deterministic first-seen order. Missing UVs or normals
are zeroed and carry the `ZASSETIO_NO_ATTRIBUTE` source index.

Raw position, normal, and UV arrays are explicit caller scratch used during
the import. Their capacities and counts are in records, not float components.
Zero indices, forward or out-of-range indices, non-finite numbers, malformed
statements, embedded null bytes, and insufficient capacities fail closed with
all public counts reset to zero. Buffer contents after failure are unspecified.

## MTL

`zassetio_parse_mtl` imports `newmtl`, `Kd`, `Ks`, `Ka`, `Ns`, `d`, and `Tr`
into a fixed-capacity material table. Names are limited to 63 bytes and must
be unique. Colors and transparency are in `[0,1]`; shininess is in `[0,1000]`.
`Tr` is converted to `dissolve = 1 - Tr`. Unknown MTL statements are ignored.

## WAV

`zassetio_parse_wav` validates the exact RIFF extent and safely walks all
chunks, including unknown chunks and odd-byte padding. It accepts PCM format
1 with one or two channels, a nonzero sample rate, and 8-bit unsigned or
16-bit signed little-endian samples. PCM8 is converted with `(value-128)*256`.
The sample count includes both channels in interleaved order. Malformed chunk
sizes, incomplete frames, duplicate format/data chunks, and short output
storage are rejected before PCM conversion.

## glTF 2.0 and GLB 2.0

1. Call `zassetio_glb_unpack(bytes, length, &view)` to validate the container
   and borrow the JSON and optional BIN slices. For separate input, populate
   `struct zassetio_glb_view` directly with JSON and its single binary payload.
2. Supply disjoint arrays in `struct zassetio_gltf_buffers` and matching record
   capacities in `struct zassetio_gltf_limits`. Allow one scratch token per
   JSON value (including containers) and object key. Omitted tables may use
   null pointers and zero capacities. See `app/fixture.h` for a complete example.
3. Call `zassetio_parse_gltf(&view, &limits, &buffers, &scene)`. Success
   publishes `scene.count` and `scene.data`. Release JSON and token scratch
   after parsing. Keep BIN and descriptor storage alive and unchanged while
   using the scene. Failure clears the scene and leaves array contents unspecified.
4. Use `zassetio_gltf_read_floats(&scene, accessor, dst, capacity)` or
   `zassetio_gltf_read_indices` to read a whole accessor. Capacity counts
   scalars. Float reads apply signed and unsigned normalization. Index reads
   preserve unsigned integer precision. Output must be separate from the scene.

Indices are zero-based. Missing references use `ZASSETIO_GLTF_NONE`.
Meshes, morph targets, joints, channels and animation samplers use contiguous
ranges. Channel sampler indices address the scene-wide sampler array.
Mesh weights and node overrides share the weights array. A node without
overrides inherits mesh weights, which default to zero. Node parent links
describe the complete forest. Materials carry metallic-roughness factors,
alpha settings and texture references. Texture entries index embedded image
slices with PNG, JPEG, KTX2 or WebP MIME tags. Image bytes are opaque.

The parser checks JSON syntax and UTF-8, duplicate keys, finite binary32
numbers, view extents, component alignment, stride, attribute counts, draw
indices, parent cycles, skin bindings, animation shapes and increasing times.
JSON depth is limited to 64 nested levels and number tokens to 127 bytes.
Use the default C numeric locale. Integer fields require unsigned decimal
digits below UINT32_MAX. The supported profile uses one URI-free buffer,
dense SCALAR, VEC2, VEC3, VEC4 or MAT4 accessors and POSITION-based primitives.
External resources, sparse accessors and unrecognized required extensions
are rejected. Optional metadata outside the descriptors is ignored. Scene
root lists are checked but only the node forest is retained.

`zassetio_gltf_digest(&scene)` computes a non-cryptographic FNV-1a-64
fingerprint of descriptor fields in little-endian order. It excludes addresses,
padding, scratch, JSON formatting and binary payload contents.

## Build and run

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -I include src/*.c tests/test_zassetio.c -o test-san
./test-san
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/*.c tests/test_zassetio.c -o test-opt
./test-opt
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  src/*.c app/main.c -o demo
./demo
```

The demo prints the scene fingerprint separately from the unchanged
OBJ, MTL and PCM digest.

```text
gltf_primitives=1
gltf_digest=c12e9f0d84f97054
obj_vertices=4
obj_triangles=2
materials=1
wav_samples=4
fnv1a64=7e6e1a1121569426
```

## License

Apache-2.0. See `LICENSE`.
