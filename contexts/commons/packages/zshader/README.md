# zshader

A dependency-free C23 library for bounded SPIR-V reflection, pipeline cache
keys, and render and compute pass scheduling. The caller owns all storage.

## Reflection and cache keys

Pass the serialized little-endian SPIR-V bytes to `zshader_spirv_reflect`.
The byte count must be a multiple of four. The byte pointer can have any
alignment. The parser checks the header, every instruction's extent and the
operands it consumes. It requires the Shader capability and reflects the
first vertex, fragment or compute entry point in module order. Descriptor
pairs from direct decorations are module-wide and sort by set, binding and
ID. Literal LocalSize applies only to the selected entry. An absent literal
size is represented by three zeros.

Use an environment-specific SPIR-V validator for full instruction grammar,
ID/type checking and target graphics API execution rules. Grouped decorations and
specialization-driven workgroup sizes require separate reflection.

The cache key uses 64-bit FNV-1a. Its input is the module, the 16-byte driver
UUID, the entry name without its terminator, and specialization values sorted
by numeric ID. It encodes variable-length fields with an unsigned 64-bit
little-endian byte count, followed by their bytes. Specializations start with
a 64-bit little-endian count and each ID is 32-bit little-endian. Supply
specialization values as canonical little-endian bytes. Zero indicates an
invalid request. A computed zero is mapped to one.

## Pipeline validation and pre-cache

Include `zshader/zshader.h` and build all translation units in
`src/`. The stricter `zshader_spirv_validate` accepts one entry with
helper functions and structured branches. It checks the structural subset in
`src/spirv_validate.c` and rejects unsupported instructions. The limits are
4 MiB, ID bound 4096, 256 member decorations and 16 nested push types.
Use literal local sizes for compute, task and mesh. Direct set and binding
decorations, fixed descriptor arrays, explicit member offsets, array strides
and directly embedded matrices with a stride and major order are supported.
Push ranges cover the first through last occupied bytes. This is a bounded
reflection profile. Target-specific validation is still required.

Pass validated modules to `zshader_merge_stages` in any order. Accepted
combinations are vertex and fragment, task and mesh and fragment, or compute.
Bindings sort by set then binding. The merged push range covers all stages
that declare push constants.

Set `shader_key` to a nonzero identity covering all shader binaries, entry
points, specializations and device compatibility. Use stable numeric
encodings for fixed-function state. Attribute order is immaterial, target
order is significant. Variant and PSO keys are the first eight SHA3-256
bytes interpreted little-endian, with zero reserved for failure.

Initialize the cache with separate caller-owned slots and fixed-stride blob
storage. Store opaque compiled binaries using `zshader_pso_put`. A successful
lookup promotes the slot. Save with `zshader_pso_serialize` and restore with
`zshader_pso_deserialize`. The wire format contains PSO1, a 32-bit count,
then records in least-to-most-recent order with a 64-bit key, 32-bit size
and exact payload. Integers are little-endian. A SHA3-256 digest covers all
preceding bytes. It detects corruption and provides no authentication.
Use trusted binaries compatible with the target device.

## Pass scheduling

Zero-initialize a `struct zrg_graph`, add resources and passes, then declare
one access per pass and resource with `zrg_use`. Add explicit ordering with
`zrg_depend` when resources alone do not express the dependency.

Writes to the same resource are ordered by declaration index. Reads depend
on the previous writer and precede the next writer. For a transient resource,
reads declared before its first writer depend on that writer and precede its
second writer. A transient read without a producer fails compilation. An
external resource may be read before any write. Among ready passes,
`zrg_compile` chooses the lowest declaration index.

Use `order` and `barriers` after successful compilation. Barrier destinations
are pass IDs, while lifetimes are inclusive positions in `order`. Barriers
model whole-resource access hazards and image usage transitions in the
compiled order. Repeated reads in the same usage share visibility. The backend
maps access bits to its stages and layouts and supplies initial and final
transitions, queue synchronization, and any aliasing barriers. Use
`zrg_can_alias` to check disjoint transient lifetimes of the same resource
kind. The allocator checks memory requirements and compatibility.

## Isolated checks

From this directory:

```sh
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
  -Iinclude src/*.c tests/test_zshader.c -o /tmp/test_zshader
/tmp/test_zshader
clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined \
  -Iinclude src/*.c app/main.c -o /tmp/zshader
/tmp/zshader selftest
```

Apache-2.0. See [LICENSE](LICENSE).
