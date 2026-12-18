# zshaderreflect

Reflect little-endian SPIR-V shader binaries into caller-owned ISO C23 tables.
Merge the tables before creating descriptor layouts and wiring stage interfaces.
The library uses the C standard library and does not allocate heap storage.

```sh
cd contexts/commons/packages/zshaderreflect
gcc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c app/main.c -o zsr-demo
./zsr-demo
gcc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c tests/test_zshaderreflect.c -o zsr-test
./zsr-test
```

## Reflection

Supply the module bytes, the entry name (or `NULL` for the unique supported
entry), a scratch array with at least one `zsr_id` per ID in the module's
header bound, and a `zsr_stage` initialized with caller arrays and capacities.
The optional `payload` array holds the canonical words used to compare a
task payload's type with the mesh declaration. Use disjoint input, scratch,
result structure and array buffers. Names are NUL-terminated UTF-8 and borrow
the original bytes for the life of the stage and any layout referring to them.
Missing debug names are empty strings. An error clears counts and metadata.
Array contents past the returned counts are unspecified.

Supported execution models are Vertex, Fragment, GLCompute, TaskEXT and
MeshEXT. Workgroup sizes come from `LocalSize`, direct scalar defaults in
`LocalSizeId`, or a legacy `WorkgroupSize` constant vector. Reflection
reports module-wide scalar specialization defaults, including raw 64-bit
values. Fixed descriptor arrays report the product of their dimensions.
Runtime descriptor arrays report zero. Push-constant size is the highest
occupied byte plus one, calculated from offsets and array or matrix strides.

Location records carry scalar kind, bit width, vector width, matrix columns,
component, index, and per-primitive status. Built-ins are omitted. Interface
block members with explicit member locations carry their block position.
Mesh outputs peel the outer per-vertex or per-primitive array.

The reflector checks binary framing, recognized opcodes, and
reflection-relevant operands. Full module semantics, shader executable
instructions, and device-specific limits require a dedicated validator.
A single entry is supported for SPIR-V 1.0–1.3, whose entry interface lists
exclude descriptors. SPIR-V 1.4–1.6 use the selected entry's global interface.
Unsupported layouts include decoration groups, specialization-dependent array
lengths, ordinary location arrays, and nested IO aggregates. D3D12 and Metal
backends consuming SPIR-V reflection apply their own resource and interface
mappings.

## Pipeline layout

Pass a single stage, vertex and fragment, or mesh with optional task and
fragment stages in any order. Every fragment input must match a producer
output by location, component, index, per-primitive flag, shape, and block
membership. A mesh payload declaration must match the task payload type.
A descriptor's type and array count must agree at each set and binding.
Merged push coverage starts at zero, rounds up to four bytes, combines
stage visibility, and is bounded to Vulkan's 128-byte minimum guaranteed
range. Keep destination binding storage disjoint from the input stages.

The layout hash uses 64-bit FNV-1a over the byte tag `ZSR1`, followed by the
stage mask, push byte size, push stage mask, and each binding's set, binding,
type, count, and stage mask as little-endian 32-bit integers. Bindings are
sorted by set and binding. Names, stage IO, payloads, and specialization
values are omitted from this descriptor and push-constant layout key.
