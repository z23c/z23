# zmeshshader

ISO C23 meshlet building, task workgroup compaction and software mesh-stage
verification for Vulkan EXT mesh shaders and D3D12 amplification/mesh shaders.
The library uses the ISO C library, including standard math functions. All
persistent buffers and parity scratch belong to the caller.

## Build meshlets

Pass indexed triangle triples and finite binary32 positions to
`zms_build_meshlets`. The builder uses a rolling 64-triangle candidate window.
It prefers reusing a meshlet's vertices and uses centroid distance to break
ties. It preserves orientation, repeated triangles and degenerate triangles.
Every meshlet fits 64 vertices and 126 triangles. For N input triangles,
N descriptors, 3N vertex IDs, 3N micro-index bytes and optionally N source
ordinals suffice. Vertex offsets count uint32 IDs. Triangle offsets count
triples of bytes. Multiply a triangle offset by three when addressing the
micro-index stream.

The builder seeds bounds with Ritter's algorithm and refines with an
incremental enclosing-ball support solve. It recomputes the radius after
rounding the center and rounds the stored radius outward. A second support
solve on unit face normals determines the continuous cone aperture. The
builder rounds the axis to signed bytes, recomputes the aperture against the
decoded unit axis and rounds the cutoff upward. The apex is checked against
every face plane after packing. The sphere and clip-space vertices must fit
finite binary32. Degenerate faces and cones wider than the supported aperture
disable cone culling for their meshlet.

## GPU buffers and dispatch

| Record | Bytes | Alignment | Shader layout |
| --- | ---: | ---: | --- |
| `zms_meshlet_desc` | 64 | 16 | `vec4 sphere`, `vec3 apex` + `uint cone`, offsets and counts, errors/group/reserved |
| `zms_draw_mesh_tasks_indirect_cmd` | 12 | 4 | Three consecutive uint32 workgroup counts |
| `zms_task_payload` | 144 | 16 | Eight packed delta words, four metadata words, six reserved `uvec4`s |

Use little-endian byte order for GPU uploads. In std430, a `vec3` apex
starts at byte 16 and its scalar cone word follows at byte 28. Decode the
three low bytes of the cone as signed integers and normalize that vector.
The high byte divided by 255 is the threshold. A value of 255 disables the
cone. Tasks can unpack delta slot `j` with
`(delta_words[j >> 2] >> (8 * (j & 3))) & 255`. Use eight words in GLSL or
HLSL to preserve this ABI without requiring 8-bit storage support.

`zms_dispatch_scene` visits each instance range in 32-meshlet waves. Each
nonempty wave yields one indirect command with counts (1, 1, 1) and one
payload at the same output index. With a Vulkan task shader, use the draw
index, plus the batch offset if draws are split across command calls, to
load the payload. One task workgroup copies that payload and calls
`EmitMeshTasksEXT(surviving_count, 1, 1)`. Each mesh workgroup uses its X
index to select a delta and adds it to `base_meshlet`. Use the matching
amplification shader with `DispatchMesh` on D3D12 and bind the payload index
through the command signature or draw constants. Respect device workgroup,
payload, mesh output and indirect draw count limits. [Vulkan indirect command](https://docs.vulkan.org/refpages/latest/refpages/source/VkDrawMeshTasksIndirectCommandEXT.html)

Callers supply disjoint buffers. On failure build and dispatch output lengths
are zero and the backing arrays may contain incomplete data. Dispatch capacity
of the sum of ceil(instance meshlet count / 32) suffices. Statistics count
the first rejecting stage in frustum, cone, Hi-Z and LOD order. Emitted
triangles count triangles passed to mesh workgroups before primitive tests.

## View, occlusion and LOD

The row-major matrix uses homogeneous XY in [-w,w] and Z in [0,w].
Instances use positive uniform scale and translation. For perspective
backface culling, supply the world-space projection eye and use CCW front
faces. Disable backface culling for double-sided or orthographic views.
Perspective cone culling uses the back-shifted apex or the radius-corrected
sphere center. [meshoptimizer bounds derivation](https://github.com/zeux/meshoptimizer/blob/master/src/meshoptimizer.h)

Hi-Z uses standard depth increasing away from the eye. Rows advance with
NDC Y and columns with NDC X. At level zero each depth must be an upper
bound on the occluder over the entire cell. Use 1 for uncovered or uncertain
cells. Higher levels take the maximum of their available 2x2 child cells,
using ceil-halved dimensions for odd sizes. Supply a current pyramid in
the same projection and viewport as the geometry. The task stage bounds
the sphere's screen footprint and minimum depth, samples every overlapped
cell at the selected level and rejects only on a strict depth separation.
Bounds that cross the near plane skip Hi-Z.

Supply the LOD hierarchy and its simplified geometry. Group peers and the
representations that replace them use a shared object-space `lod_center`
and a consistent scale/translation for the cut. Use one instance range
per group and LOD level, with matching `group_id` on its descriptors for
application bookkeeping. The task stage accepts a meshlet when
`lod_error * scale * proj_scale / distance` is at or below the threshold
and its parent's projected error is above it. Parent and child boundaries
must use the same geometric error value. Use zero for exact leaves and
infinity as the parent error at the root. A zero projection scale
disables LOD. The package selects cuts from supplied errors and geometry.

## Verification

Run `make pkg-verify PKG=zmeshshader` from the repository root. The demo
constructs a 6,912-triangle city, times building and dispatch, and prints
stage counts and checksums. Unit tests exercise ABI, both meshlet limits,
sphere support, near-plane cases, cone culling, Hi-Z with odd dimensions,
LOD transitions and payload capacity failures.

`zms_mesh_stage_emit` transforms meshlet vertices, clips primitives against
all six homogeneous planes, checks winding and accounts for occlusion.
Its vertex checksum covers binary32 clip coordinates in emission order.
Its triangle checksum covers visible source ordinals and oriented indices.
Keep source ordinals when building if using the verifier.

`zms_verify_parity` checks the original triangle list against the payloads
for a specified instance. Pass a byte mask for an independently selected
LOD cut. It checks source identity and exact coverage of visible triangles,
including duplicate detection. The visibility predicate uses continuous
clip space and conservative level-zero rectangle occlusion. It verifies
CPU dispatch coverage against the supplied reference, independent of the
task stage's bounds and chosen Hi-Z levels.
