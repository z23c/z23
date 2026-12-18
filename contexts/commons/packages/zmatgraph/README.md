# zmatgraph

Compile a typed material graph once, then evaluate it for many instances and
surface samples. Each result includes validated `zmat_pbr` and `zrc_material`
values, extended material parameters, and a directional energy partition.

## Ownership

1. Define a zero-initialized array of `zmg_node` descriptors and set the fields
   used by each operation. Inputs use one-based node indices. Array order is
   arbitrary. Supply exactly one `ZMG_OUTPUT`.
2. Call `zmg_compile` with caller-owned `zmg_graph` storage. Compilation checks
   the entire source, rejects cycles, and copies the nodes reachable from the
   output. Source storage can then be reused.
3. Optionally initialize a `zmg_instance` for that graph with a borrowed array
   of typed overrides. Parameter slots are unique and in `[0,64)`. The override
   array and graph must remain immutable and alive while the instance is used.
   Discard existing instances before replacing their graph.
4. Call `zmg_eval` with the graph, an optional instance, sample context,
   workspace, and result. The same graph can be used concurrently with
   separate workspaces and result buffers. Context vectors are in world space.
   Evaluation normalizes the nonzero geometric normal and view direction.

Public calls publish their result only on success. Evaluation may overwrite
its workspace before returning an error. A sampling callback receives the
caller-supplied texture handle, slot, and projected UV. It returns four finite
linear channels or a contract error. Keep sampling deterministic for a given
handle, slot, and UV.

## Ports

| Operation | Inputs in port order | Result |
|---|---|---|
| Constant, parameter | None | Scalar or vector of 2–4 components |
| UV, world position, world normal, view direction | None | UV is vec2. The others are vec3. |
| Add, subtract, multiply, divide, power | Two matching scalar or vector values | Same type, componentwise |
| Lerp | Two matching values, scalar factor clamped to [0,1] | Same type |
| Clamp | Value, lower bound, upper bound, all of the same type | Same type, componentwise |
| Dot | Two vectors of matching width | Scalar |
| Normalize | Vector | Unit vector of the same width |
| Fresnel | Scalar IOR and scalar cosine | Scalar Schlick reflectance |
| UV transform | UV, scale vec2, offset vec2, rotation in radians | Vec2, scaled then rotated then offset |
| Checker, noise | Vec2 in unit lattice cells | Scalar. Noise uses the slot field as a seed. |
| Texture, triplanar | UV for texture. Position and normal for triplanar. | Scalar or vector starting at the selected texture channel |
| Color conversion | RGB in the selected source space | RGB in the selected destination space via `zrc_convert` |
| Surface | Optional typed inputs below | Material result |

Checker and noise repeat every 65536 cells along each axis. Triplanar texture
samples on the YZ, ZX, and XY planes and blends by the absolute normal
components. Scale the position upstream to control the repeat distance.

The surface takes vec4 base color, vec3 emissive and normal, and scalar inputs
for all other ports. Defaults are white with alpha one, metallic zero,
roughness 0.5, IOR 1.5, clearcoat zero, clearcoat roughness 0.1, zero subsurface,
transmission and anisotropy, black emissive, the geometric normal, and AO one.
Both roughness values have a 0.04 floor. Base RGB is bounded to [0.02,0.98]
for the render material contract. Anisotropy is signed in [-1,1]. IOR must be
finite and at least one.

The clearcoat uses a fixed dielectric IOR of 1.5 and takes its Fresnel share
before the substrate. The substrate splits the remaining energy between metal
and dielectric reflection, then splits the available dielectric energy into
diffuse, subsurface, and tinted transmission. The four RGB weights sum to at
most one per channel. Emission is an independent source term. The legacy
`zmat_pbr` projection caps reflectance to its supported range. The extended
result carries the full dielectric F0 and directional lobe weights.

## Pipeline identity

`pipeline_key` is a versioned FNV-1a-64 specialization key over the reachable
typed topology, operation metadata, and enabled extension mask. Node identity
is assigned from the output in socket order, so source renumbering and
unreachable nodes have no effect. Numeric constants and parameter defaults are
runtime values. A literal zero on a lobe port disables that extension. A
parameter or expression keeps it available at runtime.

The fragment binding table uses set zero. Binding zero is reserved for
constant and parameter data when present. Texture slot N uses binding N+1.
Repeated samples of the same texture slot share a descriptor. Descriptor IDs
are logical IDs for this table.

The demo and tests cover multilayer automotive paint, wet masonry, and tinted
glass. From the checkout root, run `./build/bin/z23-capsule check zmatgraph --root=.`.
