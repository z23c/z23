# zmaterialedit

A caller-owned C23 session for interactive metallic-roughness material editing.
Initialize with `zme_init_preset` or `zme_init`. Each successful staged edit
refreshes a 16 × 16 linear RGB viewport. `zme_get_diff` returns complete
before and after snapshots and a mask of the fields that changed.
`zme_commit` records the transaction. `zme_discard` restores the committed
view. Undo and redo restore material values, links, nodes, and texture slots
together. A commit after undo replaces the redo branch.

## Material values and diagnostics

Albedo, emissive, metallic, reflectance, and ambient occlusion use normalized
values in [0, 1]. Normal scale is finite and nonnegative. Roughness is in
[0.04, 1], IOR is in [1, 3], and clearcoat is in [0, 1]. The supplied presets
use IOR 1.5 and clearcoat 0. The water preset is raised to the roughness floor.
`zme_stage_color` converts color to linear light and preserves albedo alpha.
Custom values outside the supported gamut or parameter bounds return
`ZME_RANGE` and retain the prior staged and committed states.

The viewport warning bits report luminance outside [0.02, 0.90] for
dielectrics and albedo outside the render configuration's per-channel
plausibility range. Warnings include the staged values and the visible
sphere samples after procedural modulation. They allow preview and commit.

## Graph and texture slots

Procedural checker nodes provide scalar or RGB output. Each node can multiply
its checker values by one upstream value of the same type. Scalar checkers
use the x component of each endpoint. Connect a node to a material channel
to modulate that channel per texel. Roughness and IOR interpolate from
their minimum to the base parameter. The material exports its effective
roughness on a scalar output. Links that form a cycle or cross types are
rejected. Removing a node clears its incident links and slot.

A slot records the association of a procedural node with a single sampled
image or combined image and sampler descriptor. Pass the shader modules
from a graphics pipeline to `zme_bind_texture`. The stage layouts must
merge, and the fragment reflection must identify the requested descriptor.
The session copies the slot coordinates and type. The analytical viewport
evaluates checker values directly, so its output needs no texture uploads.

## Viewport and history

The viewport uses an orthographic sphere, a fixed directional light, GGX
specular, Fresnel-weighted Lambert diffuse, and a small ambient contribution
scaled by ambient occlusion. IOR adjusts dielectric reflectance within the
base evaluator's range. Clearcoat mixes in a second GGX lobe. A fixed normal
detail gives the normal-scale control a visible reference. Preview shading
uses an opaque surface model and retains material alpha for the caller.

The checksum folds the row-major RGB samples with FNV-1a-64. Samples are
rounded to the nearest 1/65536 of a radiance unit and encoded as eight
little-endian bytes per channel. Background samples are zero.

Sessions hold up to 16 nodes and 16 undoable commits. At history capacity,
commit returns `ZME_CAPACITY` and the preview stays staged.
`zme_clear_history` releases the retained history while preserving the
committed and staged snapshots. Undo and redo require a clean stage.
Keep the session in caller-owned storage and serialize operations on it.

Run the package capsule check to reproduce the test digest. The demo in
`app/main.c` exercises the steel and wood editing workflows.

## License

Apache-2.0. See `LICENSE`.
