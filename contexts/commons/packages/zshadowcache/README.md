# zshadowcache

Caller-owned scheduling for cached directional shadow maps. The cache keeps
one virtual page window per cascade and reserves one physical tile per window
page. A tile remains at the same physical address while it stays inside the
window. Each window moves by whole pages on a fixed light-space texel grid.
Crossing a page boundary adds the arriving columns and rows to the work
queue. Depth uses a fixed light-space origin.

Initialize with `zsc_init`, position the windows with `zsc_update_camera`,
and register casters in stable slots with `zsc_invalidate_caster`. A caster
update projects its old and new bounds separately and clips each footprint
to the windows. The caller can update either the static or the dynamic
layer. The renderer owns both depth layers and combines them when sampling.
Use `zsc_lookup` to check whether a physical mapping and its layers are ready.

Call `zsc_schedule_frame` with a synchronous renderer. Visible dirty pages
take priority, with finer cascades and row-major coordinates breaking ties.
Each attempt counts against the frame limit. A failed draw stops the frame
and remains pending. Reuse is measured against all pages in the current
windows at the start of scheduling, including background pages.

Casters whose light-space projection falls outside the largest cascade
receive a proxy in their existing caster slot. Submit the returned box as
simplified geometry in a separate distant shadow pass. This preserves full
geometry for casters whose projections still reach nearby receivers.
`zsc_local_caster` provides conservative range culling for local-light
consumers.

Run `./build/bin/z23-capsule check zshadowcache --root=.` from the repository
root. The test and app run the same city fixture and emit the same digest.
