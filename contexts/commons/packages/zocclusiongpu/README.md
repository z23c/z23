# Hierarchical depth and indirect draws

Allocate reduced-mip storage using `zog_hiz_storage`. Supply depth in
bottom-up row order in [0,1]. Mip zero borrows the full-resolution depth
buffer. To match GPU mip dimensions, `zog_hiz` halves each axis with
floor rounding and a minimum of one texel. On an odd axis larger than
one, each footprint uses three taps and overlaps its neighbor by one
source texel. This covers every source texel touched by the destination
texel in normalized coordinates. Taking the farthest depth over that
footprint keeps the bound conservative. The separate `zog_hiz` type
keeps these floor-sized chains distinct from ceiling-sized pyramids.

Use a column-major view-projection matrix with geometric near at clip
`z = -w` and far at `z = w`. Standard depth uses `(1 + z/w)/2` and reverse
depth uses `(1 - z/w)/2`. The query uses the first level that fits the
outward projected rectangle in at most 2 × 2 texels. This gives the most
local depth bound under the four-read budget. Each covered texel must be
strictly closer than the nearest box depth to prove occlusion.
Near-plane crossings and numerically uncertain projections stay visible.

For a frame with an existing depth prepass, call `zog_cull_and_pack` with
the historical and updated pyramids. To build the prepass from the
first batch, start with `zog_cull_phase1`, draw that batch and build the
current pyramid. Then call `zog_cull_and_pack` with the same candidates
and transforms and submit the rescue batch if present. The completed
pack recomputes the phase-1 prefix and appends rescued draws in the same
call. A history rejection only defers a draw. The current pyramid must
contain depth from current-frame occluders. Use the previous transform
with the original historical pyramid, or the current transform with
caller-reprojected depth.

Each nonempty phase produces one indexed-indirect packet. Its offset
addresses the shared array of 20-byte draw records. Execute the packets
in a pass with the corresponding graphics pipeline and index buffer
bound. Records keep candidate order within each phase. The sum of the
packet draw counts equals `visible`.

Keep pyramids built by this package and their backing ranges immutable
during queries. Output buffers must be disjoint from the input ranges
and one another. Validation failures preserve the output descriptors
and buffers. The acceptance fixture independently counts false culls
against the full-resolution pixel oracle.

Run the capsule check to build and test the package. The example runs
both depth conventions at 64 × 36 and 63 × 37 and prints the temporal
rescue counts and deterministic digest.

## Current-frame GPU path

Compile `shaders/depth-field.comp` for Vulkan twice, once with no defines
and once with `QUERY` defined. Use a non-comparison nearest sampler at
binding 0. All bindings use set 0.

1. Start each frame with a fresh bottom-up R32F base from fully covered
   interior pixels, such as the output of `zhzbcull_interiors`. Clear gaps
   to zero. Use finite depths in [0,1]. A center sample alone cannot
   certify a whole low-resolution pixel.
2. Bind the previous level alone at 0 and the next R32F storage view at 1.
   Dispatch ceil(width/8) by ceil(height/8) groups for the destination.
   Make writes visible to compute sampling before each subsequent pass.
   Repeat through 1 × 1. The C reference is `zog_build_hiz` with reverse
   enabled. At 512 × 256 its first four reductions start at float offsets
   0, 32768, 40960 and 43008 in scratch, matching the upstream field.
3. Bind the whole chain at 0, finite ordered world boxes (two vec4s per
   box, low then high) at 1, and fresh indexed indirect records at 2.
   Push the current column-major **reverse-Z [0,w]** clip matrix followed
   by a uint draw count. Transpose the row-major zhzbcull storage for
   upload. For zrender matrices replace the z row with (w row minus z
   row)/2. Dispatch ceil(count/64) QUERY groups.
4. Synchronize shader writes with indirect command reads and draw from
   the same buffer. Hidden records have instance count zero. Restore the
   original counts before the next frame. No depth or count readback is
   needed. The shader leaves near crossings and ties within 2e-6 visible
   and may retain more draws than the double precision C query.
