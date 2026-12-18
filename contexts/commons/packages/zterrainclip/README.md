# zterrainclip

Continuous geometry clipmaps for Y-up, right-handed terrain in metres.
Eleven levels with a 31 × 31 grid and 1 m base spacing cover a
30,720 × 30,720 m square with 1 m samples around the camera.

1. Call `zterrainclip_storage` for the sample count of each of two
   caller-owned arrays. Keep the resident array for the life of the clipmap.
   The scratch array is borrowed during initialization and updates.
2. Initialize at the camera pose with a deterministic height callback.
   Advance with `zterrainclip_update`. Keep the callback's terrain data
   stable across updates and serialize updates with readers of the state.
3. Ask `zterrainclip_blocks` for drawable blocks, optionally using up to six
   inward-facing frustum planes. Call `zterrainclip_extract` for each retained
   block. Vertices have camera-relative X and Z and world Y. Triangles face +Y.
4. Use `zterrainclip_sample_height` for the vertical intersection with the
   finest resident triangles at a world X/Z position. It returns the blended
   normal alongside the height and reports `ZCONTRACT_NOT_FOUND` beyond the
   coarsest footprint.

## Updates and limits

Each level has an even lower-left origin in its own integer lattice.
Spacing doubles between adjacent levels. Slots use world grid coordinates
modulo the grid width, so retained samples stay in place on a shift. A shift
of `dx` and `dz` cells with overlap adds
`N*(abs(dx) + abs(dz)) - abs(dx)*abs(dz)` samples. An axis shift of at least
`N` rebuilds that level. `ring_shifts` counts moving levels that retain
overlap. One new sample uses the callback at the lattice point and its four
axial neighbours for a centred surface normal.

Grid sizes are `2^k - 1` from 7 through 4095 and the pyramid can have 1 to
12 levels. Base spacing must be at least the minimum positive normal float
and at most the largest finite float divided by `4 * grid_size * 2^(level_count - 1)`.
X/Z camera coordinates must have magnitude below 2^48 base-grid
units so adjacent world lattice points remain distinct in double precision.
Height callbacks must return finite values with magnitude at most one quarter
of the floating-point vertex coordinate limit. A callback error may alter
scratch. The clipmap, resident samples, and update counters stay intact.
The height envelopes used for culling can widen as terrain enters a level
and are reset when that level rebuilds.

## Ring seams

The finest square is solid. Each coarser level surrounds the finer square
with four outer blocks and two trim strips whose placement follows the two
axis phases of the finer origin. The transition weight increases linearly
over the outer tenth of the radius, using Chebyshev distance from the level
centre. At the edge its weight is exactly one. The child footprint lies
inside the parent's unblended interior.

The finer edge lies on a coarse grid line because its origin and extent
are both even. On that line the bilinear parent interpolant reduces to
linear interpolation along a single coarse edge. An even fine-edge vertex
equals the corresponding coarse endpoint in height and normal. The odd
vertices are omitted from the stitched perimeter, leaving one identical
segment and one identical pair of endpoints on both meshes. At a block
split a vertex slot can duplicate an adjacent even endpoint. The ground
query intersects the same stitched triangles using double precision before
the renderer's final float conversion.
