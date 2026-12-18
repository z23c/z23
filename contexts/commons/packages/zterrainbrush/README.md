# zterrainbrush

The editor applies reversible terrain strokes to caller-owned height, material,
water surface, and vegetation grids. Samples are row-major at `(x, z)` times
the spacing in metres. Initialize the height grid and water planes in
`[-1e12, 1e12]`, or use `ZTB_DRY` for an unset water plane. Material channels
must sum to one within `1e-6`. Material weights and foliage densities start
within `[0, 1]`. Assign channel meanings in the calling application.

Call `ztb_init` with disjoint arrays and storage for at least one pending edit,
one recorded delta, and one stroke. Scratch heights and per-cell heads each
take `field.count` elements. The editor maintains height bounds on any
supported rectangle. Supply a node buffer of at least `ztr_node_count(width)`
entries to also rebuild the terrain quadtree after height changes. The
quadtree requires a square `2^k + 1` sample grid.

Begin a stroke, apply one or more dabs, then end or abort it. Successful dabs
update live samples immediately. The half-open dirty rectangle covers exactly
the bounding rectangle of all changed samples, with bits for the stored
layers that changed. Height changes also affect the derived water depth.
If a dab fails, its output, terrain and history stay intact. The earlier
dabs of the active stroke can still be committed or aborted. The smaller of
the pending and delta capacities limits distinct cell/channel edits in a
stroke. A nonempty commit discards the redo tail and evicts old strokes as
needed to fit. Undo, redo and abort copy saved sample bytes.

Raise, lower and noise use strength in metres. Other modes use strength as
a blend or transfer rate and saturate it at one. Smooth uses a clipped 3×3
box from the pre-dab heights. Ramp projects onto the line segment from the
dab center to the endpoint. Thermal erosion performs one row-ordered
steepest-neighbor relaxation pass above the talus rise/run threshold, with
paired downhill transfers inside the dab. Hydraulic erosion spawns one
droplet per covered sample and carries sediment downhill for up to eight
cardinal steps before depositing it inside the dab.

Water dabs blend toward the requested plane, starting at the ground on dry
samples. Query the depth mask with `ztb_water_depth`. Use strength one and
flat falloff for a level pond. Foliage density increases only on dry samples
within the configured slope limit. On native square grids, this uses the
terrain surface normal. Other grids use the steepest incident cardinal edge.
Density can be reduced anywhere in the dab.

The demo applies six strokes to a 32×32 field and prints a digest of the
resulting sample bytes. The tests check exact restoration and pin the digest.
