# zbitgrid

A C23 sparse 3D occupancy grid for rays and morphology: a two- or three-level
hierarchy of bit masks over caller storage, with no heap and no dependencies.

## Layout

Voxel (x, y, z) of a brick is occupied when bit `x | y << 2 | z << 4` of its
leaf is set. A leaf is one 64-bit word covering a 4x4x4 brick of voxels. A
coarse map with one entry per brick names the leaf that holds the brick, or
`ZBITGRID_EMPTY`. A root summary holds one bit per brick, one word per 4x4x4
block of bricks, so one word tells whether a 16x16x16 region of voxels is
empty. Extents are nonzero multiples of four, at most 2^30 each, with a coarse
map that fits a 32-bit index.

Only bricks with a voxel get a leaf. Leaves come from a bounded pool whose
in-use bits form a mask. Taking the lowest unused leaf and returning one take
constant time, with a hint at the first word that may hold one. A leaf returns
to the pool as soon as its last voxel is cleared. A set that needs a leaf when
none is left changes nothing and reports `ZBITGRID_EFULL`.

## Usage

Include `<zbitgrid/zbitgrid.h>` and compile the files in `src/` with
`-Iinclude -lm`. Size the four arrays with `zbitgrid_alloc_cap`,
`zbitgrid_map_cap` and `zbitgrid_root_cap`, pass them in a
`struct zbitgrid_store`, and call `zbitgrid_init` with the extents and two or
three levels. `init` refuses extents it cannot index, missing arrays and short
arrays, and leaves the grid untouched when it refuses. Keep the arrays alive
and unchanged while the grid is in use.

`zbitgrid_set`, `zbitgrid_clear` and `zbitgrid_test` take constant time.
`zbitgrid_count` is maintained as voxels come and go; `zbitgrid_recount` adds
the popcounts of the leaves. `zbitgrid_aabb` gives the tight bounds of the
occupied voxels.

`zbitgrid_dilate` and `zbitgrid_erode` apply the seven voxel cross: a voxel
survives an erosion when it and its six face neighbours are occupied, and a
voxel appears in a dilation when any of the seven is. Each brick is one or
more 64-bit shifts and masks. Neighbours beyond the grid are absent for a
dilation and count as occupied for an erosion, so eroding a full grid leaves it
full and `erode(a)` is the complement of `dilate(complement(a))`. The source
and destination must share extents and nothing else. The destination is
replaced; when its pool runs out it is left empty.

`zbitgrid_raycast` walks a ray from an origin inside the grid, voxel by voxel,
and skips every empty brick and, on three levels, every empty root cell in one
step. Crossing times are derived from the voxel they belong to, never
accumulated, and a skip steps exactly one axis: the one whose cell boundary
comes first, the lowest on a tie. A dense walk that steps one axis at a time
resolves every tie the same way, so both report the same voxel and the same
entry parameter. A subnormal direction component has no finite crossing time;
such a ray is walked voxel by voxel. A non-finite ray, a zero direction or an
origin outside the grid is a miss.

`zbitgrid_digest` is an FNV-1a-64 over the extents and then, for every brick
with a leaf in root word order, its coarse index and its leaf mask, all as
little-endian words. It depends on the occupied voxels alone, not on the order
they were set in, the leaves they ended up in or the number of levels.

## Verification

Compile either `tests/test_zbitgrid.c` or `app/main.c` with the library and
`-std=c23 -Iinclude -lm`. The tests hold every operation against a dense
byte-per-voxel model: random edits, leaf reclamation, pool exhaustion, bounds,
a known digest, both morphology operations and their symmetry, and more than
140 rays on two and three levels against a dense walk that tests every voxel.
They also check the step counts exactly: a run of k voxels inside one empty
cell must cost one step. The demo builds a 64x64x64 scene, dilates and erodes
it, and compares 384 rays with a dense walk. Each prints a deterministic
FNV-1a-64 digest.

Licensed under Apache-2.0.
