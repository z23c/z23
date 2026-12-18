# zbiomestream

Caller-owned streaming of a deterministic plant community. Storage for tiles,
instances, scatter scratch, and draw batches belongs to the caller. The
package does not request heap memory.

## Tiles

The ground is split into fixed squares `(tx, tz)`. A tile is seeded only by
the world seed and those indices, then filled from terrain height, slope, and
normal plus climate elevation, temperature, moisture, soil fertility, and
river proximity. Species placement obeys altitude, slope, moisture, clearance,
and canopy exclusion. Each instance uid is a pure function of
`(world_seed, tx, tz, local index)`.

Leaving a tile drops it. Walking back rebuilds the same uids, positions,
species, scales, and yaws.

## Detail

Band thresholds use the horizontal distance from the camera to the tile
centre.

- near: full hero meshes, including grass
- mid: woody plants at mid detail, no hero grass
- low: woody plants at low detail, no hero grass
- far: tree impostors only
- evicted once a resident tile is farther than `impostor_m + hysteresis_m`

A resident tile keeps its band on outward movement until the distance exceeds
that band's threshold plus `hysteresis_m`. Crossing an inner threshold can
promote it to a finer band. The caller-supplied `tile_cap` (at most
`ZBS_TILE_MAX`) must cover the resident ring; if a camera move exceeds
`tile_cap`, `zbs_update` returns `ZBS_ERR_CAPACITY`.

## Wind and draws

Sway combines a spatial wind sample at canopy height above ground with a gust
that advances as wind time increases. Scaled nominal heights are 12 m for
trees, 2 m for shrubs, and 0.6 m for grass. Hidden plants receive no sway.
`zbs_pack` creates indirect draw batches with one cluster per non-empty tile and
uses impostor geometry at every projected size for far-band trees. Allocate
`ZBS_MESH_COUNT` meshes with four geometry slots each and `ZBS_DRAW_BUCKETS`
output buckets.

## Build

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror \
  -Icontexts/commons/packages/zbiomestream/include \
  -Icontexts/commons/packages/zbiome/include \
  -Icontexts/commons/packages/zvegagen/include \
  -Icontexts/commons/packages/zterrain/include \
  -Icontexts/commons/packages/zinstancing/include \
  -Icontexts/commons/packages/zwindfield/include \
  contexts/commons/packages/zbiomestream/src/*.c \
  contexts/commons/packages/zbiome/src/*.c \
  contexts/commons/packages/zvegagen/src/*.c \
  contexts/commons/packages/zterrain/src/*.c \
  contexts/commons/packages/zinstancing/src/*.c \
  contexts/commons/packages/zwindfield/src/*.c \
  contexts/commons/packages/zbiomestream/tests/test_zbiomestream.c \
  -lm -o /tmp/zbiomestream-test
```

Apache-2.0. See [LICENSE](LICENSE).
