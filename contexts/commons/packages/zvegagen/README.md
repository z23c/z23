# zvegagen

Caller-owned C23 foliage scatter for an open-world height tile. Storage for
instances, the clearance grid, and the report belongs to the caller. The
package does not request heap memory.

## Species

Each rule is a tree, a shrub, or a grass clump. A rule carries an altitude
window, a maximum walkable slope in degrees, a moisture band, a moisture
weight in `[0, 1]`, and a biome bit mask. `moisture_weight` of 1 keeps only
samples inside the moisture band. A weight of 0 ignores moisture. Density in
`[0, 1]` is the seeded keep rate after the mask passes.

Scale is drawn from `[scale_min, scale_max]`. Yaw is drawn from
`[-yaw_amp, yaw_amp]` and tilt from `[0, tilt_amp]`. Stiffness, gust phase,
and LOD fade distance are stored on every instance for a GPU wind shader.

## Placement

Samples are cell centers on a row-major tile. `normal_y` is the up component
of a unit surface normal. Slope is the angle between that normal and +Y.
Trees, shrubs and grass all reject samples below `sea_level` or with a
downward-facing normal, even when the species allows a 90-degree slope.

Wide canopies are placed before narrower ones. SplitMix64, keyed by the
seed, the cell, and the species index, supplies the draws. A spatial grid
rejects a candidate whose horizontal distance to a kept plant is below the
required gap:

- two woody plants use the larger trunk radius, so a tree blocks saplings
  inside its canopy
- two grass clumps use the larger grass radius
- grass and wood use the woody radius, so tufts stay in open ground

The caller sizes the grid from the smallest clearance `c`:

```
stride >= ceil(width * spacing / c) + 2
rows   >= ceil(depth * spacing / c) + 2
slot_cap >= cap
```

`stride * rows` and `slot_cap` must be at most 2^20. The ratio of the widest
clearance to the narrowest must stay at or below 33. Output stops at `cap`
and does not write past it. The report histogram counts species and kinds.
`digest` is FNV-1a-64 over the seed, the instances, and both histograms.

## Wind

`zvg_wind_bend` returns a tip offset parallel to the horizontal wind.
The scale is `(1 - stiffness) * instance_scale * gust * wave`, with `wave`
in `[0, 1]` from the sum of time and the position phase. A zero gust, a zero
direction, or stiffness of 1 yields a zero offset. Phase is
`fract((x + z) * 0.35) * 2π`, so nearby plants move together across a meadow.

## Build

```sh
mkdir -p build/zvegagen
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zvegagen/include \
  contexts/commons/packages/zvegagen/src/*.c \
  contexts/commons/packages/zvegagen/tests/test_zvegagen.c \
  -lm -o build/zvegagen/test
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zvegagen/include \
  contexts/commons/packages/zvegagen/src/*.c \
  contexts/commons/packages/zvegagen/app/main.c \
  -lm -o build/zvegagen/demo
./build/zvegagen/test
./build/zvegagen/demo
./build/bin/z23-capsule check zvegagen --root=.
```

Apache-2.0. See [LICENSE](LICENSE).
