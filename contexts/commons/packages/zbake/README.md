# zbake

Distributed lighting-bake bookkeeping in ISO C23: split a job into
content-addressed work units, accept worker results fail-closed, merge them so
arrival order cannot change the output, and pick what to rebake after a scene
change. It traces no rays. Storage belongs to the caller; there is no heap.

## Use

1. `zbk_plan` turns a job into lightmap-tile and probe-range units, one per
   sample chunk. `unit_id` is SHA3-256 over the job identity and unit
   coordinates, including atlas and tile size.
2. `zbk_bake_init` binds the plan to staging storage. `zbk_admit` accepts a
   result only if world root, config hash, integrator version, unit id and
   sample range match, the unit is not yet admitted, and every value is
   finite, non-negative and consistent. A refusal changes nothing.
3. `zbk_resolve` adds staged results in unit-index order and writes the mean
   radiance and sample count per texel and probe. `zbk_digest` hashes it.
4. `zbk_invalidate` marks targets touching a changed source's recorded regions
   grown by `bounce_expand_m`. Sun or sky changes, unrecorded sources and
   incomplete coverage mark everything.

## Limits

- Matching a contract does not show a result is correct, and `zbake` does not
  authenticate workers. The first matching result for a unit wins.
- `bounce_expand_m` is the caller's bound on how far indirect light carries.
  Too small a value leaves stale texels.
- A new world root or config gives new unit ids, so results are not carried
  over between bakes; reusing clean tiles is up to the caller.
- Output bits match across arrival orders. Across hosts they also need IEEE
  arithmetic (no `-ffast-math`) and equal worker payloads.

## Build

```sh
flags="-std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude"
src="src/bake_contact.c src/zbk_sha3.c src/bake_plan.c src/bake_merge.c src/bake_inval.c src/zbake.c"
cc $flags $src tests/test_zbake.c -lm -o test_zbake && ./test_zbake
cc $flags $src app/main.c -lm -o demo && ./demo
```

## Static contacts and moving shadows

Allocate `zbk_atlas_bytes(size, layers)` bytes and call `zbk_pack` once per
unique prop with the RGBA8 output of `zlm_contact_bake`. Only sample packed
layers. IDs start at 1. Mips are contiguous by level and then by layer.
For a 128 square plate the six widths run from 128 down to 4.

Reuse the layer for each tree, bench, building or parked vehicle. Pass its
local span and instance matrix to `zbk_place`. On the support plane at
`area.y`, call `zbk_sample` with world X/Z and the desired integer mip.
The result contains sharp and broad occlusion and a signed local sky moment.
`zbk_visibility` projects the world sun direction into the prop frame.

For each linear RGB channel use
`zbk_compose(visibility, ambient, bounce, dynamic, shadow)`.
Supply the separately baked diffuse return scaled by the sky intensity,
live direct light, and moving shadow opacity at this point. A passing truck
changes the last two inputs without touching the static atlas. The return
value is clamped to [0,1]. Use visibility 1 outside static footprints.
