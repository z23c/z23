# ztilebake

`ztilebake` is a standalone ISO C23 coordinator for distributed lightmap and
probe baking. It partitions work, checks returned samples, merges linear HDR
radiance, tracks dirty targets, and produces a deterministic atlas digest.
The caller owns every array. A radiance unit can shade that work directly.

## Canonical work

A key contains exactly six identity fields: world root hash, light configuration
hash, integrator version, tile id, sample start, and sample count. Lightmap tile
ids are row-major from `(tx, ty)`; probe ids follow the tiles. Each target has
`ceil(total_samples / samples_per_chunk)` fixed chunks, including a short final
chunk when needed. `ztb_plan` emits target-major, sample-minor units and accepts
a NULL output with zero capacity for a size query.

`ztb_init` verifies the complete plan and binds disjoint staging arrays. All
targets begin dirty. The storage layout repeats each target's texels, or one
probe value, for every sample chunk. No worker identifier participates in
identity or admission.

## Admission and merge

`ztb_admit` checks all three job identity fields, tile bounds, sample bounds,
the exact planned key, element count, and every payload value before copying.
NaN, either infinity, negative radiance, a count above the chunk size, and
nonzero radiance with zero samples are refused. Exact duplicates and every
overlap with an admitted range on the same target are refused. Every rejection
leaves the bake and all staging bytes unchanged. Input and state buffers must
not alias.

The merge walk always uses plan order, never arrival order. This matters because
floating-point addition is not associative. It writes RGB sums, RGB means, and
exact sample counts in atlas row-major order followed by probes. Missing chunks
contribute nothing. `ztb_progress` reports admitted units, dirty targets, and
completion. `ztb_digest` resolves and hashes the job, per-unit admission, dirty
flags, and merged output. Its 64-bit value detects state differences; it is not
a proof that a worker computed the right light transport.

## Conservative invalidation

Supply one world-space AABB per lightmap tile and probe. `ztb_invalidate` grows
the old and new change boxes by `bounce_margin`; touching an expanded box marks
the target dirty. Both boxes are considered so a move clears its old and new
neighborhoods. A light can use a point box. Every hit loses all its admitted
chunks and staged values, while unaffected complete targets stay complete.

Any hit advances `light_config_hash` using the old configuration, change tag,
and hit count, then rekeys future work. Old in-flight results therefore fail the
configuration check. A call with no spatial hit does not change the bake. The
margin must bound indirect influence; too small a margin can leave stale light.

## Radiance units

`ztb_trace_unit` shades one lightmap tile of a caller-owned room. The room
holds at most 16 boxes and 8 point or area lights, plus a sky dome. Each
sample is seeded from the work key, the texel and the absolute sample index,
so any split of `[0, total_samples)` returns the same contribution for sample
`s`. The call writes the mean linear radiance of the requested range. Multiply
by the sample count before `ztb_admit`. `ztb_verify_equivalence` compares two
radiance buffers with an absolute tolerance. It rejects a null pointer, an
empty range, a negative tolerance, a non-finite value and aliased storage
without writing the error output.

## Build

```sh
flags="-std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude"
cc $flags src/*.c tests/test_ztilebake.c -lm -o test_ztilebake
./test_ztilebake
cc $flags src/*.c app/main.c -lm -o ztilebake_demo
./ztilebake_demo
```

For bit equality across hosts, use binary64 arithmetic, disable fast-math
transformations, and keep worker payload bits identical. Arrival order alone
cannot change merged bits or the digest.
