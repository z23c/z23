# zbakeorch

Standalone C23 distributed lighting bake orchestration with deterministic
work keys, strict shard admission, canonical radiance merging, and spatial
invalidation. All arrays and state belong to the caller; no dynamic storage
is acquired.

## Work units

A work key binds the world root, lighting configuration, integrator version,
target kind and coordinates, and an explicit half-open sample range. Lightmap
partitioning visits tiles in row-major order, emits clamped edge sizes, and
then visits sample ranges in increasing order. Probe partitioning uses the
probe index as `tile_x`, fixes `tile_y` to zero, and uses the same range order.
Given identical configuration values, counts, keys, and dimensions are
identical.

The count functions return zero for invalid or unrepresentable layouts.
Partition functions require sufficient storage and leave the count unchanged
on failure.

## Admission

An admission instance binds caller-provided unit storage to one world,
configuration, and integrator scope. Submission reports distinct results for
scope mismatches, exact duplicates, overlapping ranges, invalid input, and a
full table. Ranges on different targets may reuse the same sample numbers;
ranges on one target may touch but never intersect. Rejection does not change
the table.

## Canonical merge

Each shard supplies one work unit and three linear HDR double values per
sample. A merge call accepts shards for one target. It validates every range
and value, rejects duplicate or intersecting ranges, and processes ranges by
increasing sample start rather than arrival position. Individual sample
values pass through Kahan-compensated summation in that canonical sequence.
The result contains the three sums, their compensation terms, and the sample
count.

Because rounded shard subtotals are never combined, splitting a bake into
ranges does not change the result. Tiled, untiled, and reordered inputs are
bit-identical when their per-sample values are identical. Non-finite or
negative values, arithmetic overflow, invalid arguments, and inconsistent
targets fail without writing the output. The output may share storage with
input values because it is written only after all reads finish.

## Spatial invalidation

Cell bounds are half-open integer coordinates. With complete dependency
coverage, invalidation marks exactly the dirty box. With uncertain coverage,
each side expands by the indirect-bounce radius in cells and clamps to the
grid before marking. Integer expansion cannot wrap, including at the largest
radius. Invalid grids or boxes leave cells and output bounds unchanged.

## Worker leases and shard reuse

Initialize a pool with worker records, a batch of partitioned units, and
lease storage for every unit. Seed known shard result digests by work-key
digest to mark pending units cached. The caller owns and resolves the result
data identified by those digests.

Assignment visits pending units in batch order. A unit with at least 4096
texel-samples prefers an online GPU with capacity. Smaller units prefer CPU
workers. Among GPUs, more video memory wins. Higher core counts and then
lower worker IDs break remaining ties. Each worker's active leases count
toward its configured limit.

Copy the worker ID, key digest, and attempt from each assignment. Completion
requires all three to match the active lease. Disconnect reclaims every
active lease for that worker, and expiry reclaims leases at or past their
deadline. Call expiry before processing completions at the current time.
Each reassignment increments the attempt. Keep the same pool alive across
disconnects and retries, and serialize calls on its storage.

For lightmaps whose texel coordinates share the cell grid's XY space, pass
the invalidated box to mark intersecting tile ranges pending. Use the
per-unit mask when mapping other coordinate spaces or probe dependencies.
Invalidation revokes active leases for affected units and requires a fresh
completion before those results can be reused. Unaffected results stay
available.

## Digests and tests

Work-key and merge-result digests encode every field explicitly in a stable
byte order. Zero floating-point values have one canonical digest encoding.

The test program checks deterministic partitioning, probe mapping, admission
collisions and scope mismatches, exact tiled versus untiled equivalence,
compensated summation, invalid inputs, overflow and aliasing, conservative
invalidation, and repeatable digests. The application runs a compact end to
end check with `zbakeorch selftest`.
