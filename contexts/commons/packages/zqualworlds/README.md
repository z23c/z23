# Section 8 engine qualification

Run the six synthetic reference traces with the app. Each world has five
named landmarks in metres (+Y up, +Z forward), camera endpoints, vertical
field of view in radians and independent resource limits. The camera uses
a smooth 198-tick round trip. Capture ticks 0 through 99 for the outbound
pass. The action pulse triggers a load event. Throttle, steering and
pitch are normalized commands. A tick indexes a sample, independent of the
physics substep duration.

Use `zqw_fixture` to obtain a clean trace or supply 100 measured frames in
tick order to `zqw_evaluate`. Keep the report separate from the frame array.
False means invalid input and leaves the report untouched. True means check
the report's fault mask for failures. The fixture positions its thin barrier
and light probe at the third landmark. It exercises the measurement pipeline
without running a renderer, physics solver or streaming backend.

| Probe | Failure rule |
| --- | --- |
| Doorway | Paired linear irradiance samples differ by more than 0.1 |
| Depth | Selected projection separates two depths by less than one local binary32 spacing |
| Reflection | Centroid second difference exceeds 0.5 pixels per tick squared |
| LOD | Absolute silhouette error changes by more than one pixel |
| Ghost | Disoccluded radiance differs from the reference by more than 0.05 |
| Foot | XZ displacement from continuous plant onset exceeds 0.02 m while weight exceeds 0.9 |
| Sweep | Segment intersects a closed axis-aligned box without reported contact |
| Streaming | Wait, RAM, VRAM or nearest-rank frame p95 or p99 exceeds the profile budget |

Supply collision bounds expanded by the moving body's radius. Depth uses
finite near and far planes in metres and a nonnegative gap behind the first
surface. The near plane must be at least one micrometre. Use positive frame
times and substeps up to 10 seconds. Continuous sample magnitudes are limited
to 1e9. Golden checksums assume IEEE binary32/binary64 arithmetic with
default rounding and no floating-point contraction. The replay checksum
has no authentication role. Cryptographic policy is HASH_PQ_ONLY.

## Measured playable route

Select `--playable` in the app to replay the six connected route segments.
The route leaves the house through a doorway, follows the neighborhood and swim
hall, drives downtown, follows a bowling lane, crosses a wilderness ridge,
and takes off from the airport. The reference simulation carries position,
velocity and the streaming cache across segment boundaries at 16 ticks per
second. `zqw_playable_fixture` captures 256 ticks of a selected segment into
caller-owned storage. `zqw_run_playable_world` captures and qualifies that
segment using its default budget.

The route integrates acceleration and gravity, resolves collision against a
continuous heightfield and a doorway, pairs irradiance probes across the
doorway, compares quantized reflection samples, and tracks projected detail
changes. A moving tile cache supplies collision and visible instances.
The reference CPU, GPU, memory and streaming times come from modeled work and
tile costs. For hardware qualification, capture those counters and geometry
errors from the running world and pass the samples to `zqw_evaluate_live`.

Pass 1 through `ZQW_LIVE_MAX_SAMPLES` samples in capture order. Record positions
in metres, velocities in metres per second, times in microseconds, memory in
MiB, lighting errors in linear HDR units and detail errors in pixels. Provide
nonnegative errors and timings, and include each visible instance among the
resident instances. `zqw_live_budget_for_world` supplies per-segment limits.
The evaluator returns false and clears the report on invalid input. A valid
report gives an independent bit for each exceeded budget or missing collision
condition, with `passed` true when the mask is zero.

Percentiles use the nearest rank for CPU, GPU and the per-tick maximum of the
two. Travel sums the distances between consecutive positions. A step of at
most 1 mm counts as stationary and a single-tick trace is fully stationary.
Foot contact error contributes while grounded. Streaming stalls count ticks
above the wait limit, and missing collision tiles are summed across ticks.
The replay digest uses FNV-1a-64 over the segment, sample count, budget and
sample fields in capture order, with little-endian words and canonical zero.

From this directory run

```sh
cc -std=c23 -O2 -ffp-contract=off -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zqualworlds.c -lm -o test-qw
./test-qw
```
