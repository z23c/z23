# zplaybench

Deterministic scripted playtest qualification with caller-owned storage. The
runtime records CPU and GPU duration, video and main memory residency,
streaming stalls, physics substeps, and a chained simulation-state digest for
every tick. Frame duration is the greater of CPU and GPU duration.

A profile supplies a name and an integer microsecond frame budget.
`zplaybench_profile_hz` rounds the refresh period to the nearest 10
microseconds: 60 Hz gives 16670 us and 120 Hz gives 8330 us. Script durations
are finite, nonnegative values truncated to whole microseconds when recorded.

## Statistics

`zplaybench_stats` uses exact integer sorting and nearest-rank percentiles.
For `n` samples and percentile `p`, the selected rank is `ceil(p*n/100)`.
The summary contains minimum, mean, p50, p95, p99, maximum, population jitter
variance and standard deviation, and the hitch count. A hitch strictly exceeds
1.5 times the frame budget; integer comparisons also handle odd budgets.

The mean is `mean_us + mean_remainder/count`. Population variance is
`jitter_variance_us2 + jitter_variance_remainder/(count*count)`.
`jitter_stddev_us` and `jitter_stddev_milli_us` are exact truncations of its
square root to whole and thousandths of a microsecond. Statistical calculations
use integers throughout. Excessive sums or squared deviations are rejected
rather than wrapped. The scratch array is separate from the input and receives
the sorted samples.

## Running and comparing

Fill `zpb_storage` with frame capacity for every script tick and scratch
capacity for twice that many `uint64_t` values. The callback advances caller
state from the tick index and script command, then returns the post-tick state.
Telemetry does not enter the state chain, so identical scripts retain their
state digest across timing profiles.

The comparator checks the candidate against both the golden run and explicit
limits. It reports structured reasons for these conditions:

- p95 above the absolute budget or above the golden p95 by more than its tolerance;
- peak video memory above the absolute ceiling or its relative tolerance;
- any candidate streaming stall;
- hitches above the golden count plus tolerance;
- a different state digest;
- main-memory growth beyond tolerance, which produces a warning.

A verdict is `FAIL` if any failure reason exists, `WARN` if only warnings
exist, and `PASS` otherwise. Each reason carries its code, severity, observed
value, and applied limit.

`zplaybench_report_digest` hashes the canonical report fields and every frame
in little-endian order with FNV-1a-64. Comparison verdicts have a separate
deterministic digest over both report digests and all reasons. Object padding
and host byte order do not affect either digest.

Build the test with all `src/*.c` files and the package `include` directory
using an ISO C23 compiler. The app runs two identical playtests and prints its
statistics, state digest, report digest, and comparison verdict.

## Open world qualification

`zplaybench_ow_targets_1080p60` fills provisional 1080p60 targets: p95 at most
16700 us, p99 at most 25000 us, no streaming stalls, no missing collision
tiles, and a stationary fraction of at most 0.25. Speed at or below 0.25 m/s
is stationary. The opening sample counts as stationary because no displacement
has been observed yet. The world square is 16000 m on a side, so a run can
cover a 16 km by 16 km map. Travel must reach at least 1000 m. Main memory and
video memory ceilings are 16 GiB and 8 GiB. The simulation step must stay
between 1/120 s and 1/20 s. Positions outside the square fail the travel gate.

Uncapped CPU time and GPU time are summarized apart from paced presentation
time. Uncapped frame time is the greater of those two. When
`require_uncapped_distinct` is set, an uncapped p95 or p99 over the same
budget fails even if the paced series stays inside it. A constant paced frame
near 16.6 ms therefore cannot hide an uncapped overrun, and a run that sits
still for most of its samples fails the stationary gate.

`zplaybench_ow_qualify` reads caller-owned samples and a scratch array of at
least twice as many `uint64_t` values. It rejects a null argument, an empty
series, a non-finite or negative duration or timestep, a broken instance order
(`visible` above `resident`, or `resident` above `authored`), and a scratch
array that is too small. Counts of 100000, 1000000, and 10000000 authored
instances are in range when that order holds. On rejection the report is
cleared when it does not alias the inputs.

A successful report carries four `zpb_stats` summaries, total travel, the
stationary count and fraction, peak memory, stall and missing-collision
totals, peak authored, resident, and visible counts, the horizontal span, a
failure bitmask, `passed` when the mask is zero, and an FNV-1a-64 digest. The
digest covers every sample and the canonical report fields. Lengths inside the
digest are whole micrometres. Replaying the same samples repeats the digest.
Changing one sample changes it.

Licensed under Apache-2.0.
