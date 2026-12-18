# zplaytest — deterministic playtest tape and integer frame profiler

Strict C23. No heap or clock. The original tape and profiler use integer arithmetic. The caller owns every
buffer. An input tape records fixed frames, plays them back from a
cursor, and round-trips through a little-endian `ZPT1` blob. A scenario
applies time-windowed keyframes and bounded assertions, then writes one
JSON verdict. `zprofile_ring` keeps a fixed window of frame samples and
reports integer min, mean, p50, p95, p99, max, and a budget-exceeded
count.

```c
struct zplaytest_frame frames[64];
struct zplaytest_tape tape;
zplaytest_tape_init(&tape, frames, 64);
```

`zplaytest_digest_step` folds the previous digest, the tick, and a
caller state blob with FNV-1a 64. Two replays of the same tape and the
same state updates produce the same chain. Deserialize rejects a bad
magic, a bad version, a count that does not match the byte length, and
a count past the caller capacity.

Assertions are `ZPLAYTEST_ASSERT_EQ`, `GE`, `LE`, `RANGE`, and
`CHANGED`. `zplaytest_report_json` emits `passed`, `fail_tick`,
`fail_metric`, `checks_run`, and `checks_failed`.

Percentiles use nearest-rank: rank = ceil(pct * n / 100), then the
sample at rank-1 after an ascending sort of the live window. An empty
ring fails closed.

## Tests

`tests/test_zplaytest.c` covers a serialize/replay digest match, corrupt
and truncated tapes, a 60-tick score loop with a passing verdict and a
failing verdict that names the tick and metric, and profiler windows
including wrap past capacity. Build with
`-fsanitize=address,undefined -Werror -pedantic`.

`zplaytest selftest` records three frames, checks the replay digest, and
prints `ok`.

## License

Apache-2.0. See `LICENSE`.

## Continuous qualification

Build all `src/*.c` with `-std=c23 -Iinclude`, either `tests/test_zplaytest.c`
or `app/main.c`, and the standard math library (`-lm`). Run the app with
`selftest`. The test and app use only local fixtures.

1. Pass the pre-step position, ordered actions and a trace with room for
   `max_ticks` samples to `zpt_run_scenario`. Each callback advances one
   fixed tick and fills the sample. Supply positive mass in kg, nonnegative
   gravity magnitude in m/s², position in m and velocity in m/s. Energy in
   joules is mass times (half squared speed plus gravity times height).
   Height zero is the potential energy reference.
2. Moves end on entering the closed target sphere. The stuck counter resets
   on a new closest approach or a new action. Holds last exactly `ticks`
   callbacks. Zone and score checks evaluate one post-step sample each.
   Failure ticks start at zero, including the last allowed tick on timeout.
   A failed callback returns INVALID and contributes no sample. The run
   includes a failing physics sample in its count but excludes it from the
   digest. Success sets `fail_tick` to UINT32_MAX.
3. Run `zpt_budget` on the successful trace with separate float scratch.
   Copy a named preset and set RAM and VRAM ceilings in bytes for the
   target device. Presets leave memory unrestricted, cap all three ranks
   at the frame period, and allow no frames over twice that period.
   The return mask combines all exceeded ceilings. Equality passes.
4. Save the successful trace, count, measured p99 and run digest together
   as a `zpt_revision`. Compare equal-length runs with `zpt_compare`.
   It uses the supplied summaries and tests Euclidean error at every tick.
   A zero baseline p99 permits no increase. With exact digest enabled,
   even a within-tolerance state change can fail the comparison.

The replay checksum folds little-endian tick, binary32 position, velocity,
mass, gravity and signed score bits into the previous chain. Timing and
memory vary independently. This is a non-cryptographic replay check.
HASH_PQ_ONLY applies to cryptographic verification. This package introduces
no signatures, keys or cryptographic dependencies.
