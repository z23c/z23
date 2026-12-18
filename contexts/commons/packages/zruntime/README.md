# zruntime

One fixed-step frame loop for a simulation or game, in ISO C23, with all
storage owned by the caller and no heap allocation.

| Part | What it does |
| --- | --- |
| pacer | Integer-exact accumulator, frame-delta clamp, substep cap, `alpha` in `[0, 1)` |
| pipeline | Seven ordered phases; `FIXED_PHYSICS` repeats once per substep; first failure latches |
| tx | Spawn, despawn, set-transform and swap-asset batches that commit whole or not at all |
| profile | 256-frame window per phase with nearest-rank p50/p95/p99/max and budget overruns |

`zrt_runtime_frame` composes them: pace, run the phases, commit at the frame
boundary, record timings. The host supplies the clock.

Limits: one thread per runtime; entity lookup is a linear scan of the world
slots, so it suits small and medium worlds; digests are FNV-1a-64
determinism fingerprints, not cryptographic evidence.

See `app/main.c` for a complete example and `tests/test_zruntime.c` for the
behavior each part promises.
