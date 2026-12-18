# zcosim

Multi-rate co-simulation coordinator for independent model clocks, a causal
dependency graph, discrete events, zero-crossing localization, and
checkpoint/rollback. ISO C23. All storage belongs to the caller. The library
does not allocate. Link with `-lm`.

## Clocks

Each node has its own positive period `dt_s`. `zcs_advance_to` moves the
barrier to `target_t_s` and steps a node when `t0 + k * dt` lands on or before
the barrier. A 10 kHz controller, a 1 kHz electrical model, and a 100 Hz
mechanical model keep those three periods. Step times are `t0 + k * dt` from
the node's origin. Rates that land within `1e-12 * max(1, |t|)` share one
barrier, and direct-feedthrough order still runs upstream first.

Direct-feedthrough edges run in topological order inside a shared timestamp.
A delayed edge (`direct_feedthrough == false`) reads the source output from
before that wave, so a feedback loop with at least one delayed edge is a
legal state loop. A cycle made only of direct edges is an algebraic loop:
`zcs_add_edge` rejects it and leaves the graph unchanged.

## Events and roots

`zcs_schedule_event` inserts into a queue ordered by `(time_s, seq_id)`.
`seq_id` increases in schedule order, which is the tie-break. Events whose
time is before the current barrier are rejected.

`zcs_locate_zero_crossing` refines a sign-changing bracket with the Illinois
regula falsi method and falls back to bisection when the secant step leaves
the bracket or stops shrinking it. The search stops at `time_tol_s` or
`max_iter`. Failure returns false and writes 0 to `*out_t`.

## Coupling, checkpoints

On each direct edge the coordinator tracks the source output range between
consumer samples. `max_coupling_err` is the largest range seen, an upper bound
on zero-order-hold deviation. `zcs_checkpoint` copies the simulator and each
node's state and output into a caller buffer. `zcs_rollback` writes that image
back through the same state and output pointers.

False means the call did nothing to its outputs (a stats block is zeroed, a
new node index is 0, a located root is 0). Capacities are `ZCS_NODE_CAP`,
`ZCS_EDGE_CAP`, and `ZCS_EVENT_CAP`.

## Run locally

From this directory:

```sh
cc -std=c23 -O2 -Iinclude src/zcosim.c tests/test_zcosim.c -lm -o test_zcosim
./test_zcosim
cc -std=c23 -O2 -Iinclude src/zcosim.c app/main.c -lm -o demo
./demo
```

The demo advances the three-rate plant for 0.05 s (500, 50, and 5 steps),
locates the root of `cos(2t)`, and fires four events. It prints an FNV-1a-64
digest of the node clocks, states, outputs, coupling error, and fired-event
count.
