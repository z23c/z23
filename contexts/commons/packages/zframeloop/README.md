# zframeloop

`zframeloop` coordinates fixed-step simulation and interpolated presentation
with caller-owned state. Stage measurements arrive through callbacks, keeping
clock and device interfaces outside the package.

## Frame model

`fixed_dt_ns` sets the simulation interval and `max_catchup_steps` bounds the
number of ticks in one call. Each tick runs `INPUT`, `PHYSICS`, `ANIMATION`,
and `WORLD_TX` in that order. `AUDIO` and `RENDER` then run once. A delta too
large for the catchup bound drops whole ticks while retaining the exact
sub-tick remainder.

Render interpolation is the rational value `alpha_num / alpha_den`. It is the
accumulator remainder divided by `fixed_dt_ns`, so `0 <= alpha_num < alpha_den`
without floating-point rounding at the upper endpoint.

`WORLD_TX` is the commit point for caller world state. Earlier stages operate
on pending state. A rejected stage leaves committed state untouched, aborts
the remaining stages, preserves earlier tick commits, and discards the
unexecuted tick backlog. The result identifies the rejected stage.

## Budgets and quality

Each callback reports CPU and GPU microseconds. The runtime keeps per-stage
call counts, latest values, cumulative values, and budget-overrun counts.
Budget zero disables the corresponding alert. Cumulative accounting saturates
at the integer limit.

Completed frames feed a bounded nearest-rank p95 window for CPU and GPU.
Sustained p95 values above their frame budgets lower the quality tier after
`down_after` evaluations. Recovery requires p95 values at or below
`recovery_permille / 1000` of each budget for `up_after` evaluations. Values
between those thresholds form the hysteresis band. A tier change clears the
window and streaks. With both frame budgets disabled, the tier stays fixed.

## Digest

The digest covers the fixed timestep, catch-up limit, initial tier, frame
deltas, stage order, tick commits, rejected stages, dropped ticks, and
interpolation remainders. Equal logical runs have equal digests even when
CPU or GPU measurements cause different quality tier changes.

Compile the library sources with `include/` on the include path. The test
program is `tests/test_zframeloop.c`, and a small usage example is in
`app/main.c`.
