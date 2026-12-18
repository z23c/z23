# znpcactivity

Deterministic, context-sensitive utility selection for living-world NPCs. The
package uses only ISO C23 and caller-owned storage. Selection does not modify
NPC state, activities, or the environment.

## Drives and time

`struct zna_drives` contains eight normalized urgency values: hunger, energy,
social, fun, safety, duty, comfort, and curiosity. A high energy drive means a
high need for rest. Passive `rates` and the active activity's `drive_effect`
are per-second changes in those needs.

```c
struct zna_drives drives = {
    .values = {[ZNA_HUNGER] = 0.8, [ZNA_ENERGY] = 0.3},
    .rates = {[ZNA_HUNGER] = 0.00003, [ZNA_ENERGY] = 0.00002}
};
struct zna_drive_effect meal = {.rates = {[ZNA_HUNGER] = -0.0003}};
enum zna_err error = zna_step_drives(&drives, &meal, 1800.0);
```

Every update is transactional. The sum of passive and active rates is applied
for `dt`, then each drive is clamped exactly to `[0, 1]`. Rates and effects must
be finite and in `[-1, 1]`; `dt` must be finite and nonnegative.

## Response curves

A consideration combines a drive, a positive weight, and a `struct zna_curve`.
Curve inputs and outputs are normalized. `shift` offsets the input, `slope`
scales it, and `exponent` shapes quadratic, exponential, and inverse-polynomial
curves. Linear and logistic curves ignore `exponent`, but it must still be
finite and positive.

For `t = input - shift`, `q = max(t, 0)`, and `p = slope * q^exponent`:

- `LINEAR`: `slope * t`
- `QUADRATIC`: `p`
- `LOGISTIC`: `1 / (1 + exp(-slope * t))`
- `EXPONENTIAL`: `exp(p) - 1`
- `INVERSE`: `1 - 1 / (1 + p)`

`zna_curve_evaluate` evaluates the logistic form without avoidable overflow
and clamps every result exactly to `[0, 1]`.

## Activities and context

Each `struct zna_activity` declares its considerations, required affordance and
location flags, weather sensitivity, allowed distance interval, current
distance, duration, cooldown, remaining cooldown, and base priority. Its
emergency mode can be none, shelter, or flee. Shelter responds to the greater
of storm severity and hazard threat; flee responds to hazard threat. An
emergency becomes active when its stimulus is positive and reaches the
activity's threshold.

The context supplies available affordances and location flags, storm severity,
hazard threat, the committed activity, and its hysteresis bonus. Location flags
describe available destinations, so a context may offer both indoor and outdoor
options. Cooldown storage and its decay remain under the caller's control.

```c
struct zna_score_entry scores[3];
struct zna_choice choice;
error = zna_select(&drives, &context, activities, activity_count,
                   scores, 3, &choice);
```

For `K` considerations, the unmodified score is

`raw = base_priority * product(response_i ^ weight_i)`.

With `mod = 1 - 1/K`, geometric compensation produces

`compensated = raw + (1 - raw) * mod * raw`.

An ordinary activity starts with base utility `compensated * weather`, where
`weather = 1 - storm_severity * weather_sensitivity`. The commitment bonus
applies only to the current activity and only when its base utility is strictly
positive. An active emergency receives
`2 + stimulus + compensated`, placing it above ordinary and hysteresis-boosted
choices. Active emergencies bypass weather suppression and cooldown, but never
missing affordances, invalid locations, or distance limits.

Missing requirements, out-of-range distance, fully suppressed weather, and an
active cooldown set bits in `blocked_mask`. Blocked activities have zero final
score. If every activity is blocked or scores zero, the winner is
`ZNA_ACTIVITY_NONE`.

## Explanation and determinism

The score buffer receives the highest `min(activity_count, score_capacity)`
entries. Entries sort by descending final score, then ascending activity ID.
Each entry contains its raw score, final score, dominant drive, commitment,
or emergency reason, and block mask. The winner uses the same ordering among unblocked,
positive-score activities. No hidden random state or frame-order dependency
exists.

All public operations reject null or aliased buffers, non-finite numbers,
invalid enums, out-of-range drives, and negative durations, cooldowns, or time
steps. On error, inputs and outputs remain byte-for-byte unchanged.

`tests/test_znpcactivity.c` covers response curves, geometric compensation, a
24-hour resident needs loop, hysteresis, cooldown diversity, storm and hazard
overrides, sorted explanations, and table-driven rejection with mutation
checks. It also pins a deterministic FNV-1a 64-bit digest.

## License

Apache-2.0. See `LICENSE`.
