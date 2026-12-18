# zsimdetail

Caller-owned, deterministic importance scoring and per-subsystem simulation
budgeting for ISO C23. The package uses 64-bit unsigned entity handles,
`zcell_vec3` coordinates, `zcontract_err` statuses, and `zss_governor`
pressure plans.

## Use

Allocate a `zsd_record` array and an equally large `zsd_assignment` array. The
default suggested entity capacity is 1,024; larger caller arrays are accepted.
Initialize `zsd_allocator`, add stable nonzero entity handles, then call
`zsimdetail_step` once for each consecutive tick. A step writes only the due
prefix of the assignment array and returns its length in
`report.due_this_tick_count`.

```c
zsd_config config = zsimdetail_default_config();
zsd_allocator allocator;
zsd_record records[ZSD_DEFAULT_CAPACITY];
zsd_assignment due[ZSD_DEFAULT_CAPACITY];
zsd_report report;
```

Every frame supplies an aggregate microsecond budget and a positive budget for
each of the six subsystems. The scheduled cost, not the cost of every resident
entity, is charged to those budgets. Non-pinned entities are demoted in
deterministic savings-per-importance order until every limit is met. A pinned
entity always remains at `ZSD_HERO_60HZ`; if pins alone cannot fit, the step
returns `ZCONTRACT_OVERFLOW` without advancing state.

## Scoring and cadence

Distance contributes `1 / (1 + d / reference_distance_m)`. Visibility adds
0.30. Velocity contributes at most 0.45 through the configured reference speed;
active collision adds 0.30. Interaction, quest, and combat salience contribute
0.35, 0.50, and 0.70 respectively, with only the greatest salience value used.
The resulting score is finite and deterministic for validated inputs.

The score boundaries for hero, high, medium, and low detail are 1.15, 0.80,
0.43, and 0.16. The pressure plan adds 0.12 per distance-LOD bias level to
those boundaries and applies its NPC cadence cap. Entering a more detailed
tier requires an extra hysteresis margin; leaving it requires crossing the
opposite margin. Budget demotion remains immediate so pressure relief cannot
delay budget compliance.

| Tier | Cadence | Stride |
| --- | ---: | ---: |
| `ZSD_HERO_60HZ` | 60 Hz | 1 |
| `ZSD_HIGH_30HZ` | 30 Hz | 2 |
| `ZSD_MEDIUM_15HZ` | 15 Hz | 4 |
| `ZSD_LOW_5HZ` | 5 Hz | 12 |
| `ZSD_DORMANT_STAT` | no regular tick | 0 |

For every active tier, `phase = entity_index % stride`, and the normal schedule
is `tick_no % stride == phase`. A non-dormant entity is also due when its skip
count would reach `max_skip_ticks`. Dormant ticks reset the skip count and
retain pending time for the next due assignment.

Each due assignment receives the accumulated `double` time through the
current frame. For each registered entity, the sum of its emitted and pending
`dt_accum` equals the input time since registration, within double rounding.
Pending time carries into later ticks according to the entity's cadence.
`zsimdetail_remove` discards that entity's pending time.

## Reports and failure behavior

Reports include aggregate and per-subsystem scheduled costs, all five tier
counts, preserved heroes, due and starvation counts, shed count, and load
balance. `load_balance_ratio` is the due count divided by the sum of active
cadence fractions; it is 1.0 when there is no expected active load.

Null or aliased buffers, stale tick numbers, invalid handles or subsystems,
non-finite geometry, time or costs, negative time or costs, zero budgets, and
capacity overflow are rejected. Mutation failures leave entity state and the
next tick unchanged. On a step failure the report is unchanged; assignment
storage is scratch and its contents are unspecified.

Run the package capsule check from the repository root to verify the pressure
demonstration, acceptance suite, and pinned golden digest.
