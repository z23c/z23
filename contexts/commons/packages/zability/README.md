# zability

Gameplay abilities and NPC perception in ISO C23 under Apache-2.0.
Build from this directory with a C23 compiler and the standard math library.

```sh
cc -std=c23 -Iinclude src/zability.c tests/test_zability.c -lm -o test_zability
./test_zability
cc -std=c23 -Iinclude src/zability.c app/main.c -lm -o demo
./demo
```

The test hashes observed values as little-endian 64-bit integers with FNV-1a.
The demo tracks a target by sound and sight, then casts when a stun expires.

## Actor lifecycle

Zero-initialize caller-owned actors and memories. Use distinct input and output
storage and nondecreasing millisecond timestamps. Supply finite numeric inputs
with absolute value at most 1,000,000. Modifier accumulation requires
`DBL_MAX_10_EXP >= 105`. Failed queries clear numeric outputs except for
the optional activation denial reason. Failed mutations preserve state.

- Define attributes and grant abilities with IDs 1 through 16. Set innate
  tags in `base_tags`. Use cost attribute zero only for a zero cost.
- Apply up to 16 concurrent effects. Duration zero means permanent. At the
  expiry instant, queries ignore the effect and its slot becomes reusable.
  Tick clears expired slots. Use an additive zero for a tag-only effect.
- Evaluation sums additions before multiplying by all factors. The highest
  priority override replaces that result, with the lowest slot winning ties.
  The final value is clamped to the attribute bounds.
- Activation checks all required tags and rejects any blocking tag. Costs
  debit the base value down to its minimum. Temporary bonuses cannot fund
  spending. Cooldown starts on activation. Cancel clears the active state
  without refunding costs or resetting cooldown. Reactivation requires both
  cancellation and cooldown expiry. Timer overflow rejects the operation.

## Perception

Vision requires an unobstructed target within range and the half-angle cosine
threshold. The forward vector must be nonzero. Confidence is
`1 / (1 + distance / sight_range)`. Sound reaches
`loudness * hearing_range` with confidence `min(1, loudness / (1 + distance))`.

Record a nonzero target ID and confidence in (0, 1]. New observations replace
the same target or evict the oldest of 16 entries, breaking ties by slot.
Selection skips future records and ages beyond the inclusive maximum. It ranks
by `confidence * (max_age - age + 1) / (max_age + 1)`, favoring smaller IDs
on ties. A zero maximum age selects only observations from this millisecond.
