# zcombat

A standalone ISO C23 combat and tournament library under Apache-2.0.
Compile with the system C library and caller-owned arrays.

```sh
cc -std=c23 -Iinclude src/zcombat.c tests/test_zcombat.c -lm -o test_zcombat
./test_zcombat
cc -std=c23 -Iinclude src/zcombat.c app/main.c -lm -o demo
./demo
```

## Simulating a tick

1. Attach an array of effects to each actor. Zero ticks mark inactive slots.
   Cast before ticking. A living caster needs enough resource, a ready ability
   and a living target. Rejection preserves state including the random seed.
2. Each accepted cast advances the caller's 32-bit seed by
   `1664525 * seed + 1013904223` modulo 2^32. Scale to [0,10000) by taking
   the high word of its product with 10000. A roll below the crit threshold
   doubles power including all active flat buffs. Power saturates at UINT32_MAX.
3. Damage removes at most the target's HP. Physical, fire and ice use armor,
   fire resistance and ice resistance respectively. Round
   `power * 100 / (100 + defense)` down. True damage uses zero defense.
4. Call `zcombat_tick` once per actor to apply each active damage effect
   in slot order and decrement all active durations. Call `zcombat_cooldown`
   once per ability to count down one tick.

For projectile delivery, call `zcombat_travel` once per tick against one
sphere and apply damage on HIT. Position, velocity and center components
must be within ±10000 and radius within 0–10000. These bounds keep the
squared projection products within signed 64 bits. A step stores its full
endpoint. The entire segment including both ends counts, even on the last
tick. A hit, exhausted lifetime or endpoint outside the box consumes the shot.

## Running a tournament

Award points with `zcombat_score` (overflow is rejected). Sort in place
by descending points, descending rating and ascending ID. Elo uses the
base-10 logistic curve with divisor 400, linearly interpolated in basis
points every 50 rating points up to a gap of 800. Pass 0, 1 or 2 for
loss, draw or win. Round the transfer to nearest with ties away from zero.
Both ratings stay unchanged if either would overflow.

Seed unique nonzero team IDs in rank order into separate slot storage
sized to the next power of two. Reflected seeding gives top seeds the byes.
Supply one winner per adjacent pair in a separate array, including the
sole entrant for a bye. A bad result rejects the whole round. Each accepted
round halves the active prefix until slot zero holds the champion.
