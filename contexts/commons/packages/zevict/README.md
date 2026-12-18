# zevict: bounded adaptive asset cache eviction

zevict is an eviction policy engine for an asset cache the caller already
owns. It tracks ids, payload sizes, priority tiers and pin counts; it never
holds payload and never allocates. The caller provides a slot array and a
byte budget, then reports admissions, lookups and pins. The engine decides
who stays, who leaves and in what order, under one hard rule: a successful
`zevict_admit` always leaves `resident_bytes <= byte_budget`.

## Policy

Four lists share the slot array:

| list | holds | role |
|------|-------|------|
| T1 | resident, used once | recency |
| T2 | resident, used twice or more | frequency |
| B1 | ids evicted from T1 | ghost history |
| B2 | ids evicted from T2 | ghost history |

`target` (starting at half the budget) is how many bytes T1 may hold before
it starts supplying victims; T2 gets the rest. On a miss each resident list
offers its least-recently-used unpinned entry and the lower tier loses;
with equal tiers T1 supplies the victim once it exceeds `target`, otherwise
T2 does. A lookup promotes a T1 entry to T2. An id re-admitted from B1 goes
straight to T2 and raises `target` by one step; one from B2 lowers it. One
step is `byte_budget / slot_count` bytes times the ratio of the longer
ghost list to the shorter, so a dominant history moves `target` further.

The result is scan resistance. A stream of one-shot items churns through
T1 and leaves a repeatedly used T2 set in place, while a working set of
once-seen items larger than `target` earns T1 more room through B1 hits.

## Guarantees

- **Exact accounting.** `resident_bytes` is always the sum of the resident
  entry sizes and never exceeds the budget after a successful admit.
- **Pins are absolute.** An entry with `pins > 0` is never a victim. When
  every resident entry is pinned the caller gets `ZEVICT_ALL_PINNED`.
- **Transactional.** Admission and `zevict_evict_for_bytes` plan first
  with cursors that only read, then replay the plan. `ZEVICT_ALL_PINNED`,
  `ZEVICT_CAPACITY`, `ZEVICT_DUPLICATE`, `ZEVICT_OVERSIZE` and
  `ZEVICT_INVALID` leave every field exactly as it was.
- **Minimum eviction.** `zevict_evict_for_bytes` removes the shortest
  prefix of the victim order that reaches the request and reports the
  bytes it actually freed; space already free counts toward it.
- **Bounded ghost memory.** B1 never exceeds `target` bytes and B2 never
  exceeds the rest; older ghosts are trimmed, and both caps are re-applied
  whenever `target` moves. A full table discards a ghost before touching any
  resident, and releases victims unremembered when no ghost is left.
- **Deterministic.** No global state, time or randomness. Identical
  operation sequences yield identical telemetry and the same
  `zevict_digest`, an FNV-1a-64 over the lists, totals and counters.
- **Guards.** NULL arguments, zero sizes, zero budgets, oversized items,
  duplicate ids, double unpin, aliasing output pointers and pin-count or
  budget overflow are all refused with a status and no state change.

Lookups scan the slot array, so every operation is linear in
`slot_count`. Size the table for residents plus remembered ids.

## API

```c
#include "zevict/zevict.h"

zevict_slot slots[64];
zevict c;
zevict_init(&c, slots, 64, 1u << 20);

zevict_status st = zevict_touch(&c, id);
if (st != ZEVICT_HIT_T1 && st != ZEVICT_HIT_T2) { /* not resident */
    load(id);
    st = zevict_admit(&c, id, size, tier);      /* may evict */
}
zevict_pin(&c, id);                            /* never evicted now */
/* ... */
zevict_unpin(&c, id);

uint64_t freed;
zevict_evict_for_bytes(&c, 4096, &freed);      /* at least 4096 free */

zevict_check(&c);                              /* recompute invariants */
uint64_t d = zevict_digest(&c);
```

`zevict_status` names every outcome (`ok`, `hit_t1`, `hit_t2`,
`ghost_b1`, `ghost_b2`, `miss`, `duplicate`, `oversize`, `invalid`,
`not_pinned`, `overflow`, `all_pinned`, `capacity`);
`zevict_status_name` spells it. `zevict_telemetry` copies the counters:
hits per list, misses, ghost hits, admissions per list, evictions per list
and their bytes, target shifts in each direction, ghosts dropped, pins
and unpins.

## Command line

`app/main.c` replays a script, one command per input line, and prints
every outcome followed by a final digest and invariant check.

```
$ printf 'admit 1 100 2\nadmit 2 100 1\ntouch 1\npin 2\nadmit 3 900\nunpin 2\n' | zevict 200 8
admit -> ok
admit -> ok
touch -> hit_t1
pin -> ok
admit -> oversize
unpin -> ok
digest -> bed5b19ce268a90f
check -> ok
```

`stats` prints the counters; `evict BYTES` prints the status and the bytes
freed. Unknown lines print the usage line.

## Build and test

```sh
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -o zevict

cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
   src/*.c tests/test_zevict.c -o test_zevict
./test_zevict
```

The suite covers scan resistance against a recency-only reference with the
same budget (16 of 16 hot hits versus 8 of 16), minimum eviction and the
free-space rule, pins blocking eviction with byte-for-byte unchanged state,
ghost-list adaptation in both directions, tier ordering, slot pressure,
the full set of guards, and a scripted run pinned to a known digest.

## License

Apache-2.0 (see LICENSE).
