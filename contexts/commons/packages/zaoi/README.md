# zaoi

Priority-accumulating, bandwidth-capped area-of-interest scheduler for
replicating entities to one observer in a large P2P open world.

- **Tiered update rates.** Each entity is classified as `HERO` (60 Hz,
  close or interacting), `NEAR` (15 Hz), `FAR` (2 Hz) or `HORIZON`
  (0.2 Hz, silhouette beyond the view radius). An entity is eligible to be
  sent again only after its tier's interval has elapsed.
- **Priority boosts.** The tier rate is multiplied by a view-cone alignment
  boost (up to 1.5x when facing the entity), a speed boost (up to 1.5x at
  20 units/s) and 2x for an explicit `interacting` flag. Interacting entities
  are also promoted to `HERO`.
- **Starvation-free accumulator.** Every tick, each dirty entity adds
  `rate * dt` to its priority. The highest-priority entities are packed first.
  A sent entity resets to zero. Every dirty entity therefore eventually ranks
  first under sustained demand with advancing time and a steady budget.
  If the top sendable update needs more tokens, the scheduler saves refills
  for it so smaller updates cannot consume its share indefinitely.
- **Strict byte budget.** A token bucket refills at `bytes_per_sec` up to
  `burst_bytes`. A packet never exceeds `min(max_packet_bytes, whole tokens)`,
  so a residential uplink is never saturated.
- **Deterministic.** Ties break on lower entity id, so identical inputs give
  identical packets, regardless of insertion order.
- **No allocation.** The caller owns a fixed-capacity `zaoi_scheduler` of
  512 entities and one `zaoi_packet`. Hot-path code does not call the heap.
  Not thread-safe: one scheduler per thread.
- No dependencies beyond the C23 standard library. No `libm` needed.

## API

```c
#include <zaoi/zaoi.h>

static zaoi_scheduler sched;
static zaoi_packet pkt;

zaoi_observer obs = {
    .pos = {x, y, z}, .forward = {fx, fy, fz}, .view_radius = 150.0,
    .bytes_per_sec = 16384.0, .burst_bytes = 8192.0,
};
zaoi_scheduler_init(&sched, &obs);

zaoi_entity e = {.id = 7, .pos = {...}, .velocity = {...},
                 .interacting = false, .dirty_mask = 0x3, .payload_bytes = 96};
zaoi_upsert(&sched, &e);               /* dirty bits are OR-ed in */

/* Once per network tick: */
zaoi_schedule_packet(&sched, dt, 1400, &pkt);
for (size_t i = 0; i < pkt.count; i++) {
    /* send pkt.ids[i] with component mask pkt.dirty_masks[i] */
}
/* pkt.bytes, pkt.dropped_count (deferred by budget), pkt.budget_utilization */
```

Wire cost of an entry is `ZAOI_ENTRY_HEADER_BYTES` (8: id plus mask) plus
`payload_bytes`.

## Build and test

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/zaoi.c tests/test_zaoi.c -o test_zaoi && ./test_zaoi
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/zaoi.c app/main.c -o zaoi
./zaoi simulate 500 600        # 500 entities, 600 ticks, 16 KiB/s budget
```

## Known limits

- `upsert` and `remove` are linear in the tracked count (at most 512).
- Under overload, first-send latency grows with demand. Measured with 500
  dirty entities at 8 KiB/s: the slowest entity is first sent after about
  83 s. It is still sent; it is never dropped forever.
- An entity whose wire cost exceeds the packet or burst cap is never sent.
  It is counted in `dropped_count` each tick.

## License

Apache-2.0. See LICENSE.
