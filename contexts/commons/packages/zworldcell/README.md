# zworldcell

Fixed-capacity three-dimensional world-cell streaming with predictive
prefetch, separate RAM and VRAM accounting, persistence sequencing, and a
canonical residency digest. The application supplies the manager and cell
array; the library performs no dynamic allocation.

## Lifecycle

A request reserves both memory amounts and enters `PREFETCHING`. The loading
calls advance through `LOADING` to `RESIDENT`. Call `zwc_abort_load` in either
`PREFETCHING` or `LOADING` to release the slot and both reservations.
Activation enters `ACTIVE`. Deactivation passes through `DEACTIVATING` and
returns to `RESIDENT`.
Eviction enters `EVICTING`, and its completion releases both amounts and
returns the slot to `UNLOADED`.

Active and pinned cells are excluded from eviction. Among residents that
contribute to a remaining deficit, selection uses oldest `last_used`, then
greatest squared distance from the player cell, then coordinate order.
`finish_load`, `touch` and `activate` advance the use clock. Distance
arithmetic saturates at the unsigned 64-bit limit.

A dirty eviction receives a flush sequence number. `next_flush` returns the
oldest pending entry. After persisting that cell, call `finish_flush`; this
clears the dirty state and completes eviction. `finish_eviction` reports
`FLUSH_PENDING` while persistence is outstanding. Clean entries can complete
directly. Memory remains accounted throughout the flush and eviction states.
After a failed write, retry the pending flush or call `zwc_abort_flush` to
restore a dirty resident with its memory still accounted. A later eviction
queues a new flush behind other pending writes.

`make_room` checks both budgets, including pending evictions, and flush
sequence capacity before starting any new evictions. Failure leaves the
manager unchanged. A later request can proceed after the selected entries
complete. Both budgets include concurrent loading and prefetch reservations.

## Prefetch order

`set_player` records a position, velocity, and containing cell.
`prefetch_order` writes candidate indices with forward-cone entries first.
The cone has a 60-degree half-angle around the velocity. Remaining keys are
squared distance from `position + velocity * lookahead`, squared distance
from the current position, coordinate order, and original candidate index.
Zero velocity produces distance ordering without a cone preference.

Coordinates use the containing cell of each supplied position. Cell centers
provide prefetch ranking points. Vector components and timing values are
finite with magnitude at most `ZWC_REAL_LIMIT`; position conversion also
requires signed 32-bit cell coordinates.

## Digest and errors

The residency digest mixes coordinate, state, both memory sizes, dirty,
pinned, and flush-pending fields in coordinate order. Slot placement,
capacity, use-clock values, and flush sequence numbers do not affect it.
Identical logical residency therefore produces identical 64-bit output.

Calls report invalid pointers, overlapping input/output storage, bad state
transitions, insufficient table capacity, insufficient budget, absent flush
entries, non-finite values, and arithmetic overflow through `zwc_status`.
Output storage disjoint from the manager and cell array is required.

Build from `contexts/commons/packages`:

```sh
cc -std=c23 -Wall -Wextra -Werror -Izworldcell/include \
  zworldcell/src/*.c zworldcell/tests/test_zworldcell.c \
  -o test_zworldcell && ./test_zworldcell
```

Replace the test source with `zworldcell/app/main.c` for a 128-cell traversal.
