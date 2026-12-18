# zworldcrdt

An allocation-free C23 chunk map for persistent worlds. A key identifies a
building, prop, terrain cell or claim. Its unsigned 64-bit value can hold a
packed transform, content reference or counter base. Callers own storage,
serialize access, supply wall time in milliseconds and handle transport and
durability. Include `zworldcrdt/zworldcrdt.h`.

## Editing a chunk

Initialize one state per chunk with a unique nonzero peer ID and a future
drift limit. Persist the clock across restarts and keep each writer exclusive.
The clock retains the greatest observed stamp. A tick or successful local edit
advances strictly past it, including after a receive or small wall-clock
rollback. Comparison orders physical time, logical count and peer ID.
Excessive future skew rejects incoming records or blocks local writes until
time catches up. Old offline records remain admissible within the epoch.
Logical exhaustion requires a later physical millisecond.

Each put or delete starts a generation. The greatest reset stamp wins.
Equal-stamp conflicts favor deletion, then the greater base value. A delete
retains a tombstone visible through find. A new put resets counters.
For additive use, first replicate one common put. Peers 1 through 8 can
then add positive amounts independently. Each contributes a cumulative
component. Total checks overflow separately from component updates.
An increment never revives an older generation.

For one generation the join takes component maxima and the maximum latest
stamp. Across generations it selects the greater generation. Both operations
are associative, commutative and idempotent, and the map joins pointwise.
These laws concern replicated records within a common epoch. Local clocks,
queue order, admission failures and transport acknowledgments are separate.

## Journal and reconnect

The map holds 256 keys including tombstones. The 128-entry pending journal
stores changed keys in first-change order and coalesces replacements.
Drain copies current records and transfers delivery responsibility to the
caller. Retain each batch until acknowledged. On backpressure drain and
retry the rejected edit. At map capacity compact safely or partition the
chunk. Failed mutations leave state unchanged.

For peers sharing a closed prefix, call `zcrdt_diff_since` on both sides
with that prefix and space for 256 deltas each. Merge each result into the
opposite side. The scan emits one record per key with a latest stamp strictly
above the prefix, even after drain. A maximum received timestamp can skip
out-of-order events. Advance the prefix only after all writers have delivered
and closed it. With no shared prefix in the same epoch, exchange all retained
records using a zero stamp.

## Checkpoints

Drain first. Compact through an inclusive, globally acknowledged stamp only
after all writers have advanced beyond it or been retired. The application
must coordinate this barrier. Compaction drops covered tombstones, retains
active records and rejects replay through the horizon.

For late joiners or peers behind the horizon, transmit the horizon, count,
sorted records and digest together. Restore replaces local content after
validation, including for an empty checkpoint. Reconcile local edits first.
Restore uses one temporary state on the stack. Preserve the previous local
clock separately on durable restart to prevent timestamp reuse. Encode fields
explicitly across machines, never raw structure bytes.

The digest uses 64-bit FNV-1a over little-endian 64-bit words. Feed the
horizon triple, record count, then each ascending key, base value, deletion
flag (0 or 1), reset triple, latest triple and eight components in order.
Use authenticated transport and trusted checkpoints. This checksum can
detect divergence but collisions are possible.

## Standalone test

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/zworldcrdt.c tests/test_zworldcrdt.c -lm -o test_zworldcrdt
./test_zworldcrdt
```

Build with app/main.c in place of the test file for a single-peer example.
