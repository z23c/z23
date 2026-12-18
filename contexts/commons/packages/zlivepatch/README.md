# zlivepatch

Transactional live asset and world hot-replacement with caller-owned storage.

## Model

A world refers to a caller-provided array of revision slots. Each live slot
contains an asset key, immutable content pointer, byte count, deterministic
content hash, schema version, generation, pin count, and state. A handle combines
the slot index and generation, so reuse cannot revive an earlier handle.

Transactions use a separate caller-provided array of staging entries. Staging
copies a candidate descriptor and runs no callbacks. Commit performs these steps:

1. Check every schema transition and run every migration into staging buffers.
2. Recompute every final content hash and invoke every validator.
3. Plan all slot assignments and check capacity, generation, and frame counters.
4. Apply the whole set and advance the frame once.

A failure before step 4 changes no world or slot bytes. The transaction enters
the failed state and can be reset with `zlp_abort` or restarted with `zlp_begin`.
An update with no pins can reuse its current slot with a new generation. An
update with pins uses another slot and marks the earlier revision retired.

## Readers

`zlp_active` finds the current handle for a key. `zlp_pin` adds one reference to
an active handle, and `zlp_unpin` removes one. `zlp_get` resolves active handles
and retired handles that still have pins. A retired revision returns to empty
storage immediately after its final unpin. A retired handle cannot gain a new
pin, and an empty slot rejects all earlier generations.

Asset bytes remain in caller storage until every reader is gone. Callbacks treat
old content and candidate input as read-only. Migration output is distinct from
live asset bytes, engine storage, transaction storage, and all other candidate
buffers. Calls to one world are serialized by the caller, and commit occurs at
its frame boundary. Callbacks do not invoke operations on that world.

## Schema transitions

Content can change at the same schema version without a migration hook. An
existing asset advances exactly one schema version per transaction, and that
advance supplies a migration hook. The hook receives the old view, candidate
input, output storage, and a shared callback context. It returns the final byte
count. A new asset can use a hook with a null old view.

The candidate hash covers final migrated bytes rather than the hook input. The
validator receives that final view. Hash mismatches, hook failures, oversized
hook results, and validator failures all reject the entire transaction.

`zlp_digest(NULL, 0)` is the defined empty-content digest. A null pointer with a
nonzero byte count produces zero and is rejected during staging.
