# zsharededit

Caller-owned ISO C23 collaborative world editing for human and AI-agent
replicas. The package combines session drafts, generational handles, hybrid
logical clocks, immutable edit operations, staged world previews, deterministic
conflict reports, and compensating undo/redo. It performs no heap allocation
and has no mutable global state.

## Model and limits

A replica represents one actor with a nonzero ID in `1..ZSE_MAX_ACTORS`, an
actor kind, a permission mask, and an inclusive cell scope. One transaction is
active per replica. Entity IDs are stable across replicas; a zero spawn ID
allocates an ID from the actor's namespace. An explicit spawn ID must encode
the acting replica's ID in its high byte. IDs are never reused, so stale
references cannot select a later entity.

The supported edits are spawn, transform, 64-bit property, and delete. Spawn
also supplies the cell, initial property, and optional lock owner. Transforms
must have finite components, positive scale, and a unit quaternion. Locked
entities require the lock owner or `ZSE_PERM_LOCK_OVERRIDE`; the other edit
bits independently control spawn, transform, property, delete, and undo.
Actor identity, permissions, and cell scope in replicated operations are
cooperative-replica policy data. The transport or signature layer authenticates
actors and establishes which permissions and scope they can claim.

`zse_storage` supplies live and candidate operation, entity, and conflict
arrays, staged operations, compensation scratch, and the underlying edit
engine's arrays. Every capacity and range is checked at initialization and all
ranges must be disjoint. Output and delta buffers must not alias runtime
storage. All candidate construction happens in scratch storage; errors leave
the committed world unchanged.

## Transactions and replication

Call `zse_tx_begin`, `zse_tx_stage`, and `zse_tx_preview`, then either
`zse_tx_commit` or `zse_tx_abort`. Preview reports pending operations, the
failed operation index, active-transaction conflicts, and before/after world
digests. A staging error poisons only the active handle. Empty or failed
transactions cannot commit. Abort publishes neither operations nor clock
changes.

`zse_export_delta` accepts a zero clock for a full snapshot or a later clock
for incremental replication. A transaction is exported whole whenever any of
its operations is newer than the supplied clock. With zero output capacity, a
null buffer is valid and an empty incremental export succeeds with count zero.
`zse_apply_delta` accepts
whole transactions in any order, joins their clocks, removes exact duplicates,
rejects conflicting duplicates, and atomically publishes the reduced candidate.
Delivery is commutative, associative, and idempotent.

The canonical reducer orders operations by hybrid logical clock, transaction,
and operation index. Concurrent edits to the same transform, property, or
entity lifetime produce `ZSE_LWW_RESOLVED` or `ZSE_DELETE_VS_UPDATE` records.
Permission, scope, and lock failures produce `ZSE_CONFLICT_POLICY_REJECTED`.
The conflict array is regenerated in canonical order from the same operation
set on every replica. `ZSE_CONFLICT_NONE` is represented by a zero conflict
count rather than a stored record.

## Compensating undo and redo

`zse_undo` appends one compensation operation per operation in a committed
transaction. Undoing another actor's transaction requires both
`ZSE_PERM_UNDO` and `ZSE_PERM_LOCK_OVERRIDE`. `zse_redo` compensates a prior
compensation transaction under the same rules. Both actions require the
affected entity's cell to be in scope and require `ZSE_PERM_DELETE` when the
original edit was a spawn or delete.
Original operations are never erased or rewritten. Materialization suppresses
only actively compensated operations and replays later operations, preserving
unrelated concurrent edits. Compensation may arrive before its target; it takes
effect deterministically once the complete target is present.

Undoing a transform after a concurrent later transform reveals that later
value rather than overwriting it. Redo restores the original operation's
effect. Repeating an already effective undo returns `ZSE_NO_UNDO`; repeating an
already effective redo returns `ZSE_NO_REDO`.

The 64-bit world digest folds stable IDs, cells, properties, locks, and IEEE
binary64 transform fields in canonical materialization order. Structure padding,
clock receive state, and unused slots are excluded. The acceptance scenario in
`app/main.c` and `tests/test_zsharededit.c` pins the final digest to
`4e21a414a36a27ee`.

## Verify and run

Run the package capsule check, package registry check, and cyclomatic complexity
gate from the repository root to verify the acceptance suite and pinned digest.

The tests exercise three replicas, preview/abort isolation, opposite-order and
duplicate delivery, rejection of conflicting duplicates and cross-namespace
spawns, cell-scope and permission denials, compensation delivered before its
target, selective undo/redo, stale handles, null inputs, overlapping storage and
export buffers, non-finite transforms, and operation/entity/transaction capacity
failures.

## License

Apache-2.0. See `LICENSE`.
