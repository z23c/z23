# zedit

Transactional live world inspection and editing for agents and players, in
C23 with caller-owned storage and no heap. From this directory:
`cc -std=c23 -Iinclude -Isrc src/*.c app/main.c -o demo`.

## Model

A world is a bounded, id-ordered array of entities: parent, tags, material,
position, rotation quaternion, scale and a 32-byte asset hash. A handle is
`(id, generation)`; generations never repeat, so a handle to a deleted
entity stays stale even after its id is reused.

Queries by tag, radius and parent fill a caller-sized table and report the
total number of matches.

## Editing

Stage ops into a transaction, preview the net diff, then commit. The batch
is built on a private copy of the world, so a failed op leaves the live
world untouched and `bad_op` names it. A failed stage poisons the
transaction until `zedit_tx_init` runs again; a truncated batch never
commits. Deleting an entity with children is refused: move or delete them
first, in the same batch if you like. A parent is named by id alone.

Commit, undo and redo are refused while a frame is open
(`zedit_frame_begin`), which lets readers hold a stable view until a safe
boundary.

## History

Each commit stores before and after images of the changed entities. Up to
64 transactions are retained; the oldest leave when slots or delta storage
run out. A new commit discards the redo branch. `zedit_checkpoint` and
`zedit_rollback` return to an earlier state on the current branch.

A history is bound to the world passed to `zedit_history_init`. Commit, undo,
redo and rollback are refused with `ZEDIT_ERR_SYNC` for any other world (a
copy included), or if the bound world's capacity, revision or digest changed
outside this history.

`zedit_digest` is FNV-1a-64 over entity fields. It detects differences; it
authenticates nothing.

This package replaces the earlier scoped property store (`zed_*`).

Licensed under Apache-2.0.
