# zcellpatch

Persistent world-cell delta overlays for immutable, content-addressed base cells.

## Model

- Base bytes and base entity records are read-only. Every move, structural edit,
  spawn, deletion, and property override lives in a sorted per-cell overlay.
- Entity lookup uses binary search. Composition merges the sorted base and patch
  sequences without changing either input.
- HLC-stamped last-writer records merge deterministically. Compaction removes
  expired spawned-entity tombstones and anchors base-entity tombstones outside
  the expiring CRDT set. A newer write still wins over an anchored deletion.
  Peers must exchange writes through an epoch before pruning spawned tombstones,
  since an absent key in a newer checkpoint suppresses an older peer's live
  spawn at or below that horizon. Live records carried by the newer checkpoint
  and edits to base entities still participate in the merge.
  After compaction, `zcp_resolve` returns `ZCP_ERR_ENTITY` with
  `present == false` for a pruned spawn and `ZCP_OK` with
  `present == false` for an anchored base deletion.
- Edits and merges can return recook and lighting work for changed entities.
  Pass a null effects pointer when the caller does not need those outputs.
- A fixed little-endian wire encoding stores coordinates, base hash, schema,
  epoch, sorted records, a semantic digest, and a SHA3-256 integrity digest.
  Floating-point values are copied as their exact 64-bit representations.

## Residency and persistence

Open an overlay only for a loaded `zcell` record. Successful edits mark the cell
dirty, so the residency layer refuses eviction. `zcp_flush` writes the inactive
payload bank before publishing its `zpersistence` descriptor and then marks the
cell clean. `zcp_evict` performs the clean eviction transitions and clears only
runtime state. `zcp_reload` restores a fresh runtime and rejects mismatched base
revisions.

Each descriptor binds one payload bank, its exact length, and its digest. Reload
falls back to the older descriptor if the newest payload is damaged. The next
save replaces the damaged bank and keeps the verified fallback. Schema 1
descriptors migrate to the current schema with `zpers_migrator`; the overlay
wire version remains explicit.

All arrays, overlays, graph storage, cells, and persistence banks are supplied by
the caller. Merge and compaction require disjoint caller-provided patch scratch
storage. No operation starts threads or performs file I/O.

## Acceptance

From the repository root:

```sh
./build/bin/z23-capsule check zcellpatch --root=.
./build/bin/z23-lint check-zcode-package-registry
```

`app/main.c` runs the persistent house, furnishing, doorway, crate, deletion,
restart, invalidation, and conflicting-peer scenario and prints a digest that
includes the SHA3-256 of the encoded payload. The
test executable additionally covers malformed input, capacity limits, schema
migration, bank fallback, and epoch compaction.
