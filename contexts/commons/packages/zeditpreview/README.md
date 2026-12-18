# zeditpreview

Caller-owned ISO C23 reversible edit previews over `zworldedit` and `zscene`.
Staged operations affect only preview storage. The live world, scene, journal,
and scene bindings remain unchanged until a successful commit.

## Model

A session uses one `zep_slot` per world slot and one `zwe_op` per staged step.
It supports `ZWE_CREATE`, `ZWE_SET_TRANSFORM`, `ZWE_BIND_ASSET`,
`ZWE_SET_TAGS`, and `ZWE_DELETE`. `zep_undo_step` removes the latest step and
replays the remaining steps from the open-time baseline.

`ZEP_VIEW_BASELINE` reads the open-time world. `ZEP_VIEW_PREVIEW` reads the
effective overlay, including created entities and excluding deleted entities.
`zep_get`, `zep_next`, and `zep_digest` serve both views. `zep_diff` reports net
entity counts, translation bounds of every affected before/after position, and
the canonical effective-world digest. `zep_diff_next` also reports exact
property masks and before/after entity states.

Every live world slot has a scene binding in the caller-owned `scene_nodes`
array. The scene has one caller-supplied `scene_root`, which is its sole root;
all world roots bind beneath it, and nested world parents bind to their
corresponding scene nodes. Asset hashes and tag masks are mirrored as the
`zwe.asset` and `zwe.tags` string properties.

## Commit and discard

`zep_discard` clears preview-owned state without writing either live store.
`zep_commit` first rejects base-world or scene drift with `ZCONTRACT_DENIED`.
The base epoch includes live entities and journal state, so an external edit
followed by undo is still drift. Reopen to rebase explicitly.

Commit replays every step into one `zwe_world` transaction and verifies its
net counts and digest against the preview. Scene edits are applied only after
all validation succeeds. The caller supplies a disjoint `scene_backup` large
enough for `scene.storage_bytes`; any commit error restores the exact
open-time scene and aborts world staging. Success publishes scene bindings and
one world undo step. Nonstructural scene edits form one `zscene_undo` group.
Structural scene edits follow the scene library's history-clearing contract.

Null inputs, overlapping buffers, stale handles, unsupported operations,
non-finite or unrepresentable transforms, active transactions, and exhausted
capacities fail closed. No package routine uses dynamic allocation or global
mutable state.

## Verification

Run the package capsule check, package registry check, and cyclomatic complexity
gate from the repository root to verify the acceptance suite and pinned digest.

The demo and tests populate a six-entity street block and cover dual views,
preview undo, zero-trace discard, exact diff and commit, grouped undo,
structural edits, stale-base rejection, and invalid-input handling. The golden
effective-world digest is `1521652c675e7ac4`.

## License

Apache-2.0. See `LICENSE`.
