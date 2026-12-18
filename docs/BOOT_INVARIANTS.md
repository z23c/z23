# Boot Invariants

`engine/composition/src/boot.c` is the sequential, ordering-sensitive entry point
that initializes every long-lived global the node depends on.

This file is the source of truth for the boot ordering and what
each stage guarantees. The state machine that enforces the
ordering lives in `platform/modules/util/include/util/boot_phase.h` (`enum boot_stage`)
and `platform/modules/util/src/boot_phase.c` (`boot_stage_advance_to()`).

Cross-references: `CLAUDE.md` (top-level architecture),
`DEFENSIVE_CODING.md` (rules that boot steps must follow),
`LEGACY_LIFECYCLE.md` (legacy import / drift detection — the
cold-start path is now the `--importblockindex` + a normal boot
two-step).

---

## Boot stages

Stages are strictly **monotonic**. The advance API enforces:

- Equal-to-current: idempotent no-op.
- Successor stage: normal forward step. Logged to stderr.
- Forward skip (jump): logged as `WARN forward-jump` — gap to fill.
- Backward move: `abort()` with diagnostic. Never recoverable.
- `SHUTDOWN_REQUESTED` is reachable from any forward stage (operator
  may halt mid-boot).

| Stage | What it guarantees |
|------|--------------------|
| `INIT` | Process is up. Signal handlers installed. Event log open. Nothing else is set up. |
| `DATADIR_LOCKED` | Chain params selected (main/test/regtest). Datadir exists and is owned by this process (lockfile held). Unclean-shutdown marker checked. |
| `CRYPTO_READY` | ECC initialized. SHA-256 + field-arithmetic self-tests passed. `main_state_init` complete. `g_state.chain_active` initialized. Activation controller registered. |
| `DB_OPEN` | `node.db` opened. Schema migrations applied. DB worker thread started (or fallback to direct SQLite). |
| `WALLET_LOADED` | `wallet_keys` read (STATE C invariant). Canary self-test OK. STATE D/E/F abort paths not triggered. |
| `BLOCK_INDEX_LOADED` | Index data loaded through the selected cache/ladder or legacy-import path. |
| `CHAIN_TIP_RESOLVED` | Reducer activated and the selected tip reconciled with kernel state; see [storage authority](#coins-vs-block-index-ordering). |
| `NETWORK_READY` | Connman initialized. Peer manager ready. Listeners not yet bound. |
| `SERVICES_RUNNING` | Background services started: disk_monitor, ibd_throttle, db_maintenance, wallet_backup, sync_watchdog. |
| `READY` | HTTPS + RPC + (optional) Tor onion listening. The node accepts external requests. |
| `SHUTDOWN_REQUESTED` | `app_shutdown` entered. New requests refused. |
| `SHUTDOWN_COMPLETE` | Clean shutdown marker written. Datadir lock released. All services stopped. Safe to exit. |

---

## Currently wired

All twelve boundaries are wired. The five middle boundaries (WALLET_LOADED …
SERVICES_RUNNING) are advanced through the **SYSINIT** declarative table
(`util/sysinit.h`, `engine/composition/src/boot.c:k_boot_sysinit_records[]`): each is a
`struct sysinit_record` whose init runs at its true boundary, and
`sysinit_run_stage(stage, ctx)` advances the state machine only if the records
succeed (fail-closed — a failed boundary returns a typed `zcl_result` and boot
exits, instead of a silent forward-jump WARN). The deterministic
(stage, order, name) run order is pinned by
`tools/lint/lintc/gate_tree_walk.c` against a golden file.

- `BOOT_STAGE_DATADIR_LOCKED` — `boot_step_select_chain_and_datadir` (direct)
- `BOOT_STAGE_CRYPTO_READY` — `boot_step_init_crypto_and_state` (direct)
- `BOOT_STAGE_DB_OPEN` — `app_init` after `node_db_sync_init` succeeds (direct)
- `BOOT_STAGE_WALLET_LOADED` — SYSINIT `wallet_loaded`, after the wallet
  load/create block (STATE C/D/E/F resolved)
- `BOOT_STAGE_BLOCK_INDEX_LOADED` — SYSINIT `block_index_loaded`, after the
  block-index loaders + repair + the sidecar integrity gate
- `BOOT_STAGE_CHAIN_TIP_RESOLVED` — SYSINIT `chain_tip_resolved`, whose init
  runs `boot_step_finalize_chain_state` (after coins/block-index reconcile)
- `BOOT_STAGE_NETWORK_READY` — SYSINIT `network_ready`, in `app_init_services`
  after `connman_init` + `connman_load_addrman`, before listeners bind
- `BOOT_STAGE_SERVICES_RUNNING` — SYSINIT `services_running`, whose init runs
  `boot_step_start_maintenance_services`, before READY is advertised
- `BOOT_STAGE_READY` — end of `app_init` on `svc_ok` (direct)
- `BOOT_STAGE_SHUTDOWN_REQUESTED` — start of `app_shutdown` (direct)
- `BOOT_STAGE_SHUTDOWN_COMPLETE` — end of `app_shutdown` (direct)

The offline `-mint-anchor` path legitimately forward-jumps
`CHAIN_TIP_RESOLVED → READY` (no network/services), which the state machine
logs as a WARN forward-jump — expected for that one-shot producer.

---

## Coins vs block-index ordering

The reducer's authoritative coins, anchors, nullifiers and stage journals
live in SQLite `consensus.db`; `progress.kv` is a projection, with a legacy
migration path. Boot loads the SQLite block-index cache and durable
ladder/sidecar data through its selected load/repair path. Legacy LevelDB
imports remain a separate supported path.

The `node.db` SQLite coins view has its own integrity and recovery checks
below. Do not infer cross-database atomicity from the old description of
`coins.db` committing before a LevelDB fsync. Advance
`BOOT_STAGE_BLOCK_INDEX_LOADED` after its index load and
`BOOT_STAGE_CHAIN_TIP_RESOLVED` after kernel/tip reconciliation.

<!-- claim: symbol-present coins_kv engine/modules/storage/src/progress_store.c # authoritative kernel storage -->

---

## Coins integrity gate and the stale-anchor self-heal

`coins_view_sqlite_open` checks the separate `node.db` coins view with
`coins_view_sqlite_check_tip_consistency`. The reducer's kernel authority
remains in `consensus.db`.

When kernel `coins_kv` authority is proven, the checker bypasses the legacy
scan. An unresolved existing legacy tip hash defers to block-index loading.
For legacy rows above a resolved tip, the bounded paths are:

1. A single-block overshoot can rewind within `COINS_AUTO_REWIND_MAX_ROWS`;
   failure returns false immediately.
2. Historical coins lag can defer to block-index/anchor reconciliation.
3. A stale anchor can reconcile only against a stored height-stamped SHA3
   commitment strictly above the stale tip, with exact live UTXO hash and
   count, a resolvable anchor and no rows above the committed frontier.
   Cursors and `MAX(utxos.height)` do
   not establish an intact set or exclude a dropped spend.

An unproven stale-anchor reconciliation returns false. The normal boot caller
can attempt guarded legacy repair, then request bounded crash-only re-derivation or park degraded;
this is not an unconditional process FATAL. Existing reindex requests are
consumed before opening the view. If the consuming reindex still cannot open
it, boot parks instead of repeatedly rearming recovery.
The separate replay-pending path preserves state and returns false when the
view cannot open.

Follow [RUNBOOK.md](RUNBOOK.md) for copy-first diagnosis. These implementation
paths grant no authority to manually reindex or alter a canonical datadir.

<!-- claim: symbol-present coins_reconcile_stale_anchor engine/modules/storage/src/coins_view_sqlite.c # cryptographically bound legacy-view reconciliation -->
<!-- claim: symbol-present boot_coins_open_view_or_gate engine/composition/src/boot.c # bounded caller recovery differs from checker refusal -->

---

## Adding a new stage

Don't reorder existing stages unless you understand every other
boot path that depends on them. If you need a new boundary:

1. Add it to `enum boot_stage` in
   `platform/modules/util/include/util/boot_phase.h`. Pick a position that
   reflects when the guarantee becomes true — every prior stage must
   already hold.
2. Add its name to `k_boot_stage_names` in
   `platform/modules/util/src/boot_phase.c`.
3. Call `boot_stage_advance_to(BOOT_STAGE_<NAME>)` at the point in
   `engine/composition/src/boot.c` (or `boot_services.c`) where the guarantee is
   established.
4. Document the guarantee in the table above.

The forward-jump warning is your friend during adoption — every
unfilled boundary surfaces in node.log on every boot until it is
wired or removed.

---

## How to debug a boot misorder abort

The advance API aborts on backward moves with:

```
[boot-stage] FATAL misorder: cannot move BACKWARD <from> -> <to>. See BOOT_INVARIANTS.md.
```

Steps to investigate:

1. Look at the most recent `[boot-stage]` lines preceding the abort
   in node.log. They show the linear path.
2. Search `engine/composition/src/boot.c` (and `boot_services.c`) for calls to
   `boot_stage_advance_to(BOOT_STAGE_<from>)` and
   `boot_stage_advance_to(BOOT_STAGE_<to>)`.
3. Identify which code path reached the second call while the
   global state was still in the first stage. Usually this is a
   re-entry (function called twice) or a path that bypasses an
   intermediate stage's wiring.
4. Fix the actual ordering bug. **Do not** "fix" it by lowering the
   abort to a warning — that defeats the purpose of the invariant.
