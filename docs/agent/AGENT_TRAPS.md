<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# AGENT_TRAPS.md — guardrails for future coding agents

**Verify fresh before trusting any line here; this doc itself rots.** Line numbers
shift under refactors. Read 30-50 lines around any `file:line` before acting on it.
Every claim below was true at the time it was recorded; the live code is the only
authority.

This doc exists to stop a future agent from re-discovering things that are already
done, re-proposing optimizations that already ship, or "fixing" patterns that are
intentional consensus-parity decisions.

---

## (00) MANTRA — code fearlessly; immutable history is the oracle

ZClassic history is immutable. We cannot lose or rewrite canonical historic
data by breaking a local build, a throwaway datadir, a generated snapshot, or a
test fixture. Use that aggressively: make copies, replay real blocks, pin
historical fixtures, and delete/recreate derived artifacts when that is faster
than nursing them. Prefer real-chain canaries over imagined edge cases whenever
the chain already contains the answer.

The boundary is live-first surgery: do not mutate the operator's serving
datadir to test a repair. Copy it, reproduce there, prove H* climbs or the
historical fixture passes, then deploy/restart intentionally.

---

## (0) LIVE OPS TRAPS — public service vs private candidates

- **A failed embedded Tor must never hold RPC or the site.** Onion publication
  and the clearnet frontend share nothing: never make RPC, the explorer or any
  operator surface wait on a Tor start, and never let one frontend service's
  start failure cancel the services registered after it
  (`ZCL_SERVICE_INDEPENDENT`, `engine/modules/kernel/include/kernel/service_kernel.h`).
  A start that can fail transiently needs a named condition and a retry, not a
  one-shot; `tor.start_failed` (`engine/conditions/src/tor_start_failed.c`,
  `engine/composition/src/boot_tor_watch.c`) is the shape. A readiness line
  must distinguish "not up yet" from "failed and stayed failed": the legs carry
  `tor=failed(port_in_use)` / `tor=starting` / `tor=ok` beside `descriptor=no`,
  and `frontend=<service> <n>s` while a start hook runs long. The RPC front
  door is a one-shot: a bind that fails at boot is not retried, only prevented
  from taking the site with it.

- **`tools/ship.sh --targets=local` refuses an immutable release directory.**
  `ship_local_release_layout()` (`tools/scripts/ship_progress_lib.sh`)
  classifies the running node's directory ("release": under
  `$HOME/.local/lib/z23/releases/` and not writable, versus "writable")
  before anything is written, and `deploy_local()` refuses up front with one
  actionable message for the release case. For a canonical service on an
  immutable release, use the existing remote transaction on that same host
  (`ZCL_SHIP_HOSTS=localhost ./tools/ship.sh --targets=remote`), with full
  gates and a reviewed candidate satisfying `HEAD == origin/main` (ahead/behind
  0/0). It stages or revalidates the exact immutable release, backs up the
  prior standard `zzzzz-z23-ship-release.conf` for rollback during activation,
  and refuses an effective `ExecStart` mismatch, naming any later shadowing
  drop-in. Localhost alone is insufficient when a writable override exists:
  build in a clean worktree at that candidate commit whose build root is not
  the running executable's build root, preserve the exact prior process bytes
  outside every build root, then preserve and move the override aside and
  point the standard drop-in at those bytes with the complete prior argv and
  source/commit/build-origin identity as the rollback state, verifying no
  `ExecStart` or identity shadow. Otherwise ship can replace the rollback
  bytes or hash a deleted/new pathname. Activation is process qualification,
  not stable-health promotion. Direct `make deploy` into an immutable release
  remains refused.
  <!-- claim: symbol-present stage_remote tools/ship.sh # immutable release staging -->
  <!-- claim: symbol-present ship_exec_guard_check tools/scripts/ship_progress_lib.sh # effective ExecStart shadow refusal -->
  `ship_exe_of()` strips the kernel's literal `" (deleted)"` suffix before
  resolving; `ship_exe_live_of()` hands callers that read or exec the running
  bytes the `/proc/<pid>/exe` handle, which stays bound to the running inode
  after deletion. Pinned by `tools/ship.sh --selftest`
  (`make check-ship-remote-transaction`).
- **Public connected-node tables can lag or cache old peer identity.** Verify
  the live socket before trusting a crawler row — a node that switched
  services can still show the prior service string in a public peer table
  until the crawler reconnects and refreshes its cache.
- **Copied `block_index.bin` plus foreign `blocks/blk*.dat` is unsafe.** The
  block index contains source datadir file offsets. A non-empty block file with
  the same number is not enough proof that an indexed body is valid. In
  `-nolegacyimport` snapshot boots, existing block files must be untrusted
  unless the indexed block reads back and hashes to its block-index entry.
- **HODL/explorer wait regressions have a public smoke test.** Use
  `tools/scripts/public_explorer_smoke.sh`; it checks both `/api/v1/hodl` and
  `/explorer/hodl` without `jq` and fails on "refresh", "not processed",
  "retry", or "waiting" user-visible states.
- **Runtime-generation publication has one plan/commit native authority.**
  `z23-dev dev generation activate
  --input='{"idempotency_key":"<key>"}'` stages and
  preflights an immutable dev generation, then returns the exact
  `commit_input` required to activate it. The commit binds the candidate,
  source identity + ABA mutation + CAS root, resident generation, and expiry;
  the engine installs or updates the exact source-controlled dev unit before
  its first service action, verifies the exact running executable, and rolls
  back on failure. Fresh hosts do not need a contained legacy deploy command
  to install the unit first.
  All other broad paths remain contained: `dev.change.apply`, watcher modes,
  `make hotswap`, `deploy-dev*`, `agent-deploy-fast`, `agent-stage-dev`, and
  the direct deploy/hot-swap scripts all hard-refuse. Remote update/install/
  restart variables and `lane_recover --apply` also refuse before SSH, file,
  datadir, or service mutation. A source ID, environment switch, or direct
  script call does not bypass containment. Use build, simulation, read-only
  plans and verify/check watch. The two live dev runtime surfaces are that
  explicit plan/commit and the gated swappable-leaf hot-swap
  (`make hotswap-try` / `make hotswap-apply`) on the armed `zcl23-dev` lane.
- **Dev recovery is plan-only during containment.** `make agent-dev-recover`
  is read-only. `ARGS=--apply`, direct `recover-dev-lane.sh --apply`, and test
  environment variables cannot relink an existing generation or restart the
  service; only the isolated inherited-FD self-test reaches recovery machinery.
- **“Non-consensus” does not automatically mean hot-swappable.** The v2 loader
  admits only exact `engine/composition/hotswap_eligible.def` entries that export a
  stateless native-leaf manifest with the required ABI, capabilities, hashes,
  tests, probes, self-test, and no-quiescence contract. REST, diagnostics,
  services, models, storage, events, conditions, supervisors, networking,
  wallet/key/crypto state, reducers, and process ownership are
  `reload_required`. Never widen the allowlist to silence that blocker.
- **Do not interpret a contained hot-swap call as a transport failure.**
  `make hotswap` refuses before `dlopen` or resident RPC mutation. There is no
  automatic reload fallback and no successful committed generation to inspect
  during containment. This does
  NOT apply to the swappable-leaf module path: `dev.hotswap.probe`
  (verify-only, throwaway CLI process) works, and `dev.hotswap.apply`
  live-commits one allowlisted read-only leaf in the armed `zcl23-dev` node.
- **ZVCS revert is source-only.** `dev.vcs.revert` is available with
  `relink_generation=false`. Passing `true` refuses before the source revert;
  it never rebuilds, activates, or guesses a binary generation.
- **Do not infer latency SLOs from a safe/default benchmark run.**
  `make dev-loop-bench` skips hot-swap and process-reload activation cases by
  default; `ZCL_DEV_BENCH_ACTIVATE=1` opts into measuring the armed dev-lane
  activate path. Build/check timings alone cannot support hot-swap or
  reload SLO claims.
- **Module `.so`s must keep `-Wl,-Bsymbolic` — without it a "swapped" handler
  silently runs the OLD code.** ELF interposition lets the resident binary's
  definition win for intra-module calls; `-Bsymbolic` binds internal calls
  inside the module. Both module link lines in the Makefile carry it — never
  drop it from a new link path.
- **A flagless dev binary binds the DEV lane's default; the fleet's board is
  read from the release node.** A bare `build/bin/z23-dev <cmd>` stands on
  the dev lane's own datadir and port. The board is carried by the release
  node, so a command that reaches it (`dev agent receive`, `fleet board`,
  the wiki probe in `fleet goals`) aims those calls there — the live node —
  and gives the process its own binding back, unless you named a target with
  `-datadir=` or a different `-rpcport=`. Other commands keep the dev lane's
  binding. For dev-lane work pass
  `-datadir=$HOME/.zclassic-c23-dev -rpcport=18252`
  (`make hotswap-try` / `make hotswap-apply` do this for you).
  <!-- claim: symbol-present zcl_native_rpc_target_enter tools/command/native_command.c # a flagless dev process reads the board from the release node -->
- **`--importblockindex` ignores even an explicit `-datadir=`: it writes the
  DEFAULT datadir's `node.db` unless given the target as a positional.** The
  safe form for a side datadir is
  `build/bin/z23 --importblockindex <zclassicd-datadir> <side-datadir>/node.db`
  (exactly what the `-full-fold` FATAL prints). A `-datadir=<producer>
  --importblockindex $HOME/.zclassic` invocation writes into the CANONICAL
  `~/.zclassic-c23/node.db` while the live node is running.
- **Do not hand-maintain `compile_commands.json`.** Run `make agent-index`.
  It derives commands from the real `DEV_OBJS` recipes, including generated
  headers and the target-specific `-Og`/hot-bucket `-O2` split, then records
  hash/freshness metadata. clangd is optional and its absence is not an index
  generation failure.
- **Do not restore blocking `PRAGMA quick_check(1)` on unclean WAL boots.**
  On a multi-GB production `node.db` that scan is hours of `folio_wait`
  D-state and holds `Type=notify` READY / P2P 8033 hostage. SQLite already
  recovered the WAL on open. Unverified/unclean existing files defer the
  same PRAGMA to `boot_fast_restart_start_bg_quick_check`, which fail-closes
  via `EV_OPERATOR_NEEDED`. Verified-clean skip still requires the v2
  marker binding; deferral must not set `quick_check_was_skipped` or
  fast-restart will trust an unproven node.db. Pinned by
  `test_shutdown_marker` (mutated header / WAL / no-marker existing file
  defer, missing file still runs the cheap blocking check).
- **node_db's newer-schema refusal must precede every write to the datadir.**
  `node_db_schema_preflight_existing()` runs before `db_open_raw`, so
  READWRITE|CREATE and `journal_mode=WAL` are unreachable until the existing
  marker is proved readable and supported. It distinguishes absent/empty,
  supported, newer, and `SCHEMA_VERSION_UNKNOWN`; a malformed, missing,
  wrong-width, contradictory, unsupported, or unreadable marker fails closed.
  Immutable inode-bound inspection is used only for a quiet WAL with no
  wal-index; an existing WAL+SHM pair is read normally so committed
  uncheckpointed frames remain authoritative. Pinned by
  `test_db_migration_idempotent`: DELETE, clean-WAL and uncheckpointed-WAL
  refusals; malformed/missing/contradictory stores; refused open/close
  rounds; and complete node.db/WAL/SHM/journal family SHA3, size, existence and
  metadata equality. `node_db_open_abort()` leaves the struct close-harmless
  (db NULL, open false, state destroyed), including double-close. Do not
  reintroduce any write-capable open before this preflight (quick_check,
  create_schema and the schema_migrations bootstrap all write).
- **A group that passes isolated but fails in the monolithic suite is not
  always a poisoned victim; check context-dependent OUTPUT SIZE first.** A
  capture of a `make -n t-fast-exact` dry run is a few KB warm and about
  0.6 MB cold (every stale session/link/stamp recipe prints), so a small
  head-truncating buffer drops the tail evidence. Reproduce cold with
  `test_parallel_fast --jobs=1 --exact=<group> --no-cache` directly. Size the
  capture past the all-stale bound; do not touch the assertion. When
  bisecting "contamination", diff the victim's captured bytes between contexts
  before blaming another group.

---

## (1) STALE FACTS — old belief → current truth

- **getblockcount serves active_chain_height.** FALSE at HEAD. It serves `reducer_frontier_provable_tip_cached()` (H*, the provable frontier). Internal code still uses `active_chain_height` for lookahead, but only external/served RPCs use H*. → `engine/controllers/src/blockchain_controller_blocks.c:84-101` (`rpc_getblockcount`; H* served at `:99`).
- **P2P start_height advertises active_chain_height (or the sync-window tip).** FALSE. It advertises `reducer_frontier_provable_tip_cached()` (H*) — only the provable height, never the lookahead tip that can rewind under a reorg. → `core/modules/net/src/msg_version.c:433` (`push_version`; comment at `:427-432`; the value comes from `reducer_frontier_external_tip_height()`, which returns the cached H* once published).
- **getbestblockhash / getblockchaininfo serve active_chain_height and are inconsistent with getblockcount.** FALSE. All three serve H* and are internally consistent: `getblockchaininfo.blocks` returns `reducer_frontier_provable_tip_cached()` and resolves the tip hash at that same H* height. → `blockchain_controller_blocks.c:103-125` (`rpc_getbestblockhash`, H* at `:115`, resolved via `rpc_provable_hash_by_height`); `engine/controllers/src/blockchain_controller_chain.c:56-113` (`rpc_getblockchaininfo`: H* at `:85`, `active_chain_at(H*)` at `:86-87`).
- **Bare `build/bin/zclassic-cli` is always the z23 status target.** FALSE. It can follow local defaults, cookies, datadirs, or environment and answer from another RPC target. For z23 stability checks use the C-owned native agent commands first (`z23 status`, `z23 agent`, `z23 agentdiagnose`, `z23 getmirrorstatus`), or make direct RPC explicit with `build/bin/zcl-rpc getblockcount` / `build/bin/zclassic-cli -rpcport=18232 getblockcount`. A bare CLI height mismatch is an operator-interface ambiguity until the target lane is proven.
- **Heal/repair never deletes the upstream validation logs.** FALSE at HEAD. Heal deletes BOTH `script_validate_log` and `proof_validate_log` in the same transaction when repairing stale/retriable verdicts. → `engine/reducer/jobs/src/reducer_frontier_replay_tx.c:414-417` (`reducer_frontier_replay_delete_log_range` for both logs inside `reducer_frontier_replay_stale_script_tx`, gated by `reducer_frontier_replay_dry_run_stale_script`; the code moved out of `stage_repair_reducer_frontier_coin.c`). The "heal never clears upstream logs" framing is explicitly marked stale in `docs/work/self-verified-tip-plan.md`.
- **The boot `chain_restore.disk_rebuild_rows` counter is a "cold-seed-only / never-a-warm-boot" path.** FALSE. The disk-backed active-chain rebuild (`engine/services/src/chain_restore_disk_repair.c` `_from_disk` at `:110`, `_from_block_files` at `:478`) walks tip→genesis reading one header per height — bounded by `tip->nHeight+1`, NOT by a delta above any durable cursor. Boot REACHES it on every **unclean** warm restart (crash / kill -9 / OOM), not just cold seeds: `engine/composition/src/boot.c:2594-2596` (`boot_step_resolve_chain_tip` → `boot_step_restore_chain_tip`, which calls `utxo_recovery_restore_chain_tip` at `:2532`) runs `utxo_recovery_restore_chain_tip` whenever the boot is not a `-reindex` AND `fast_restart` was not taken, and `fast_restart` requires a clean-shutdown marker (`engine/composition/src/boot_shutdown_marker.c` — a WAL present without the clean marker sets unclean=true). That restore calls `chain_restore_finalize` with the real datadir (`engine/services/src/utxo_recovery_restore.c:735` (`chain_restore_finalize` call) → `chain_restore_repair.c:727` (`chain_restore_rebuild_active_chain`)), which enters the O(chain) walk unless `chain_restore_trust_index_fastpath()` is engaged. The fastpath engages on a clean `fast_restart` (`engine/composition/src/boot_fast_restart.c`) and via `chain_restore_finalize_verified` when the index is verified (`engine/composition/src/boot.c:3364`), and — the fix — also around the unclean-restart restore branch (`engine/composition/src/boot.c`, the `else if (g_state.map_block_index.size > 1)` arm), which engages `chain_restore_set_trust_index_fastpath(true)` around `utxo_recovery_restore_chain_tip` whenever `chain_restore_index_verified_consistent(index_repaired, map_block_index.size)` holds (`index_repaired == 0 && size > 1000`), mirroring the `finalize_verified` guard — scoped + cleared, so the full disk walk stays the last-resort rung reached only when `index_repaired > 0`. The shared predicate lives in `chain_restore_executor.c` (`chain_restore_index_verified_consistent`). A genuine slow-boot defect otherwise — a kill -9 must resume in O(delta), not O(chain). Proven by `test_rebuild_active_chain_is_o_chain_not_delta` and `test_unclean_restart_recovery_is_o_delta` (`tests/harness/src/test_chain_restore_service.c`): with the fastpath OFF the row counter scales with chain height (`rows == tip_h+1`); with it ON the fast path reads 0 disk rows regardless of height, and both differentially converge to the same tip (height + hash). The nBits backfill at `chain_restore_repair.c:730-731` (`chain_restore_backfill_nbits_from_disk`) is NOT an additional O(chain) disk cost (it skips entries whose nBits is already set, `:464`).

  **Copy-proven live** on a real multi-million-entry datadir across independent kill -9 samples mid-fold, confirmed via the `.shutdown_clean` marker absent before each reboot: the chain_restore-specific cost (`blkidx.restore_tip` + `chain_restore_finalize`) stays flat (order of ~1s total) as the index grows, nowhere near the O(chain) reference walk (tens of seconds) the same fixture class takes with the fastpath off, and `chain_restore.disk_rebuild_rows` never enters the O(chain) rung (`index_repaired == 0`). The remaining time-to-RPC-serving and time-to-first-cursor-advance is dominated by subsystems this fix does not touch and that do not scale with index size either: fixed per-boot DB integrity costs (`sqlite.quick_check`, `sqlite_open_migrate`, `prologue`) and the FlyClient MMB leaf-store catchup (proportional to the actual header-catchup delta accumulated while down, not an index-size regression).
- **`docs/work/sync-organism-map.md` "Wound 2" described current served heights.** DELETED — it was a stale doc that claimed "active_chain_height — what getblockcount and P2P start_height SERVE and ADVERTISE" with refs `blockchain_controller_blocks.c:39` and `msg_version.c:148`. Both line numbers and both claims were wrong: actual lines were 50 and 155 (now `rpc_getblockcount` at `blockchain_controller_blocks.c:84` and `push_version` at `msg_version.c:424`), and BOTH serve H*. [the historical never-stuck record](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/work/never-stuck-plan.md) records FIX-1 (wire H* to served APIs) as DONE in `e75b5c62c`, but `sync-organism-map.md` was never updated before it was removed. Keep the corrected facts above (getblockcount/start_height serve H*) as the live truth; do not re-create the file or trust anything citing it. <!-- doc-path-ok: deleted stale doc, named so nobody re-creates it -->

---

## (2) ALREADY SHIPPED / DEAD — don't re-propose; don't assume it's live

### Already shipped — do NOT re-propose

- **Deferred ECDSA / proof verification below a checkpoint height.** Done. Two gates: `checkpoint_covers()` marks any height with a checkpoint entry as covered, and `g_deferred_proof_validation_below_height` gates expensive Sapling/JoinSplit proofs. When covered, `expensive_checks=false` skips PoW, script verification, and proof re-verification. → `core/modules/validation/src/connect_block.c:160-166`, `:182-186`; `contextual_check_tx.c:26-27` (`g_deferred_proof_validation_below_height`), `:126-127` (`skip_proofs` gates JoinSplit Ed25519 `:179-184`, Sapling Groth16 `:186-233`, Sprout `:235-261`); `chainparams.c:13-82` (63 checkpoints, every 50k blocks genesis→3,100,000).
- **Parallel ECDSA script verification in connect_block.** Done and live on the hot path. A lazy-initialized global workpool `g_script_pool` fans jobs to workers when `num_checks >= 4`, inline fallback below that. → `connect_block.c:66-82` (`get_script_pool()`), `:556-627` (Phase 1 collect), `:660-671` (Phase 2 dispatch), `:687` (telemetry `parallel=yes/no`).
- **Parallel-dispatch threshold for small batches.** Done. `num_checks >= 4` is the explicit heuristic to avoid scheduling overhead. → `connect_block.c:663`, `:687`.
- **Precompute per-tx sighash data before parallel dispatch.** Done. `struct precomputed_tx_data` is built once per tx and shared read-only across all parallel input verifications. → `connect_block.c:52` (struct, "shared per-tx, read-only"), `:414` (batch storage), `:571` (`precompute_tx_data` once per tx), `:621` (per-input pointer share); `sighash.h:25`.
- **Per-input MoneyRange validation.** Done. Every input value is range-checked at script-collection time, before script work is batched. → `connect_block.c:587-596` (rejects `bad-txns-inputvalues-outofrange`), listed as a new addition at `:18`.
- **BIP30 duplicate-coinbase skip below the deferred-proof height.** Done, intentional for snapshot re-connection / kill-9 recovery (coinbase outputs already exist in the imported UTXO set). → `connect_block.c:290-291` (`skip_bip30`), `:293` (gated loop), comment `:286-290`.

### Evaluated and REJECTED — the idea is fine, the implementation is not

- **A "boot cursor" that records how far the block-index scan got, so the next boot resumes instead of rescanning (`boot_cursor_scan_facts`, `BOOT_CUR_SCAN_UPTO`/`BOOT_CUR_SCAN_FACTS`).** Rejected on review; do not re-port it from history. It is described as an O(chain)→O(delta) boot conversion but is not one: the scan still runs `while (block_map_next(...))` over every block-index entry to clear `BLOCK_FAILED` and recompute hydration counters, and the cursor only skips ~3 ALU comparisons per entry inside the ~3.1M-entry pointer traversal that dominates the cost. The original harness (300K entries, min-of-7) could not distinguish a cold run from a warm one, so the speedup was never measured. It also predates the current `boot.c`. The GOAL is still right — don't redo work a previous boot finished — but a real fix has to eliminate the traversal itself, not annotate it, and must come with a measurement that separates cold from warm. Any replacement must preserve every `enum boot_stage` guarantee in `docs/BOOT_INVARIANTS.md`.

### Advisory scaffolding — do NOT wire into consensus thinking it authenticates state

- **The `xor_accumulator`-fed commitment MMR is advisory, sparse, and not consensus binding.** `boot_services.c` currently calls `rpc_blockchain_maybe_commit()` once to bootstrap an empty commitment history; no per-tip producer builds the history during ordinary runtime. The root is exposed by `getcommitmentmmr`/`auditchain`, but no consensus path reads it. Neither this XOR accumulator nor the MMB leaf's auxiliary `utxo_root` is committed by a ZClassic header, so neither can authenticate imported state or bind peer state to PoW. Treat `audit_passed` as internal-structure coverage only until this misleading compatibility surface is removed or renamed; keep snapshots assisted until local full-history promotion.

### Shipped but DEFAULT-OFF — present, not active (see also section 3 for why)

- **Sapling-root full-parity check.** Pure recompute predicate `sapling_root_matches()` is wired but gated on `g_enforce_sapling_root` (atomic, default false; only `-enforce-sapling-root` arms it, `engine/composition/src/args.c:954-963`). Default `connect_block` behavior rejects only an all-zeros `hashFinalSaplingRoot` once Sapling is active (`bad-sapling-root-zeroed`; zero check `core/modules/validation/src/connect_block.c:904-906`, reject `:1075`). With the flag armed it also rejects a mismatch (`bad-sapling-root-mismatch`; gate `:916-918`, reject `:1084`). The reducer fold path is a separate check and is not behind that flag: `fold_sapling()` in `engine/jobs/src/utxo_apply_anchors.c:155` returns early at `:158-159` for any block with no Sapling outputs, so on that path a transparent-only block's `hashFinalSaplingRoot` is never compared. For blocks with outputs, `fold_sapling` compares the recomputed root once Sapling is active (`:178-180`) and records a `sapling_frontier_mismatch` anchor reject, skipping the frontier persist (`:183-191`). → `core/modules/validation/src/connect_block.c:134-151` (predicate); `tests/harness/src/test_connect_block_sapling_root.c`.
- **OP_CHECKDATASIG[VERIFY] sigop counting.** `SCRIPT_VERIFY_CHECKDATASIG_SIGOPS` is conditionally ORed only when `g_enforce_checkdatasig_sigops` is true (atomic, default false; `-enforce-checkdatasig-sigops`). Default flags omit it. → `connect_block.c:352` (default flags), `:359-361` (conditional OR), `engine/entry/main.c`.

---

## (3) NOT A BUG — INTENTIONAL — apparent bug → why → what breaks if "fixed"

- **Oversize tx at h=478544 (125,811 B) is not rejected at MAX_TX_SIZE_AFTER_SAPLING=102000.** Intentional: 413 canonical oversize post-Sapling txs (heights 478544..1968856, max 1922197 B) are grandfathered via a static sorted allowlist, checked ONLY in `DOMAIN_TX_CTX_BLOCK` context. Running zclassicd nodes ACCEPT these because validated blocks are never re-checked — this reproduces LIVE behavior, not the text. **Breaks if fixed:** forks the chain against every running zclassicd node. → `core/consensus/src/tx_structural.c` (the `ctx == DOMAIN_TX_CTX_BLOCK` gate → `domain_consensus_tx_oversize_grandfathered()` bsearch); `tools/data/oversize_grandfather_txids.txt` (413 entries); `docs/CONSENSUS_PARITY_DOCTRINE.md:195-256` (section "Empirical oversize grandfather"). **`core/` is byte-sealed** — see §4. Also: don't "skip the lookup for perf" — cold path fires at most 413 times in a full reindex; cost is negligible vs fork risk.
- **`wallet_view_sync` Sapling placeholder crypto is a view-only marker, not spendable note material.** Intentional: zclassicd `z_listunspent` gives balance/output metadata, not the decrypted Sapling note fields required for a real spend. z23 stores deterministic placeholders as `wallet_sapling_notes.source='view'`; the fake `ivk` must not match a real keystore `ivk`, successful empty view results clear only `source='view'` rows, and a spend attempt against only those rows returns `view-only balance synced from zclassicd`. **Breaks if "fixed" by reusing real IVKs or deleting all notes on refresh:** external wallet-view data could enter spend selection or clobber durable local/catchup notes. → `contexts/wallet/controllers/src/wallet_view_sync.c`; `engine/models/src/sapling_note.c`; `contexts/wallet/controllers/src/wallet_shielded_send_shielded.c`; `tests/harness/src/test_wallet_funds_safety.c`.
- **`-enforce-coinbase-maturity` is DEFAULT-OFF.** Intentional. A tightening (reject) predicate must NOT ship until a full genesis→tip replay confirms ZERO false-rejects (the h=478544 lesson: you cannot assume what the canonical chain contains). Enabling before replay risks permanently wedging the node on old data. → `engine/composition/src/args.c:855-866` (flag ladder, `args_arm_consensus_tightening`); `engine/jobs/include/jobs/utxo_apply_delta.h:82-91`; `engine/jobs/src/utxo_apply_delta.c:377-412` (`g_enforce_coinbase_maturity` gate through `delta_fail(out, "coinbase_immature"`); `tests/harness/src/test_utxo_apply_coinbase_maturity.c`.
- **`-enforce-checkdatasig-sigops` is DEFAULT-OFF.** Same reason: tightening predicate, gate on full-history replay. Default `connect_block` flags do not include the bit. **Breaks if defaulted on:** risk of false-rejecting old blocks → fork/wedge. → `connect_block.c:93-127`, `:352-361`; `core/consensus/src/check_block.c` (`DOMAIN_CONSENSUS_SIGOP_COUNT_FLAGS`); `engine/composition/src/args.c:867-878` (flag ladder, `args_arm_consensus_tightening`); `tests/harness/src/test_connect_block_checkdatasig_sigops.c`.
- **`-enforce-sapling-root` is DEFAULT-OFF.** Same doctrine. Must prove safe by full replay (0 false-rejects) before arming. **Breaks if defaulted on:** can permanently wedge on old blocks with now-detected shielded-commitment differences = a fork. → `engine/composition/src/args.c:844-854` (flag ladder, `args_arm_consensus_tightening`); `connect_block.c:93-97`; `tests/harness/src/test_connect_block_sapling_root.c`; `docs/CONSENSUS_PARITY_DOCTRINE.md:14-19`.
- **`contextual_check_block()` is skipped during IBD / historical replay.** Intentional: it IS wired on the connect path but fires ONLY near the live tip and ONLY when NOT in IBD, reproducing zclassicd's `ContextualCheckBlock`/`ContextualCheckTransaction` IBD short-circuit. A stage that halts honestly on `bad-cb-height`/`bad-txns-nonfinal` near tip is the CORRECT state, not a hang. **Breaks if the IBD gate is removed:** false-rejects old canonical blocks (non-final `nSequence`, past-height expiry, BIP34). → `engine/jobs/src/script_validate_contextual.c:61-108` (proximity/IBD gate at `:85-92`, `is_initial_block_download` at `:95`); `contextual_check_block()` defined at `core/modules/validation/src/check_block.c:510`; `tests/harness/src/test_script_validate_contextual_gate.c`.
- **JoinSplit Ed25519 sig verification on the connect path.** Intentional and load-bearing — runs BEFORE the per-joinsplit zk-SNARK loop and fails the whole block on an invalid `joinSplitSig` (`ok=0`, `first_failure_proof_type='joinsplit_sig'`), blocking the tip until a valid block replaces it. The SNARK binds `joinSplitPubKey` into `h_sig` but does NOT replace the Ed25519 sig, so this is required, not redundant. → `engine/jobs/src/proof_validate_verify.c:163-169` (`ed25519_verify(tx->joinsplit_sig`, `first_failure_proof_type = "joinsplit_sig"`); see `docs/CONSENSUS_PARITY_DOCTRINE.md`.
- **`fCoinbaseMustBeProtected` is gated by chain params, not unconditional.** Intentional parity: fires on mainnet/testnet (`fCoinbaseMustBeProtected=true`), off on regtest (false), exactly as zclassicd gates it per-chain. **Breaks if the gate is removed:** breaks testnet/regtest compatibility. → `engine/jobs/src/utxo_apply_delta.c:520-536` (`fCoinbaseMustBeProtected`); `engine/jobs/src/utxo_apply_stage.c` (location no longer present at 51ee946c8; verify before relying on this);
see `docs/CONSENSUS_PARITY_DOCTRINE.md`.
- **Upstream-hole (stale-replay artifact) returns JOB_IDLE, not JOB_BLOCKED.** Intentional. `JOB_BLOCKED` feeds the supervisor escalation/restart ladder, and a watchdog self-restart is what manufactures this hole class — re-blocking would re-trigger the watchdog that created it (a loop). The alarm is LOGGED+COUNTED, not escalated. **Breaks if changed to JOB_BLOCKED:** escalation loop. → `engine/jobs/src/utxo_apply_stage.c:325-335` (`:325-332` comment, `:333` `utxo_apply_upstream_hole_note()`). **Generalized:** the same JOB_IDLE-plus-typed-DEPENDENCY-blocker shape is shared via `stage_upstream_log_hole_note()`/`_clear()` (`engine/jobs/include/jobs/stage_helpers.h`) and wired into ALL SEVEN downstream stages' `found==0` floor-violation sites — `body_fetch_stage.c`, `body_persist_stage.c`, `script_validate_stage.c`, `proof_validate_stage.c`, and `tip_finalize_stage.c` (its `utxo_apply_log` row-missing site; the sibling `validate_headers_stage.c` window-resolve-miss class below uses its own dedicated id, not this helper). Do not re-propose adding this; do check whether a NEW `found==0` site (a new stage, a new upstream log) has been wired to the same helper.
- **`stage_body_read_hold()`/`_clear()` (`stage_helpers.h`) name a typed TRANSIENT blocker `<stage>.body_read_failed` when `stage_read_block()` fails for a height body_persist already hash+merkle verified.** Wired into `script_validate_stage.c`, `proof_validate_stage.c`, and `utxo_apply_stage.c` (all three read the SAME already-verified body). `body_persist_stage.c`'s own read failure is a DIFFERENT case (`requeue_body_for_refetch`) — it owns the hash/merkle verification itself and clears `BLOCK_HAVE_DATA` to trigger a real network re-fetch; do not replace it with this helper.
- **`tip_finalize.uv_cursor_gap` typed DEPENDENCY blocker (`tip_finalize_stage_observe.c`) fires when `cursor_in > utxo_apply_cursor`.** This is an ANOMALY, not a normal wait — the pipeline order guarantees utxo_apply commits a height before tip_finalize consumes it, so this should be unreachable except via an out-of-band utxo_apply cursor repair. Folded into the existing `tip_finalize_observe_note_cursor_gap()` rather than added inline in `tip_finalize_stage.c`.
- **`validate_headers.window_resolve_miss` is shared by TWO call sites via `vh_window_miss_note()` (`validate_headers_stage.c`): `step_validate`'s forward path AND `recheck_failed_rows`' repair path.** Both call `vh_resolve_bi()` and hit the identical unresolvable-height class; a resolve-miss stuck in the recheck loop pins H* exactly like a stuck forward step (an unrepaired `ok=0` `validate_headers_log` row caps `reducer_frontier_compute_hstar` regardless of how far the forward cursor climbed).
- **`params_not_loaded` is a recoverable verification wait.** The contextual
  path can return `SV_CTX_WAIT_PARAMS`; proof verification records
  `internal_error` with `first_failure_proof_type="params_not_loaded"`.
  Keep the stage waiting for verification; do not invent `JOB_WAIT_PARAMS`.
  Inspect the named boot verifier/load failure. Mainnet can install
  compiled-in verifying keys when the full proving set is missing or refused;
  file presence alone does not explain a verifier failure. The Sapling proving
  pair is separately pinned and loaded for shielded sends, and network/boot-mode
  conditions differ. Follow [PARAMS.md](../PARAMS.md) for verification and
  proving requirements. There is no `-nosaplingverify` bypass.

  <!-- claim: symbol-present sapling_install_embedded_vks engine/composition/src/boot_params_gate.c # verifier fallback differs from proving capability -->
- **`-import-complete-shielded` REFUSING a bind whose chainstate best block != the target's fold-resume anchor (coins island root) is the bind guard, intentional.** A zclassicd whose on-disk chainstate lags its live tip would import a frontier keyed BELOW the island root with both activation cursors flipped to 0, and the fold would hard-wedge at the first Sapling-commitment block above the island (`hashFinalSaplingRoot` mismatch, `utxo_apply.apply_failed`, H* pinned). The import refuses pre-transaction (`shielded_history_import_bind_guard_probe` in `engine/services/src/shielded_history_import_bind_guard.c`, called by both the verb in `engine/entry/main.c` and the service itself; nothing committed), and the boot-side refresh (`utxo_apply_anchor_gap_blocker_refresh_with_ndb` in `engine/jobs/src/utxo_apply_anchors.c`) keeps the NAMED permanent blocker `utxo_apply.anchor_backfill_gap` raised on an ALREADY-manufactured mismatch (cursors 0 + latest Sapling frontier row below the island root + the header-committed root at the island root moved) — detection only, no auto-repair. The root comparison is what keeps the boot guard silent on healthy nodes (a folded node's latest anchor legitimately lags the coins tip over a commitment-free tail; the header root cannot have moved). **Do not "fix" the refusal by weakening the equality** — bind == island root is the only consistent bind. → `tests/harness/src/test_shielded_bind_guard.c`.
- **Some `_v2`/`_v3`/`.v1` suffixes on names are load-bearing wire/ABI/format tags, not naming cruft.** A "canonicalize the names, drop version suffixes" sweep must NOT touch these — renaming breaks the dynamic-load ABI, silently drops a captured on-disk format section, or breaks wire/schema string matching against already-deployed consumers. Verified categories, with real symbols checked to exist at the time this was written:
  - **Hot-swap manifest symbol, resolved by exact string via `dlsym()`.** `struct zcl_hotswap_manifest_v2` (`engine/modules/hotswap/include/hotswap/hotswap.h:126`) is exported as the data symbol literally named `zcl_hotswap_manifest_v2`, and `hotswap_loader.c:620-621` calls `dlsym(handle, "zcl_hotswap_manifest_v2")` — an exact byte-for-byte string lookup. `ZCL_HOTSWAP_MANIFEST_SCHEMA_V2` (`hotswap.h:88`) is a distinct schema-version constant checked against `manifest->schema_version` (`hotswap_manifest_validate.c:72-74`). Renaming the symbol (even to `_v3`) breaks every already-built `.so` module's dlsym resolution; bumping the constant without a real schema change breaks admission of existing modules. **Breaks if "cleaned up":** every hot-swap module fails to load with "missing zcl_hotswap_manifest_v2".
  - **The v3 shielded-snapshot format tag** (`engine/composition/src/boot_shielded_seed.c`, `engine/composition/include/config/boot_shielded_seed.h`; also referenced in this repo's root `CLAUDE.md` Tenacity section as "must not discard a captured v3 shielded section"). `shielded_v3` is not a stray variable suffix — it names a specific legacy USS snapshot format (Sapling+Sprout frontiers + nullifiers) that a v1/v2-oriented refold-reset path must not silently drop. Renaming or "flattening" the `v3` tag away from call sites (`boot_refold_staged.c:981-1586`, `embedded_shielded_v3`) makes it look like ordinary current-state code and invites a future edit to discard the captured section.
  - **Wire/schema string tags embedded as literal JSON values**, e.g. `"zcl.hotswap_module.v1"` (`hotswap_activate.c`; location no longer present at 51ee946c8 — the same ABI tag is now the literal `"zcl.hotswap_module.v3"` at `hotswap_activate.c:687`; verify before relying on this), `"zcl.hotswap_generation.v2"` (`hotswap_loader.c:267`), `ZCL_SERVICE_MANIFEST_V1` (`engine/composition/services/catalog.def`), `"zcl.consensus_state_bundle.v1"` / `"zcl.consensus_state_install_verify_receipt.v1/record"` (`engine/composition/src/consensus_state_snapshot_install.c`, `engine/composition/src/consensus_state_install_verify_receipt.c:79`). These are the wire-format's own version discriminant, on the same footing as a protocol magic number — a consumer or diagnostic parser matches the literal string, so dropping the trailing `.v1`/`.v2` is a breaking schema change disguised as a rename, not a cleanup.
  - **The `test_hotswap_module_v2` test group is load-bearing; do NOT rename.** It looks like a "no `-v2` suffix" violation. It is not. The module ABI is versioned and the loader hard-refuses any module not carrying the CURRENT one — that constant has since moved to `ZCL_HOTSWAP_MODULE_ABI_V3` (the manifest gained the sealed-core sections a module compiled against), so read the current value out of `engine/modules/hotswap/include/hotswap/hotswap_module.h` rather than trusting a number quoted here. The group tests the MULTI-LEAF ABI v2 admit/probe/batch-commit path specifically, and one of its six assertions is that an **old-ABI (v1) module is refused LOUDLY at `stage=abi`** (`test_hotswap_module_v2.c:394-427`, `t_old_abi_refused`). Its sibling `test_hotswap_module.c` is a DIFFERENT, co-existing group covering the single-leaf ABI plus the epoch/refcount dlclose drain — so `v2` is not a stale version marker on one canonical thing, it is the discriminator between two things that exist at the same time. Renaming it would both collide semantically with the sibling group and erase the ABI distinction that is the group's entire subject. **Breaks if "cleaned up":** the rename reads as cosmetic, the two groups become indistinguishable by name, and the next reader has no signal that v1-refusal coverage lives in the `_v2` file.
  - **What IS fair game:** a `_v2`/`_v3` suffix that is genuinely just an unused leftover local variable or file name with no dlsym/wire/format consumer anywhere in the tree — verify with `z23 code sym/refs` (or a scoped grep) that nothing resolves the literal string before touching it.
- **Do not gate "every `make <target>` named in docs must exist".** A text scan
  reports false positives only: English prose ("make sure", "make it") and
  macro-generated rules no grep of `^target:` can see (`test_parallel_wpo` and
  `z23-chaos` come from `$(eval $(call BUILD_NODE_TOOL,...))`; confirm with
  `make -pn | grep -oE '^<target>:'`). The class worth gating, Makefile tool
  rules that no longer build, is covered by `check-standalone-tools-link`.
- **`.codeindex/` refusing to open when the directory is group- or world-writable is the security boundary, not a papercut — do NOT make it self-heal.** The check is `dir_st.st_mode & (S_IWGRP | S_IWOTH)` in `rebuild_lock_open()` (`cognition/modules/codeindex/src/codeindex_build.c`), and `tests/harness/src/test_codeindex.c` pins it: it `chmod 0777`s the fixture and asserts `codeindex_open()` returns NULL ("Mode drift fails closed before SQLite can consume the canonical pathname"). The symptom is loud and looks like a regression — every group that reads the index fails with `rebuild failed`, and `test_code_capsule` goes red on a tree where nothing relevant changed. **The cause is environmental**: the C code creates the directory `0755`, but a shell `mkdir -p` under the common `umask 0002` leaves it `0775`, and `mkdir` then returns `EEXIST` on every later run so nothing ever tightens it. **Fix: `chmod g-w,o-w .codeindex`.** It is gitignored build state — deleting it is also fine. **Breaks if "fixed" with an auto-chmod:** tightening the mode afterwards does not undo anything an attacker already planted there, which is precisely why the refusal happens *before* the path reaches SQLite. (Bonus trap: `codeindex_build.c` is one of the files carried in `tools/lint/file_size_policy_baseline.txt`, so an auto-chmod patch that grows it past its recorded line count fails E1 too — a second, unrelated-looking failure with the same single cause.)
- **The compile epoch is toolchain+flags-keyed, not source-keyed.** `zcl_compile_epoch` binds only the compiler/toolchain fingerprint, profile, effective compile/link flags, and `BUILD_SYSTEM_ID` (`build-epoch-key.sh build-system-id` = root Makefile, which holds every flag variable and per-object override, plus the four epoch driver scripts). A source edit recompiles only make's stale TUs inside the STABLE epoch; a Makefile/flags/toolchain edit busts every epoch. Per-TU freshness rides make's timestamp+depfile graph; `clientversion.o` carries `ZCL_BUILD_SOURCE_ID` and depends on `$(BUILD_IDENTITY_STAMP)` in every profile, so any source-identity move relinks every binary; every publish path re-verifies the exact source record after compiling, and the per-TU compile driver requires a session stamp naming the current source id/mutation. Residual: a compile that races an edit in the same seconds window can leave one object whose mtime postdates the reverted source; the publish-time verify-record still refuses the binary. **Do not re-add a per-object attestation/verifier pass** (about 11% wall-time regression); the win comes from make's normal incrementality. A per-object CFLAGS edit moves `BUILD_SYSTEM_ID`. `check-build-epoch-integrity` runs both probes through the native lint pool on every invocation; the former cache omitted native helper and ambient Make inputs. See `docs/quality/BENCHMARKS_LOG.md`.
- **An existing compile epoch may carry `.unverified` after an interrupted
  acquisition.** The selected profile's included recovery witness acquires and
  quarantines that generation, then forces exactly one Make restart before
  object prerequisites are classified. Marker-free builds do not restart or
  rewrite artifacts. A marker that appears after the parse-time probe is too
  late for safe same-invocation quarantine: ordinary acquisition preserves the
  generation and refuses with the named retry reason, and the next invocation's
  recovery witness performs the quarantine before classifying objects. Never
  change that refusal into an ordinary acquire-side cleanup; doing so restores
  the missing-object response-file link race.
- **Onion gates self-SKIPing is SKIP-not-FAIL honesty, not a broken suite.** `test_onion_bootstrap` prints `SKIP (set ZCL_STRESS_TESTS=1 to run — ~30s + Tor network)` (`tests/harness/src/test_onion_bootstrap.c:118`), and `mvp-onion-local` exits 0 with a named SKIP when the binary links the offline Tor stub or the host has no Tor-network egress (Makefile, the `mvp-onion-local` block). Both are deliberate: a timed real-network bootstrap on a sandboxed host would false-FAIL forever, and a stub-built binary answering the claim would be a lie. The Tor stack itself is hosted IN-PROCESS (vendored dynhost fork; `tor_run_main()` runs on our own thread — no external daemon is ever spawned), so the hermetic onion groups (`test_onion_stream`, `test_onion_persistence`, `test_onion_directory`, …) pass offline and there is nothing to "fix" about that either; wide-area rendezvous claims belong only to `make mvp-onion-local` on an egress-capable host. **Breaks if "fixed" by making them fail unconditionally:** every no-egress box (CI sandboxes included) turns permanently red for an environmental reason, which trains everyone to ignore red. → `docs/node/OVERLAY.md` "The onion lives inside this binary".
- **`ppzksnark_verify` runs FIVE separate pairing products, each ending in its own final exponentiation, and the pairing engine (`bn254_engine.inc`) is the only pairing implementation.** Intentional. Folding the five `prod e(P_i, Q_i) == 1` checks into one product with random coefficients (the usual batching trick) turns five exact acceptance rules into a probabilistic one, and a second hand-optimised pairing beside the engine forks the consensus function. **Breaks if "optimised" that way:** a proof the old code refused can be accepted with probability about 1/r per forged check, and the two copies drift. The speed came from computing the same values faster, and `test_bn254_engine_parity` holds the engine to the frozen original. See `docs/CONSENSUS_PARITY_DOCTRINE.md` ("PHGR13 verifier speed").
- **A Commons service book at or past `VCS_SERVICE_MAX_EVENTS` (65536 event wires) refusing every new fact is the frozen bound doing its job, not a disk fault.** The bound is a memory bound as much as a disk one, and it denies, never grants. Until 2026-12-01 the refusal was misreported: `svc_persist_event()` logged `event bound reached (65536)` at ERROR **per event** (no file was ever written past the bound) and returned false, so the swarm answered `record I/O failed` and the typed reply was `io`; the loader's over-bound path kept whichever 65536 names `readdir()` happened to return first, a different subset on every load. Now the reply is `full` (`VCS_SERVICE_CREDIT_FULL` / `VCS_SERVICE_RECORD_FULL`) for credit, publish, offence and no-credit alike, nothing is written or inserted, and the log carries ONE WARN per book: `service book full: event bound 65536 reached; further events are refused (reply full)`. A directory that already holds more wires than the bound keeps the 65536 SMALLEST event ids — the same set on every load — and says so once: `service book past its event bound 65536: <on-disk> event wires on disk, 65536 loaded`. `zcode.seed.status` reports it as `book.events`, `book.events_max` and `book.truncated:true`. **`truncated:true` means the balances are PARTIAL and redelivery protection is exact only for the loaded events** (a redelivery of a dropped fact is seen as new — and still refused `full`, so it still earns nothing). On the canonical node that day: exactly 65536 wires, 1599 `event bound reached` ERRORs, 1599 `record I/O failed` WARNs, 0 `credit refused: io` — every refused event was an offence or no-credit, none a credit. **Breaks if "fixed":** raising the bound or letting the writer grow past it changes the frozen bound the loader's name table is sized against; mapping `full` back to `io` sends operators hunting a disk error that does not exist; the per-event ERROR floods the log again. → `svc_book_full()` and `vcs_service_book_load()` (`contexts/commons/modules/vcs/src/package_service.c`); `tests/harness/src/test_zcode_policy.c` (`t_book_bound`, `t_book_bound_over`).
  <!-- claim: symbol-present svc_book_full contexts/commons/modules/vcs/src/package_service.c # the bound check every entry point asks before touching memory -->
  <!-- claim: symbol-present VCS_SERVICE_MAX_EVENTS contexts/commons/modules/vcs/include/vcs/package_service.h # the frozen event bound -->
  <!-- claim: symbol-present t_book_bound_over tests/harness/src/test_zcode_policy.c # the kept set is the smallest ids on every load -->
  <!-- claim: symbol-present events_max tools/command/native_zcode_seed_command.c # the status names the bound beside the count -->

---

## (4) LOOKS DELETABLE — IS PINNED

A "repo hygiene / delete the dead directories" pass is a reasonable-sounding task
that detonates here. Seven top-level directories read as clutter and are pinned
by a test assert, a runtime string, a byte seal, or a lint gate's scan root.
Worse than a loud assert: **moving a scan root can hollow a gate to a silent
CLEAN** unless its empty-scan floor is preserved, as the native domain gate now requires.

| Directory | Looks like | What actually pins it |
|---|---|---|
| `core/` | ordinary source | **Byte-sealed.** `core/MANIFEST.sha3` + the `check-core-seal` gate hash every file. Any edit fails `make lint`. Unlock: `make core-unseal REASON="…"` (appends to `core/UNSEAL.md`, mints a one-commit `.core-unseal-token`) → edit → `make core-seal`. An agent cannot mint that token as a normal source edit. |
| `engine/application/` | two `.gitkeep` files, no source | Hardcoded in the `roots[]` list of `run_check_build_commit_macro_contract()` in `tests/harness/src/test_make_lint_gates.c`; each entry is `opendir()`ed. Delete the directory and the test aborts. |
| `apps/` | a second code layout next to `app/` | **Runtime data, not code.** `engine/modules/framework/src/app_catalog.c` `snprintf`s `"%s/apps/%s/app.def"` against the datadir at run time, and a native command's reply is asserted equal to that exact string. |
| `domain/` | 8 files, mostly superseded by `core/` | `build/bin/z23-lint check-domain-purity` requires a non-empty source set and refuses an empty scan. The former shell scan could report clean after `find domain -type f …` matched nothing; preserve the fail-loud floor when moving its scan roots. |
| `platform/ports/` | 12 headers, no `.c` | `z23-lint check-doc-counts` hard-counts `platform/ports/include/ports/*.h` against `port_interfaces` in the `DOC-COUNTS` block of `docs/dev/CODEBASE_MAP.md`. |
| `platform/adapters/` | thin sqlite wrappers | Same gate hard-counts `platform/adapters/outbound/persistence/src/*.c` against `persistence_adapters`. |
| `src/` | four loose files at the root | The program entry point (`engine/entry/main.c`, `engine/entry/cli.c`, `src/main_cli_modes.{c,h}`) and the most content-asserted path outside `app/`. It is also in the same `roots[]` list as `engine/application/`. |

- **The top-level directory set was mirrored in several hand-kept copies; most
  are now derived, one is not.** `tools/lint/repo_shape.sh` parses the
  Makefile and publishes `ZCL_REPO_TOPS[]`, and `z23-lint check-no-orphan-placement`
  now reads it rather than restating it. `MODULE_TOPS` in
  `tools/lint/lintc/gate_doc_inline_paths.c` is still a hand-kept literal, and
  deliberately a **different** set — it matches doc-citable paths, so it
  includes `docs`, `apps` and `src`, which are not build roots. Do not
  "unify" the two without reading both: they answer different questions.
  The historical failure this bullet recorded did happen — the Makefile
  carried an `engine/application/` root that every hand copy omitted, so a file
  placed there would have been filed under the catch-all group while the gate
  meant to catch exactly that passed, because its own list was one of the
  copies missing the entry.
- **`ci_group_for_path()` in `cognition/modules/codeindex/src/codeindex_group.c` still owns
  the path→group rule** (the module *list* it uses is now pasted from
  `engine/composition/lib_module_order.def` as an X-macro, but the routing logic is its
  own). `ci_group_purpose()` — the string `z23 code map` prints — is
  still a hand-written table with one arm per group. A new group needs both.
- **`zslp_balances` is NOT a superseded copy of `zslp_ledger`. Do not delete
  it.** This one nearly shipped: `zslp_ledger.h`'s header says a credit-only
  ledger "cannot debit SEND inputs and would over-count holders" and that the
  chain-scan path leaves `zslp_balances` empty on purpose, which reads exactly
  like an abandoned duplicate awaiting cleanup. It is not. The two are
  different ledgers for different features, and their keys do not convert:
  `zslp_ledger` keys on a 32-byte genesis txid plus a 20-byte hash160, while
  the **store** (merchant checkout) writes `zslp_balances` keyed on permanent
  ticker strings — `"ZCL23ACCESS"`, `"ZCL23VPN"`, hardcoded in
  `store_controller_schema.c` — which `uint256_set_hex()` cannot parse at all.
  The store credits on a shielded ZCL payment reaching confirmations, before
  and independent of any SLP transaction, so nothing the store does can ever
  produce the rows `zslp_ledger` derives from. Live writer:
  `zslp_service_credit_balance` → `db_zslp_balance_credit`, driven from
  `contexts/market/services/src/zslp_command_service.c`. Readers include
  `store_controller.c` and `store_view.c` (token-gated access). Deleting it
  silently zeroes every store customer's balance. If it must go, that is a
  store-migration project, not a hygiene sweep.
- **Do not "simplify" the reorg unwind of `zslp_ledger` / `op_return_index` back to
  drop-and-rebuild, and do not drop the digest history or the re-derive floor.**
  Both catalogs carry a running digest that chains every folded height, so a
  rebuild after a one-block reorg costs hours on mainnet (and token-gated services
  refuse while the ledger is behind). `catalog_digest_history` keeps the digest after
  each of the last `CATALOG_HISTORY_DEPTH` heights so `explorer_index_unwind_above`
  rewinds exactly (rows above the fork go, cursor and digest come back from the
  history); only a deeper reorg, or a catalog that predates the history, truncates.
  Three things are easy to miss. (1) The unwind must hold both fold guards
  (`zslp_ledger_fold_try_begin`, then `op_return_index_fold_try_begin`) around its
  transaction AND the projection-cursor move that follows it: both backfills share
  the node.db connection and write a cursor they read earlier. (2) A zslp VALID or
  INVALID verdict is final, so after a truncate the live hook would judge new blocks
  against an empty ledger and keep them INVALID forever; the rebuild records a
  re-derive floor and the fold discards what the live hook wrote above it. (3) A
  fold that settles an ancestor stamped at an EARLIER height rewrites a row the
  rewind cannot restore; such a step is recorded `tainted` and a rewind across it
  rebuilds. `transactions` is pruned by block hash against the active chain, never
  by height alone: snapshot-import and lean-walk rows above the fork can be valid.
- **Verify emptiness against the guard, not against `ls`.** Before deleting any
  top-level directory: `git grep -n '"<dirname>"' -- lib/test tools/lint tools/scripts engine/modules/framework`
  and `git grep -n '<dirname>/' -- tools/lint tools/scripts`. A directory with
  no `.c` files can still be a scan root, a `roots[]` entry, or a runtime path.
- **`tests/harness/src/bn254_legacy_reference.c` (2,200 lines, `legacy_*` symbols) is a frozen copy of the pre-engine `bn254.c`, not dead duplicate code. Do not delete, "dedupe" or optimise it.** It is the oracle `test_bn254_engine_parity` compares the live pairing, decoders, G2 subgroup test and PHGR13 verdicts against; the registry row in `tools/lint/accel_oracle_registry.txt` names that test. Sharing code with the live implementation, or optimising the copy, makes the differential vacuous. Regenerate it only with a reviewed sealed change to `bn254.c` that intends a different consensus function (`git show <base>:core/modules/sapling/src/bn254.c | sed` with the `legacy_` prefix rule in the file's header comment).

---

## (5) BUILD & GATE TRAPS — a red that is not a test failure

Every trap in this section cost a real agent real time, and every one of them is
now **answered by a command or refused by a gate**. Read the table for the
command; do not memorize the prose. A row marked *refusal* cannot be committed
past — you will meet it whether or not you read this file, which is the point.

| # | The trap | What it is now | Where |
|---|---|---|---|
| 1 | A fresh `git worktree` does not inherit generated vendor headers or submodules, so OpenSSL compilation fails early or an empty `vendor/tor` silently links a **stub** Tor | **command** | `make worktree-prime` copies `vendor/lib/*.a` and generated `vendor/include`, initializes `vendor/tor` FIRST, then copies the four Tor archives. `tools/ship.sh` preflights the Tor fact in seconds instead of at the finish line. |
| 2 | A submodule with files but no `.git` stops EVERY build with "exact source capture failed", having run no tests | **command** | Same `make worktree-prime` — the order matters and is enforced there: copying archives into an uninitialized gitlink is what produces that message, and the message itself now names the fix. |
| 3 | `make test_parallel ONLY=x` only **builds**; nothing runs and `ONLY=` is never read | **refusal** | `ONLY_IGNORING_GOALS` in `Makefile`. `ONLY=` on `test`, `test_parallel`, `test-parallel`, `test-asan`, `test-tsan` and friends is a parse-time `$(error)` naming `make t-fast ONLY=…` and `build/bin/test_parallel --only=…`. |
| 4 | `test_parallel` needs `ulimit -s unlimited`; deep wallet groups SIGSEGV without it and 64 MB is not enough | **refusal (self-healing)** | `raise_stack_limit()` in `tests/harness/src/test_parallel.c` raises the soft limit to the hard limit before any group forks, so a direct `build/bin/test_parallel` run no longer depends on the caller remembering. The Makefile's `ulimit` stays as the second guard. |
| 5 | A `test_*.c` file that exists proves nothing runs — the group must be REGISTERED | **refusal** | `check-test-registration` (`./build/bin/z23-lint check-test-registration`) fails the build for any `test_<name>.c` entry point dispatched by neither `tools/dev/test_group_catalog.def` nor the serial runner, and names both fixes. |
| 6 | `printf … \| grep -q` under `set -o pipefail` returns 141 on a **match**, inverting the decision | **refusal** | `check-pipefail-status-pipe`. Shrink-only baseline, no per-line escape hatch. Fix with `str_contains`/`str_lacks` from `tools/scripts/sh_str.sh`, a here-string, or by extracting the match into a variable. |
| 7 | `! cmd` does not fail a script under `set -e` — bash exempts an inverted command from errexit **and** from the ERR trap — so the assertion can never fire | **refusal** | `check-discarded-status` prong A. Fix with a `refute()` helper that exits for itself (`tools/ship.sh --selftest` is the reference spelling). `if ! cmd`, `while ! cmd`, `! cmd \|\| die` and `! cmd && …` all consume the status and are never counted. |
| 8 | An apostrophe inside `${var:-default}` or an `awk '…'` program swallows the rest of the file, and the error is reported at EOF | **refusal** | The push gate parses **every** tracked `*.sh` plus the extensionless entrypoints (`shell_parse_all` in `tools/agent_fast_ci.sh`) — 415 files, ~0.5 s. Build the default outside the expansion; do not escape inside it. |
| 9 | Piping `make` output to `tail` HIDES the exit code — without pipefail the pipeline reports `tail`'s 0 | **refusal** | `check-discarded-status` prong B, HARD with no baseline. Use `make <goal> > build.log 2>&1 \|\| { tail -20 build.log; exit 1; }`, or set pipefail, or read `${PIPESTATUS[0]}`. |
| 10 | A relative `-datadir=./foo` silently breaks the store/directory writers and the explorer cache while chain sync keeps working | **prose + a message that names the fix** | Not gated: see below. The failure now reads "cannot resolve the parent directory of '…' — pass an ABSOLUTE `-datadir=`" instead of "destination parent is not a safe real directory". |
| 11 | A lint gate needs wiring in **three** files (a `LINT_ROW` in `tools/lint/lintc/gate_commands.def`, Makefile recipe, and the `<!-- LINT-GATES-BEGIN/END -->` block in `docs/DEFENSIVE_CODING.md`); a missing `LINT_ROW` makes `make lint` exit 2 with no gate results at all | **refusal** | `check-lint-gate-wiring` asserts exact parity between `LINT_GATES`/`LINT_FAST_GATES` and the `LINT_ROW` table, in both directions, plus a real Make target and a script that exists. It does NOT know about the doc block, so it passes you and `check-doc-accuracy` fails you afterwards. |
| 12 | Evidence from a failed gate is deleted before anyone can read it — a 25-minute `make ship` failure left nothing but "full suite did not pass" | **fixed** | `tools/ship.sh` keeps the suite log at `${GATE_CACHE_DIR}/last-failed-suite.log`, names it in the die message, and removes it only on success. A suite that died before printing any verdict now says so instead of leaving an empty block. When you add a gate, keep its log on the FAILURE path — that is the path where somebody needs it. |
| 13 | The first `file.c:123`-shaped string in a `node.log` is usually NOT the fault — it can be ambient instrumentation far above the real failure (measured: 173 lines before it) | **fixed** | Every `LOG_FAIL`/`LOG_ERR`/`LOG_NULL`/`LOG_RETURN`/`LOG_ERROR`/`GUARD*` call reached through `platform/modules/util/include/util/log_macros.h` (the macro include path most of the tree uses) appends a trailing `origin=<basename>:<line>` token. `grep -a -m1 'origin=' node.log` finds the first real fault in one read. The stamp lives in that header, not in `base/log_macros.h`, because base is a pinned package inside the core seal closure. Code including `base/log_macros.h` directly keeps the base format, which still carries `file:line func()` mid-line. |
| 14 | `devbuild --wait` run outside the checkout (for example from `$HOME`) is classified `exclusive`, not `z23`. The project comes from the git common directory of the current directory; outside a repository it is empty and falls through to `exclusive`. An exclusive job takes `heavy.lock` exclusively, so it waits behind every shared z23 job | **prose**: measured on a managed host, `devbuild --plan` prints `project=exclusive … memory_max=48G` from `$HOME` and `project=z23 … memory_max=24G` from the worktree. Run it inside the worktree; its admission line on stderr, `devbuild: z23 class normal lane N`, may follow a `devbuild: note:` line | Maintainer hosts in `docs/dev/DEVELOPING.md` |
| 15 | The release binary `build/bin/z23` does not compile `tools/dev/dev_proof.c`; only `z23-dev` (`-DZCL_DEV_BUILD`) and the test harness (`ZCL_TESTING`) link it. A `dev_proof` call from `tools/command/*.c` outside those guards fails at the `z23` link with `undefined reference` while every test passes | **prose**: guard the call with `#if defined(ZCL_DEV_BUILD) \|\| defined(ZCL_TESTING)` and an `#else` that refuses or stubs. `dl_pool_sweep_and_log` uses the same shape with an `#ifdef ZCL_DEV_BUILD` guard and `#else` | `DEV_ONLY_SRCS` in `Makefile:1041-1109`; `tools/command/native_dev_land.c:179-182` and `:594-616`; `tools/command/native_dev_land_precheck.c:409-447` |
| 16 | A newly registered test group prints `UNOBSERVED (` or `SKIP (` whenever its fixture variable is unset, so the author's green run (which had the variable set) proves nothing about the land proof: the proof runs the groups a plain-environment plan selects, and refuses the WHOLE window, the other rows included, after a window of about half an hour, on `test_accounting_incomplete:env_unobserved=N` for an `UNOBSERVED (` line or `test_accounting_incomplete:self_skips=N` for a `SKIP (` line; the alone rerun prints the same line again because nothing in it is load-dependent | **refusal at proof time (late)** plus one host-needs row when the group needs a host fixture | `test_log_account` and `dp_test_account_why` in `tools/dev/dev_proof.c` refuse the window; the reason token is the first failed accounting condition (`groups_failed`, then `self_skips`, then `env_unobserved`). A group that needs a host fixture gets one line in `tools/dev/test_group_host_needs.def` (read its header): `ZCL_TEST_GROUP_NEED("test_x", ZCL_HOST_NEED_ENV, "ZCL_TEST_X_FIXTURE")`. That line leaves the group out of the universal closure selector, so the runner counts it under `groups_gated` and names it in the attempt test-selection log; the group still runs wherever its input exists. An exact impact plan that names the group still selects it, and a SKIP or UNOBSERVED there still refuses the proof. The group that printed the line is named in `retry-first.manifest` of the retained attempt under `<land>/wt/.cache/zcl-dev-proof/attempts/`; the queue row and the land log carry only the reason token. Measured 2026-11-29: row 4729 cost a four-row window (`groups_ran=1708 groups_gated=11 self_skips=0 env_unobserved=1`) and the driver halved the stack. Before calling such a unit ready, decide which kind the group is: one that must run anywhere gives a complete verdict (`self_skips=0 env_unobserved=0`) with every variable it reads unset; one that needs a host fixture gets its needs row, is counted gated in an unset run, and gives a complete verdict in a run with the fixture present. |
| 17 | A queued land row is resubmitted after a retry or conflict rebase from a worktree whose build directory was retired as finished: `dev land submit` refuses `PRECHECK_UNAVAILABLE` because its precheck gates need that worktree's own `build/bin/z23-lint` | **refusal** that names the fix | `tools/command/native_dev_land_precheck.c` constructs `<worktree>/build/bin/z23-lint` and, if it is not executable, says to run `make check-capability-inventory-generated` in the lane and resubmit. Keep a queued row's worktree armed with `build/bin/z23-dev` and `build/bin/z23-lint` until the row is landed or cancelled; retire generated output only afterward. |
| 18 | A fresh worktree made with raw `git worktree add` builds and passes every focused test, then `dev land submit` fails `PRECHECK_FAILED` with "precheck gate proof-compile-changed failed"; the reply's evidence stops before the cause. The last line of the newest `~/.local/state/z23/dev/land/logs/precheck-*.log` is `tor-ready: WARN … provenance manifest that does not match its archives here` | **fixed 2026-12-01**; one command for an older worktree | `link_from` now carries the donor's `vendor/tor/Makefile` next to its `.provenance` manifest whenever the consuming tree has none, so `zcl_tor_effective_cc` (`VENDOR_CC` → the Makefile's `CC =` → `CC` → `cc`) and `check-tor-provenance` resolve the recorded producer and `tools/scripts/tor_archives_ready.sh check` passes in a plain environment with no exported variable. It cannot relabel a bundle: both files are copied byte-for-byte, no manifest is written, a tree's own Makefile is never replaced, the copy is rolled back with the archives when `have_all` refuses, and an explicit `VENDOR_CC` still wins over it. A worktree that received its bundle before this fix still has no `vendor/tor/Makefile`, and `do_ready` refuses by design to copy donors over a present-but-mismatching bundle: run `make worktree-prime` there once (it copies the primary's Makefile itself; trap 1), or export the primary's `CC = …` as `VENDOR_CC` for that one submit. Do not run `make tor-full` in a lane worktree: it rebuilds Tor with the project compiler and diverges from the primary's bundle. Measured 2026-12-01: two refused submits, the third queued (seq 5029) with `VENDOR_CC` set; with the fix, a raw worktree that took the bundle through `make tor-ready` passes `check` and `make tor-check` in a plain environment, and `--selftest` covers the carry, a corrupt archive, an explicit `VENDOR_CC` and a Makefile-less donor. | `do_ready`, `have_all`, `link_from` and `tor_alias_check` in `tools/scripts/tor_archives_ready.sh`; `zcl_tor_effective_cc` in `tools/scripts/tor_provenance_lib.sh`; `PC_STRICT_GATE` in `tools/command/native_dev_land_precheck.c` |
| 19 | A row of `cognition/controllers/include/controllers/agent_impact_rules.def` changes (a path, a group, or the group order); `lint-fast-preflight` and every focused group pass, and the land proof then refuses at `test_code_impact` with a bare `8 != 7` | **refusal at proof time (late)** plus one command before submitting | `test_code_impact_rule_predicate` in `tests/harness/src/test_code_impact.c` pins, for each census path, the **group count and the ordered group list** in its `cases[]` table, and `lint-fast-preflight` does not run the `test_code_impact` group; only the land proof does. After editing any `AGENT_IMPACT_RULE(...)` row, move every census case whose path that row matches to the new truth: `group_count`, each `groups[]` entry in the rule's own order, and the `groups[N]` bound when a row grew. `ASSERT_EQ` leaves the `TEST` block at its first miss, so one red hides the later cases; check them all, then run `make -j8 t-fast-exact ONLY=test_code_impact` through `devbuild --wait`. Moving a pin to the measured truth is the fix; loosening or deleting a case is not. Measured 2026-12-01: the `lab.live` unit added `lab_live` to the lab tools row, `tests/fixtures/lab/rev_cases.json` went from 7 groups to 8, and the proof refused a unit its fast preflight and its reviewer had passed. |
  <!-- claim: symbol-present test_code_impact_rule_predicate tests/harness/src/test_code_impact.c # the census table: each path's group count and ordered groups, moved with the rule -->
  <!-- claim: symbol-present AGENT_IMPACT_RULE cognition/controllers/include/controllers/agent_impact_rules.def # a row's group list is the order the census compares -->
  <!-- claim: symbol-present agent_impact_apply_shared_rules cognition/controllers/src/agent_impact_rules.c # the fold every census case runs -->

### Why trap 10 is still prose

Two candidate refusals were measured and both rejected, so the reasoning is
recorded here rather than rediscovered:

- **A commit-time gate over documented commands has no signal.** Scanning every
  tracked `*.md` and `*.sh` for a relative `-datadir=` value returns 44 hits and
  **zero** real ones: they are argument-parser `case` patterns (`-datadir=*)`),
  usage-line placeholders (`--dev-datadir=ABSOLUTE_DIR`), and systemd `%h`
  specifiers. A gate whose entire yield is a hand-curated exemption list is
  noise, not a rail.
- **A runtime refusal is a reviewed design change, not a drive-by fix.** Refusing a
  relative `-datadir` at startup changes node semantics, and `test_cli_render.c`
  asserts the CLI's own guidance text renders a relative datadir. The choice
  between "canonicalize the datadir at boot" and "refuse it loudly" also has to
  settle the *separate* trigger with the same root cause — a relative
  destination passed as an RPC argument (`storebuy_collect 3 ./mybook.pdf`),
  which no datadir fix reaches.

What was in scope, and is done, is the third thing that memo asked for
regardless of which option wins: the failure names the next action.

### The rule this section is an instance of

**A trap that has to be read and remembered is not fixed.** When you lose an
hour to something here, the deliverable is not a paragraph — it is a command
that answers the question or a gate that refuses the mistake, and an error
message whose last line is a concrete next action rather than a symptom. Prose
is the fallback, and it owes the reader the measurement that ruled the other two
out.

---

## (6) SHARED-STATE TRAPS — git stash and wedged-process diagnosis

- **`git stash` has one list per clone, and every worktree of that clone shares
  it.** On 2026-10-30 two agents each ran `git stash push` and then
  `git stash pop` for an old-code control, in separate worktrees of one clone.
  Each pop took the other agent's entry. Recovery used the dangling stash
  commits found by `git fsck --no-reflog`. For an old-code control, save the
  change with `git diff -- <paths> > <file>.patch`, run
  `git checkout -- <paths>`, run the control, then `git apply <file>.patch`.
  To reuse a stash, apply it by its exact commit hash; never `pop` a stash
  another agent may have created.

- **A fixture that writes git config inside a real worktree rewrites every
  worktree's identity.** `.git/config` is shared by all worktrees of a
  repository, and `git init -q .` in an existing worktree is a no-op, so
  `git config user.email …; git config commit.gpgsign false` lands in the
  shared file. Every later plain commit, in every worktree, comes out unsigned
  under the fixture identity, and `dev land submit` refuses it (`TIP_UNSIGNED`,
  whose detail names the committer and this cause). Rule: fixtures commit with
  ephemeral `git -c user.name=… -c user.email=… -c commit.gpgsign=false commit`,
  never `git config` in a path that can be a real worktree; after a rebase,
  re-mint with `git rebase --gpg-sign origin/main` (a plain rebase drops
  signatures). `--amend` and every rebase keep the ORIGINAL AUTHOR, so a tip
  authored under the fixture identity needs `git commit --amend --no-edit -S
  --reset-author` (a series: `git rebase --gpg-sign --exec 'git commit --amend
  --no-edit -S --reset-author' origin/main`); the push refuses any author or
  committer other than the configured `user.email` (`PUSH_IDENTITY_PRIVATE`).
  On 2026-12-01 this cost three reviewed tips, and a tip re-signed without
  `--reset-author` was refused again at push.

- **An interrupted mutant run can leave the mutant in a dirty tree.** The
  source-bundle acceptance writes each candidate over the owner file with
  `rename` (`zcl_reflex_hotfork_source_bundle` in
  `tools/dev/reflex_hotfork_source_bundle.c`) and restores the saved backup
  on every return and on SIGINT or SIGTERM. A `SIGKILL` or a host reset
  skips that restore. Before committing a tree a previous run touched, diff
  each mutated file against its saved original and read the whole `git diff`
  for the tree.

- **`dev land submit --qualify` may move the lane HEAD.** The qualify
  step calls `dlq_rebase`, which rebases the lane worktree onto `origin/main`
  (`tools/command/native_dev_land_qualify.c:281-292`, called at `:886`). The HEAD
  can change even when qualify refuses. If it changed, range-diff the old and new heads, for
  example `git range-diff OLD_BASE..OLD_HEAD NEW_BASE..NEW_HEAD`, then resubmit
  at the new head with `build/bin/z23-dev dev land submit --worktree=$PWD
  --note=STABLE_TRAIN_NAME`, reusing the original train name. The old head is
  in `git reflog`.

- **A rebase that resolves a conflict can drop an added hunk silently.**
  Measured 2026-11-02: a lane rebased onto a rewritten
  `core/modules/net/src/tor_config_log.c` kept a function's declaration and
  callers but lost its definition, which surfaced only as an `undefined
  reference` at test link time. The same rebase placed a `core/UNSEAL.md` entry
  between another entry and its `by:` line. List every added line the new
  series lost with
  `git range-diff OLD_BASE..OLD_HEAD NEW_BASE..NEW_HEAD | grep '^    -+'` and
  account for each one before review.

- **Text read through fx is cut at 400 columns.** fx used to cut every line
  silently. It now ends a cut line with `…[fx: line cut at 400]`. Never write a
  file assembled from fx output: edit on the host with `git apply`, or fetch
  with `FX_COLS=1000000`. The lines restored by the fx cut-line repair are
  `.claude/plugin/README.md:35` and `docs/dev/CODEBASE_MAP.md:533,534,943,952,967`.

- **`dev land submit` refuses `WORKTREE_BUSY` when a clean worktree holds a
  stale sequencer state from an abandoned `git cherry-pick --no-commit`.** `git
  status` shows `Cherry-pick currently in progress`. Read
  `$(git rev-parse --git-dir)/sequencer/todo`, then run `git cherry-pick --quit`,
  which keeps HEAD, the index and the tree, and range-diff before resubmitting.
  Measured 2026-11-02 on the S1 Send lane.

- **A wedged Android node with a stripped binary can be diagnosed from `/proc`
  without root or a debugger.** The steps:
  1. Group futex waiters by address. Each thread in
     `/proc/<pid>/task/<tid>/syscall` that is blocked in `futex` reports the
     futex syscall number first and the futex word address as its first
     argument.
  2. Read the owner thread id from the 32-bit word that follows a bionic
     recursive mutex's state word, at the mutex address in the process memory.
  3. Resolve the addresses against the unstripped `build/bin/z23.debug` with
     `llvm-nm` for symbols and `llvm-symbolizer` for file and line. For a
     shared library, convert the address to a file offset with
     `/proc/<pid>/maps` first.

  The experiment record for this diagnosis (2026-10-30, Android replay lock
  order) is not on `origin/main`, so the steps are recorded here in full.
