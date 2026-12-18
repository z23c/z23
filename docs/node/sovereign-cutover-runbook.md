# Sovereign cutover runbook — install the consensus-state bundle

**Status: proven mechanism.** `-install-consensus-bundle` reaches the
**CHECKPOINT_CONTENT ACTIVATE** authority
(`engine/composition/src/consensus_state_snapshot_install_checkpoint_authority.c`) and
admits-and-activates a bundle whose coins reproduce the compiled SHA3
checkpoint and whose Sapling frontier roots to the local validated header.
This runbook is the **reference procedure** for installing that cure (a
fresh node, a future regression, or a second lane) — re-verify every fact
below against the live node and current source before running any command
in it; heights, commits, and producer state rot fast in this repo. Current
live state: `docs/agent/HANDOFF.md`.

The cure flows through a **complete consensus-state bundle** (coins +
Sprout/Sapling anchors + nullifiers, `history_complete=true`,
`activation_boundary=0`) and a dedicated boot-time consumer flag,
`-install-consensus-bundle=PATH`. `-refold-from-anchor` still exists in the
binary and `tools/repro_on_copy.sh` still supports it (a sticky-escalator
recovery rung uses it), but it is a different, narrower recipe
(transparent-only, no independent shielded-history validation): do not use
it in place of this bundle-install cure.

## The mechanism (for orientation — full contract in source)

- **Producer side** (a separate lane; not this doc's scope): a `-mint-anchor`
  fold that reaches the compiled checkpoint height (currently 3,056,758,
  `core/chainparams/src/checkpoints.c`) exports a `zcl.consensus_state_bundle.v1`
  file to `<producer-datadir>/consensus-state-bundle-3056758.sqlite`
  (`engine/composition/src/boot_mint_anchor.c:boot_mint_anchor_export_bundle`,
  `engine/composition/include/config/boot.h:420-430`). The export is proof-bound to the
  exact running binary (`running_binary_digest == SHA3(/proc/self/exe)`) and
  refuses while the in-RAM fold overlay is live.
- **Consumer side** (this doc; activation depends on admission and authority):
  `-install-consensus-bundle=PATH`
  (`engine/composition/src/boot_install_consensus_bundle.c`, wired in `engine/composition/src/boot.c`
  right after snapshot autodetect, contract in `engine/composition/include/config/boot.h`).
  Steps, all fail-closed:
  <!-- claim: symbol-present icb_cutover_refusal engine/composition/src/consensus_state_install_runtime.c # canonical state admission -->
  <!-- claim: symbol-present CONSENSUS_INSTALL_COMMIT_OUTCOME_UNKNOWN engine/composition/src/consensus_state_snapshot_install_activate.c # uncertain commit outcome -->
  1. The canonical lane requires `ZCL_DEPLOY_ALLOW_CANONICAL=1` for an
     existing or not-provably-empty chain state. The runtime also permits a
     provably empty canonical store; that exception is not authorization to
     replace existing state. Copy lanes remain subject to all other checks.
  2. Admits + strictly validates the immutable bundle file (recomputes the
     UTXO root/count/supply, verifies every anchor tree→root, verifies the
     nullifier digest).
  3. Gates it through the publication compare-and-swap
     (`consensus_state_publication_cas_run`) — must return `ADMIT` (artifact +
     selected-chain + producer-source receipts all present and mutually
     binding, durable frontier not behind the bundle). A decision record
     (`consensus_state_publication_decision.v1`) is written to the datadir
     regardless of outcome.
  4. A contained preview validates evidence without installing state. After
     `ADMIT`, the production runtime can call `consensus_state_snapshot_install_activate`
     when the resolved authority is `RECEIPT`, `CHECKPOINT_ROM`,
     `CHECKPOINT_CONTENT`, or `ASSISTED`; otherwise activation stays contained.
     `RECEIPT` independently re-derives the component digests; `CHECKPOINT_ROM`
     binds all components to compiled commitments. `CHECKPOINT_CONTENT` binds
     transparent coins and the header-bound Sapling tip, not full Sprout or
     nullifier history. `ASSISTED` is borrowed state, not sovereign completion.
     The admitted activation uses one `BEGIN IMMEDIATE`
     transaction that clears the reducer-derived logs/deltas, replaces
     `coins`, resets both anchor tables + the nullifier set to activation
     cursor 0 (the bundle must declare complete history; the authority's
     binding scope still matters), streams every coin/anchor/nullifier row
     from the bundle, forces the 8 reducer stage cursors to the bundle height
     (`coins_applied_height = height+1`, `tip_finalize` cursor `= height`),
     sets `COINS_KV_MIGRATION_COMPLETE_KEY` and, for non-assisted tiers,
     `COINS_KV_SELF_FOLDED_KEY`. The assisted tier withholds self-folded and
     records its borrowed-state seam. It clears superseded shielded
     replay/backfill/refold sessions, seeds the tip anchor inside the same
     transaction, and requires exact destination commitments plus
     `H*=served=height` and `coins_applied=height+1` **before** `COMMIT`.
     The durable ADMIT's expected H*/hash is rechecked under that same lock.
     While holding the process transaction lock, it captures a **physically
     restorable prior generation** from the already-open singleton through the
     classified datadir capability with `VACUUM INTO`. It then immediately
     takes `BEGIN IMMEDIATE` and requires the SQLite data-version, total-change
     counter, and file identity to be unchanged before the first cutover write.
     The result is independently reopened/quick-checked and sidecar-checked,
     then the file and parent directory are fsynced — see Rollback below.
  5. **TERMINAL either way** — the process `_exit()`s after printing
     `INSTALLED: -install-consensus-bundle: ...` (exit 0) or a typed
     `REFUSED: -install-consensus-bundle: ...` (exit non-zero). It never
     starts P2P/RPC/frontend services. A subsequent **normal** boot (no
     `-install-consensus-bundle` flag) is required to actually fold forward
     from the installed anchor to tip.
     A rare `COMMIT_OUTCOME_UNKNOWN` refusal does not claim the old or new
     generation won; stop, preserve evidence and reconcile before any retry
     or authorized restoration.
  6. `ACTIVATE` requires the bundle to declare complete genesis-derived
     history: `history_complete=true`, `activation_boundary=0`, zero source
     cursors, and a fold cursor at height + 1. This format gate does not by
     itself independently prove every history row; the resolved authority's
     component bindings and the copy-proof acceptance above remain distinct.

## Independent replay-receipt authority (`-verify-consensus-bundle=PATH`)

A bundle can also `ADMIT`/`ACTIVATE` via an independent replay receipt
instead of (or in addition to) the `CHECKPOINT_CONTENT` authority the
"Known-good" section above exercised. `-verify-consensus-bundle=PATH`
(`engine/composition/src/boot_verify_consensus_bundle.c`) replays the bundle against a
datadir whose own folded tables (`coins`, `sprout_anchors`,
`sapling_anchors`, `nullifiers`) independently re-derive the bundle's
digests, and on success writes `consensus_state_replay_receipt.v1` into that
datadir. Two binding rules make this receipt easy to misuse if skimmed:

- **The receipt must physically live inside the exact datadir that
  `-install-consensus-bundle=PATH` is about to run against** —
  `activate_receipt_authority_available()`
  (`engine/composition/src/consensus_state_snapshot_install_checkpoint_authority.c`) reads it via the
  install target's own `datadir_fd`, not a path argument. Copying the bundle
  without also copying the receipt file leaves the install target on the
  `CHECKPOINT_CONTENT` fallback (or `VERIFIED_CONTAINED`/refused, if that
  fallback doesn't apply).
- **The receipt is bound to the exact binary that wrote it.**
  `rr_verifier_binary_digest()` hashes `/proc/self/exe` at verify time and
  the authority check `memcmp`s it against the digest baked into the
  receipt; a receipt produced by a different build silently fails to
  authorize (no loud refusal — the install just falls through to whatever
  other authority applies). Use **one** candidate binary for every
  `-verify-consensus-bundle` and `-install-consensus-bundle` call in a given
  cutover attempt; rebuilding between them invalidates the receipt and
  requires a fresh verify pass.

Because `-verify-consensus-bundle` must run against a datadir that itself
folded genesis→anchor, and this repo never runs commands directly against a
protected producer datadir, the practical pattern is: `cp -a` the finished
producer datadir once (the receipt-verify step writes into it, which is a
write), verify against that copy, then carry the copy's bundle + receipt
pair together as the portable artifact for every subsequent install call
(copy-prove and, later, live).

## Preconditions (do not start the cutover before all of these hold)

1. **The bundle artifact exists and is admissible.** Re-verify this fresh —
   do not assume it holds from a prior run. Confirm
   `<producer-datadir>/consensus-state-bundle-<anchor>.sqlite` is present
   (currently expected at
   `$HOME/.zclassic-c23-mint-receipt/consensus-state-bundle-3056758.sqlite`)
   and non-empty. The install call re-validates it fully (root/count/supply,
   every anchor tree, nullifier digest) — a bad copy is refused, not accepted —
   but do not spend a copy-prove run on a file that is not even present.
2. **The A3 consumer lane is merged to `main`** — `boot_install_consensus_bundle`,
   `consensus_state_snapshot_install_activate`, and the `-install-consensus-bundle`
   flag wiring in `engine/composition/src/boot.c` / `engine/composition/include/config/boot.h` must be
   on the branch you build. Confirm with
   `grep -n install_consensus_bundle engine/composition/include/config/boot.h` — the field
   and the `boot_install_consensus_bundle()` declaration must both be present.
3. **Gates green on that build.** `make build-only`, `make lint`, and
   `make test-parallel` clean (`test_consensus_state_snapshot_install` in
   particular — it has an ACTIVATE-mode leg that seeds a live progress store
   into the exact `anchor_backfill_gap` wedge shape, proves a tampered bundle
   and a non-`ADMIT` CAS decision both refuse and leave the wedge intact, and
   proves a real `ADMIT` bundle installs atomically and cures it).
4. **`tools/repro_on_copy.sh` supports `--install-consensus-bundle=PATH`** on
   the checked-out tree (this lane's addition — verify with
   `tools/repro_on_copy.sh --help 2>&1 | grep install-consensus-bundle` or by
   reading the script header).

## Known-good

**Status: proven mechanism**, last exercised end-to-end on a copy-proof
fixture — the verb, the chain-binding gate, the publication CAS, the
CHECKPOINT_CONTENT authority path, and the atomic cutover all behave exactly
as designed: no installer defect found, no gate predicate touched. The
node's own `core consensus utxo commitment` recompute and an independent
recompute outside this repo's code both matched the compiled checkpoint
root — the UTXO integrity claim is doubly verified, not self-reported.
Admission (root/count/supply + every anchor tree + nullifier digest
recompute over the artifact) dominates wall time; budget the maintenance
window accordingly for a live cutover. The remaining blocker for the
CANONICAL cutover is not this installer but building the canonical
datadir's own evidence (validated chain state at/above the anchor with
pass records + proven coins authority) — see `self-verified-tip-plan.md`.

## Copy-prove step (mandatory — never live surgery)

Gate on **H\* CLIMB**, never "the install call printed INSTALLED" — that call
proves the install landed, not that the reducer can fold the ~124k blocks from
the anchor to (and past) the live wedge on real bodies. The harness enforces
this by construction: `--install-consensus-bundle` is a **two-phase** run —
phase 1 is the terminal install call, phase 2 is a normal boot with the
existing tip-watch loop — and phase 2 only starts if phase 1's log contains
the literal `INSTALLED: -install-consensus-bundle:` banner and it exited 0.

```bash
tools/repro_on_copy.sh sovereign-bundle-cutover \
  --src=$HOME/.zclassic-c23 \
  --full \
  --expect-climb-past=3176325 \
  --install-consensus-bundle=$HOME/.zclassic-c23-mint-receipt/consensus-state-bundle-3056758.sqlite \
  --deadline=3600
```

Notes:
- `--expect-climb-past=3176325` is the **current live wedge height**, not the
  bundle's own anchor height (3,056,758). The point of this gate is to prove
  the forward fold actually clears the exact height the borrowed-seed path
  got stuck on — re-derive this number fresh from `docs/agent/HANDOFF.md` /
  `z23 dumpstate reducer_frontier` before running; it rots.
- `--full` is required (the forward fold reads on-disk block bodies); the
  harness refuses `--install-consensus-bundle` on a `--light` copy.
- `--deadline` bounds *both* phases: the install call (which should return in
  seconds) and the subsequent tip-watch window. Size it for the expected
  ~30–60 minute forward-fold window (see below) plus slack, not just the
  install call.
- The bundle PATH is resolved relative to `--src` if it lives under the live
  datadir tree (rewritten onto the COPY, same rule `--like-live` uses for
  datadir paths); an absolute path outside any datadir (e.g. the producer's
  own datadir, as in the example above) is used verbatim and is **not**
  copied — it is read directly from its real location, so it must stay
  present and unchanged for the duration of the run.
- This mode never sets `ZCL_DEPLOY_ALLOW_CANONICAL` — the COPY is never the
  canonical datadir, so the install call's canonical-lane containment gate is
  not exercised by copy-prove. That is expected; the live cutover run below
  sets it explicitly.

**Acceptance (all of G-SOV, not just a green exit code):**
1. `H*` climbs strictly past 3,176,325 (or whatever the live wedge height is
   at run time) toward the header tip. Watch via `getblockcount` (the harness
   does this for you) and cross-check `z23 dumpstate reducer_frontier`
   on a live probe of the copy's own RPC port.
2. `coins_applied_height == H* + 1` at every observed step — no rowless span.
   The decisive positive proof in-tree is
   `test_reducer_forward_progress_gate.c` PART-1
   (`ok && found && hstar==N && applied==N+1`).
3. `coins_kv_is_proven_authority() == true` **and**
   `coins_kv_contains_refold_marker() == true` on the copy after the run
   (both markers are set by the ACTIVATE install itself — confirm via
   `z23 dbquery` `SELECT key FROM progress_meta WHERE key IN
   ('coins_kv_migration_complete','coins_kv_self_folded')` or the equivalent
   native `dumpstate` call, not by assumption).
4. **Mirror same-height hash-agree:** cross-check the copy's block hash at
   the independently observed wedge height and again at the copy's final
   climbed tip against an independently checked current, non-wedged oracle or
   mirror. The former 3,176,325 example and fixed ports are historical, not
   evidence of present mirror health.
   A hash mismatch at either height is a hard stop — do not proceed to the
   live cutover.
5. No `download_queue_starved` escalation to `EV_OPERATOR_NEEDED` during the
   climb (`z23 ops debug dash selfheal` / `z23 dumpstate
   condition_engine` on the copy), and no
   finalized row at any height whose own upstream verdict was not `ok=1`
   (`z23 dbquery` over `tip_finalize_log` vs `utxo_apply_log`).

Only a run that clears all five items is a PASS. `test_parallel` green on the
candidate build is a regression floor, not evidence of any of the above.

## Owner-gated cutover (live — only after copy-prove clears every item above)

A green copy proof is evidence, not permission to replace a canonical datadir.
Canonical database replacement, sidecar removal and reindexing require separate
explicit owner authorization under [AGENTS.md](../../AGENTS.md). Diagnose and
record the target, source, proof, service identity and intended effect first.
Use a reviewed, landed build for any authorized live operation.
Do not run a live cutover solely because this document or a copy result says
it is ready.

## Rollback

The installer records a physically restorable prior generation and its locator.
Preserve that evidence and the failed state. `COMMIT_OUTCOME_UNKNOWN` does not
prove whether the old or new state won: stop, inspect the durable result and
reconcile with the owner. Do not automatically retry, replace database files,
delete WAL/SHM sidecars, or roll back. Any canonical state surgery requires
separate explicit owner authorization.

## Standing rule

**`-install-consensus-bundle=PATH` is the ONE install path, not a
one-time cure script.** It is exercised by three overlapping needs, all
through the same code and the same copy-prove discipline documented above:

- **The sovereign cure** (this doc) — install a genesis-derived complete
  bundle to replace the borrowed transparent-only seed and clear
  `utxo_apply.anchor_backfill_gap` permanently.
- **A sticky-escalator ladder rung** — a future rung that needs to re-seed a
  stalled or corrupted node from a known-good, self-derived bundle rather
  than re-deriving from genesis on the affected node itself (faster
  recovery; the bundle is the transportable unit).
- **Boot-restore after a catastrophic local-state loss** — same install call,
  same containment gate, same G-SOV acceptance bar, run against a fresh or
  reset datadir instead of a wedged one.

Any future caller of this mechanism (autonomous or operator-invoked) MUST
still clear copy-prove + all of G-SOV before touching a canonical datadir —
the runtime canonical gate and its provably-empty exception do not replace
copy proof or authorize destructive canonical state changes.
