<!-- Copyright 2026 Rhett Creighton - Apache License 2.0 -->

# Z23 Sync Guide

Copyright 2026 Rhett Creighton. Licensed under the Apache License, Version 2.0.

Use this guide to choose a sync path, prepare its inputs, and inspect the
node's progress toward chain tip (the latest active block). You need a built
`build/bin/z23` and a reachable peer for native peer-to-peer (P2P) sync.
Legacy bootstrap instead needs a synced local C++ `zclassicd` datadir
(the directory holding its persistent node data).

| Path | Input | Current boundary |
|------|-------|------------------|
| 1: native fast | z23 snapshot | Staging; activation contained |
| 2: native full | Peer blocks | From genesis; no snapshot |
| 3: legacy | Local `zclassicd` | Candidates; local validation required |

A snapshot is a saved state payload. The UTXO set contains unspent
transaction outputs. Overlay proofs, swarm piece identifiers, and the
file-service handshake's key derivation function (KDF) use SHA3-256;
consensus block hashes stay SHA-256d (double SHA-256). See the operator map in
[`OVERLAY.md`](OVERLAY.md).

## Canonical Authority Model

Canonical chain state is always **locally validated and evidence-published**.
The only publishable active tip is one that passes the local validation and
evidence gate:

- `chain_advance_coordinator` chooses which input source may provide candidate
  headers or bodies.
- `chain_activation_controller` is the block-connection entrypoint.
- the chain-evidence services (`chain_evidence_persistence_service`,
  `chain_evidence_authority_service`, and `chain_evidence_snapshot`) decide
  whether a tip transition has enough local evidence to publish.
- `chain_state_repository` performs the atomic in-memory/persistent state
  update, and `chain_tip` is the public active-tip publication wrapper.
- `legacy_mirror_sync_service` may fetch candidate data from `zclassicd` and
  request work, but it cannot make `zclassicd` a consensus authority.

`zclassicd` is removable advisory infrastructure that may accelerate bootstrap.
Matching it is not proof of canonical state; diverging from it is not by itself
a reason to rewind or publish a tip. Health/status surfaces must keep
`consensus_authority=local_consensus_validation`; `candidate_*` fields describe
source and trust class only. Any `unsafe_overrides_total > 0` is fail-loud.

---

## Method 1 (native): P2P Fast Sync (~60 s design target, not yet the proven everyday path)

A fresh node downloads a verified UTXO snapshot from another z23 peer,
then catches up the tail via standard P2P. Candidate discovery is automatic:
any peer
advertising service bit `NODE_ZCL23`
(`core/modules/net/include/net/fast_sync.h`)
becomes a snapshot candidate. Caught-up z23 peers also advertise SHA3
block-piece manifests for initial block download (IBD) assist without the
UTXO-export lock cost.
The machinery below is built and code-tested, but Method 1 as coded still
cannot publish: `SNAPSYNC_VERIFYING → SNAPSYNC_COMPLETE` is a false transition
under Phase-0 containment (`core/modules/sync/src/sync_state.c:238-241`).
Whether a fresh z23-to-z23 sync-to-tip has been proven end-to-end on a live
network is acceptance criterion C3, tracked in [`MVP.md`](../quality/MVP.md) with the run
dates and artifact paths for each attempt — read the status there, not here.
Today's proven cold-start is Method 3 below.

```bash
build/bin/z23 -addnode=<z23_peer>
```

What happens:
1. Find a peer advertising `NODE_ZCL23`.
2. Receive a strict v2 UTXO snapshot manifest (protocol/schema version,
   anchor height/hash, serving peer tip, chainwork (accumulated proof-of-work,
   or PoW), UTXO SHA3, byte length,
   UTXO count, chunk size/count, and per-chunk hashes).
3. Download chunks in parallel, verify each chunk hash before import.
4. Verify the FlyClient Merkle Mountain Belt (MMB) proof, then bind it to
   headers this node already validated: the offered anchor hash and chainwork,
   and every sampled leaf (hash, time, nBits, Sapling root, chainwork), must
   equal the local header at that height, and each proof's leaf count must equal
   the challenge length. The chainwork floor runs on the local anchor. This
   proves the offer names a point on our own header chain and that the peer can
   reproduce those headers. A node whose headers have not reached the anchor
   cannot pass; it records no offence, returns to idle and keeps syncing headers.
   A sample that contradicts a hash-committed field is an offence. This does
   **not** bind the peer's UTXO payload to ZClassic consensus; headers commit no
   UTXO or MMB root, so `utxo_root` stays peer-asserted. `zfcproofs` carries each
   sample's `utxo_root` in a trailing section, because the leaf hash covers it;
   only the peer's own MMB commits to that value. A peer whose proof shows no
   fault still has its next offers ignored for 60 seconds, so it cannot loop
   offer, proofs and stand-down.
5. Verify the imported UTXO bytes exactly match the peer manifest's SHA3. This
   is integrity under assisted verification, not a consensus proof.
6. Keep the verified payload in staging. Runtime activation is Phase-0
   contained until one unified installer can atomically bind transparent,
   Sapling, Sprout, nullifier, cursor, log, and provenance state; only then may
   a future assisted mode delta-sync the finality window.

The current peer path is a verification/staging path, not a fresh-deployment
bootstrap authority. A contained activation ends in the typed
`snapshot_sync.activation_unified_installer_required` blocker and cannot enter
`SNAPSYNC_COMPLETE`.

### State offers over the peer link (ZRC-0011 phase 1a)

`zfileaddr`, the peer message advertising a file-service port, carries an
optional **signed state-offer batch** appended after its two-byte port. Each
offer names the bundle's height, its block hash, its
whole-file SHA3, the bootstrap artifact seeding (ROM) chunk-manifest root
the fetch path already serves against, the offering peer's own tip, its MMB
peaks digest and the producing
mint, and is signed with the offering node's durable Ed25519 online identity.
Old and new nodes stay readable to each other: an older peer reads its two
bytes and ignores the rest; a newer peer reading an older message records a
port with no offers.

An offered artifact lives wherever the ROM seed catalog names it —
`<datadir>/<name>` for a root-scanned bundle or `<datadir>/bundles/<name>`
for one found under the datadir's `bundles/` subdirectory — and the offer
producer composes exactly that one path, never a second `bundles/`.

What a consuming node does with them:

- **Freshness is a refusal, not a preference.** An offer more than 576 blocks
  behind the *offering* peer's own tip is refused on parse, so a stale offer
  can never teach a consumer a wrong newest height. A node does not mint such
  an offer either — the same predicate decides both sides. The one exception:
  an offer at exactly the compiled checkpoint height is always fresh, however
  old — the installer already grants that bundle full sovereign acceptance by
  height alone, so the 576-block window does not apply to it.
- **An offer is a claim, never an authority.** The bytes are fetched through
  the unchanged ROM path: every chunk is content-verified against the offer's
  own chunk root *before* it is written, the whole file is SHA3-checked before
  the atomic rename, and the landed file is installed through the unchanged
  install path — checkpoint re-derivation and Sapling-root re-derivation,
  exactly as for a bundle an operator dropped in by hand. Nothing here relaxes
  any of those checks.
- **A bad offerer is scored, not banned.** A bundle that fails verification is
  discarded, its digest refused for the rest of the run, its offerer struck,
  and the next offer tried. The peer is never address-banned: every inbound
  Tor-forwarded peer arrives from one shared loopback source, so an address ban
  for one bad bundle would close the node's whole inbound door.
- **The wait is bounded and loud.** From the first connected peer the node
  keeps doing headers while it waits up to two minutes for an acceptable
  offer. If none arrives it stops waiting and says so, naming the newest height
  any peer offered, through `bootstrap.stale_offers_only` — never a silent
  drop back to genesis.
- **Discovery is capped.** At most four offers per peer per message, sixteen
  retained across all peers, deduplicated on content digest.

Status: `build/bin/z23 ops state --subsystem=state_offer` reports offers seen
and retained, peers offering, the newest height offered, the chosen offer's
height and digest, fetch progress, and the fallback reason once the wait
closes.

Phase 1a moves the bytes over the existing file-service dial, so an onion-only
peer's offer is recorded but not fetchable: the transport has no route to it.
Phase 1b moves the transfer onto the ZRC-0002 peer-link stream, which removes
that limit and makes the transfer resumable across peers.

### zclassic-only serving profile

`-profile=zclassic-only` is intended for power nodes whose job is to sync other
nodes quickly. Today it keeps consensus state, P2P, RPC, FlyClient/MMB proof
serving, and normal block relay; snapshot offer construction and payload serving
remain contained until the `coins_kv` payload-binding gate exists. It does not
start explorer cache prewarming, store/market services, or file-service chunk
manifests (`engine/composition/src/app_context.c:193-206,214-218`;
`engine/composition/src/boot_snapshot_offer.c:232-248,583-598`).
Consensus snapshot export has no file-service profile check. In the offer
worker, reaching the export block requires a non-empty datadir,
`ZCL_PUBLISH_FASTSYNC_ON_BOOT` enabled, and a successful
`snapshot_offer_state_is_sovereign_at` check
(`engine/composition/src/boot_snapshot_offer.c:608-632`). In non-test builds,
the payload-authority check returns false, so no profile reaches that block
(`engine/composition/src/boot_snapshot_offer.c:232-248,375-394`). If reached,
the block attempts export unless `ZCL_EXPORT_CONSENSUS_SNAPSHOT_ON_BOOT` is
exactly `0`; the bound export call also requires reading the sovereign block
hash (`engine/composition/src/boot_snapshot_offer.c:452-473,653-664`). Enabling
fast-sync publication accepts `1`, `true`, `yes`, or `on`
(`engine/composition/src/boot_snapshot_offer.c:108-116`). Block-piece swarm
publication is separate: offer-worker startup has no profile check, but is
deferred in bootstrap receiver mode or when headers lead the active chain by
more than 1000 blocks (`engine/composition/src/boot_services.c:1231-1246`).
The worker attempts block-piece publication on its default path, without a
file-service profile check
(`engine/composition/src/boot_snapshot_offer.c:702`).
Publication requires enough bodies, header lag within the swarm limit, a
non-empty datadir, and a successful active-chain manifest build
(`engine/composition/src/boot_snapshot_offer.c:119-163`). For service-enabled
boot, the Tor startup policy is independent of runtime profile: a real-Tor
build requests onion hosting unless `-no-tor` is set
(`engine/composition/src/app_context.c:132-148`;
`engine/composition/src/boot_services.c:224-226`). That flag is refused on
canonical, soak, and standby lanes
(`engine/composition/src/app_context.c:116-122,167-172`;
`engine/composition/src/args.c:460`).

Full, onion-node, and legacy-compat profiles keep the broader app surfaces. The
explorer profile keeps explorer APIs and cache prewarming but still avoids store
and file-service serving.

---

## FlySync island start

FlySync is an optional start for an empty datadir. It is off by default.
Start the node with `-flysync` to request it. FlySync fetches a state bundle
at a compiled checkpoint and verifies the 28-header window ending there.
It then validates blocks above that checkpoint. The node does not serve
history below the checkpoint. Use another path if you need full history.

If the offer, header-window walk or installation cannot complete within
its bounds, FlySync logs a reason and falls back to normal sync. Later
starts of that datadir continue normal sync. A datadir with existing chain
state cannot use this option.

<!-- claim: symbol-present flysync_island_boot_gate engine/composition/src/flysync_island.c # FlySync start and fallback -->

## Method 2 (native): Full P2P Sync (hours to days)

One field report (WSL2, 2026-11-25) validated from genesis at about 10 blocks/s,
which is days to tip, not hours. Treat "hours" as unproven for a cold node;
use Method 1 with `-fileservice=<peer>` when a peer is known.

Verifying sync from genesis over the standard P2P protocol. No snapshot.

```bash
build/bin/z23 -addnode=<any_peer>
```

Headers → blocks → connect. Scripts/signatures below deferred proof
validation height (h=3,100,000, the latest mainnet checkpoint) are accepted;
full validation runs above that. Background services then re-verify every hash,
signature, and proof end to end.

Use when no snapshot source is available, or as the path toward local
sovereignty. The current end-to-end genesis-to-tip timing/validation claim still
requires exact-candidate proof; see `docs/agent/HANDOFF.md`.

### Per-stage throughput measurement (`sync_throughput`)

The `sync_throughput` registered test group
(`tests/harness/src/test_sync_throughput.c`,
`make t-fast ONLY=sync_throughput`) is a hermetic, in-process benchmark of the
seven functions initial block sync spends its time in: header wire
round-trip, Equihash PoW verify, merkle root computation, structural block
check, header-range planning (`hrs_partition`), flat block-index point
reads, and forward-pass input ordering. Every stage calls the real
production function against a deterministic fixture — no live node, no
network, no canonical datadir — and every timed stage carries teeth (a
mutated fixture must fail with the exact historical reject reason) so a
benchmark of a hollow verifier cannot pass. Budgets are declared in
reference-box units and scaled for the running host's load by
`tests/harness/include/test/test_timing_budget.h`, so a busy machine reports a
smaller margin rather than a false failure. Two throughput fixes measured here
are live in
`engine/services/src/block_index_flat_header.c` and
`engine/services/src/block_index_loader.c`: a batched cursor over the flat
block index (`block_index_flat_cursor_open`/`_read`/`_close`) that pays one
open+verify for a whole range of heights instead of one per height, and a
linear already-sorted check (`block_index_ptrs_height_sorted`) that skips
the forward-pass qsort when a genuine flat file's rows are already in
writer order. Neither changes a consensus predicate or mandatory
verification step, and neither holds a lock while sampling — see the
locking note at the top of `block_index_flat_header.c`. Numbers land in
[the historical sync measurement](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/experiments/2026-09-03-sync-throughput.md).

---

## Method 3 (legacy bootstrap, development only): Import from zclassicd

**This path exists because the native peer network is still small on mainnet.**
It reads data from a synced legacy `zclassicd` (C++) on the same machine to get
developer workstations to tip fast. Its block files, UTXO snapshots, and
height/hash answers seed candidates only — tip publication still requires the
local activation/evidence path (see Canonical Authority Model above). It goes
away once the native peer network is healthy.

Requirements: a local synced legacy `zclassicd` with `~/.zclassic/` (leave it
running — on the operator host it is isolated on P2P 8034 / RPC 8232 while
`z23` owns canonical P2P 8033).

This is the canonical home for the recipe — **two steps, in this order**:

```bash
# 1. Headers FIRST — imports ~3.1M headers in ~60-74 s from the legacy datadir.
build/bin/z23 --importblockindex "$HOME/.zclassic"

# 2. Then a NORMAL boot — legacy import is on by default; it auto-reads/links
#    ~/.zclassic and follows the legacy import path. Opt out with
#    -nolegacyimport. Current shielded-history completeness still gates serving.
build/bin/z23
```

**Trust and limits:** this ordinary recipe is assisted bootstrap, not a
sovereign genesis fold. The normal boot imports the legacy UTXO set near the
legacy tip; it does not rebuild historical anchor/nullifier state from block
bodies and cannot cure a shielded-history gap. When full-history reconstruction
is required, use the sovereign fold below instead of a plain boot.
<!-- claim: symbol-present boot_step_import_legacy_utxos engine/composition/src/boot.c # ordinary boot imports legacy UTXOs unless explicitly disabled -->

Skipping step 1 is a footgun: importing UTXOs without the header import leaves a
~3.1M-header hole (headers=960) and the node pins. The old single-flag forms
(`-cold-import=`/`-fastimport=`) no longer exist. Passing one does **not**
silently no-op: the argv loop prints
`Warning: unrecognized flag '<f>' (ignored) — check spelling or
docs/RUNBOOK.md`
to stderr on every boot (`engine/composition/src/args.c`). It is advisory,
never fatal, so
grep stderr for `unrecognized flag` after any flag change.

**Caveat:** the legacy cold import is slow (a ~12k-block header band backfills
over P2P, and the first boot can latch a transient freeze that needs a restart).
The robust path for a known-good datadir is to copy one onto the target lane.

### Sovereign full-history fold (fresh isolated datadir)

For a sovereign rebuild, including after `-import-complete-shielded` refuses a
source/target height mismatch, use a fresh isolated datadir and these exact
commands. The positional target `node.db` is required: `-datadir` does not
select the `--importblockindex` destination.

```bash
# 1. Import headers into the explicit fresh target, never the default datadir.
build/bin/z23 --importblockindex "$HOME/.zclassic" \
  /path/to/fresh-z23/node.db

# 2. Fold and fully validate every block body offline; expect hours, then exit.
ZCL_FULL_FOLD_FROM_GENESIS=1 build/bin/z23 \
  -datadir=/path/to/fresh-z23 -full-fold -nolegacyutxoimport

# 3. After terminal success, verify normally with legacy UTXO import disabled.
build/bin/z23 -datadir=/path/to/fresh-z23 -nolegacyutxoimport
```

`-full-fold` implies `-nolegacyutxoimport`; stating both makes the trust boundary
explicit. It keeps the legacy block-body links, resets derived state to genesis,
and self-drives all reducer stages offline to the imported header tip.
`ZCL_FULL_FOLD_FROM_GENESIS=1` forces that reset even on a previously seeded
copy. The one-shot exports a sovereign bundle only after full validation, then
exits. Do **not** add `-nolegacyimport` (it removes the body links) or
`-mint-anchor-fast` (it skips the required full validation). Step 3 and the
subsequent service configuration must retain `-nolegacyutxoimport`: the genesis
reset clears `leveldb_utxo_migrated`, so a plain boot can import assisted legacy
UTXOs again. After that boot, verify status, the reducer frontier, and exact
tip-hash parity against `zclassicd` before any service cutover.
<!-- claim: symbol-present leveldb_utxo_migrated engine/composition/src/boot_mint_anchor_reset.c # genesis reset clears the legacy UTXO migration marker -->
<!-- claim: symbol-present importblockindex_cli_mode engine/entry/main_cli_modes.c # positional target prevents default-datadir writes -->
<!-- claim: symbol-present args_arm_fold engine/composition/src/args.c # full-fold disables only the legacy UTXO import and preserves body links -->
<!-- claim: symbol-present boot_full_fold_reset engine/composition/src/boot_full_fold.c # forced genesis reset and offline fold to the imported header tip -->
<!-- claim: symbol-present boot_full_fold_conclude engine/composition/src/boot_full_fold.c # terminal verdict and full-validation sovereign bundle export -->

### Consolidated daily-driver loader (assisted legacy bootstrap)

The deployed path is `-load-snapshot-at-own-height=<PATH>`: it loads a
digest-verified borrowed UTXO snapshot above coins-best and folds forward.
Verify current sync state with `z23 status` /
`z23 dumpstate reducer_frontier`; `docs/agent/HANDOFF.md` holds current
state, never this doc. The snapshot's `anchor_block_hash` must byte-equal
this node's PoW header at the seed height. A wrong-chain anchor fails closed. If
headers have not reached the seed height, the loader
skips the seed and continues normal P2P IBD; a missing anchor below an
already-synced header tip fails closed
(`engine/composition/src/boot_refold_staged.c:1129-1200`). When the seed height
is above the coins-best active-chain window, the loader extends that window
forward to the PoW-proven header tip
(`active_chain_extend_window`, line 1148) instead of FATAL-ing "Run
--importblockindex". The artifact is **release-assisted borrowed state**:
its payload digest authenticates bytes and the header match verifies chain
location. Headers commit the Sapling tree root, but matching a header does not
supply its leaf history or prove a peer's UTXO, Sprout or nullifier state. The **fold-from-checkpoint** path
below (`-refold-from-anchor` / `-load-verify-boot`) folds forward from the
verified compiled checkpoint instead of accepting this loader's borrowed
tip-height seed; making it the cold-start default and deleting the
borrowed-seed machinery is still open work — design
[the historical design](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/work/never-stuck-plan.md), posture `HANDOFF.md`.

### Fold from checkpoint (skip the from-genesis reducer fold)

A **verified** `utxo-anchor.snapshot` artifact (produced offline by the
`-mint-anchor` ceremony, SHA3-bound to the compiled checkpoint) lets a fresh
node skip folding the reducer from genesis. It requires a SOURCE datadir that
already has headers *and* on-disk bodies — the two-step
`--importblockindex` recipe above satisfies this — plus the verified
`<DATADIR>/utxo-anchor.snapshot` file in place:

```bash
build/bin/z23 --importblockindex "$HOME/.zclassic"   # headers + legacy body link
build/bin/z23 -refold-from-anchor                    # or -load-verify-boot to auto-detect
```

What happens:

1. The loader re-seeds `coins_kv` from the snapshot.
2. It checks the compiled checkpoint's SHA3 digest and UTXO count with
   `coins_kv_verify_against_checkpoint`. A mismatch FATALs; it does not fall
   back to a from-genesis fold.
3. On success it forces all eight reducer-stage cursors (`header_admit`,
   `validate_headers`, `body_fetch`, `body_persist`, `script_validate`,
   `proof_validate`, `utxo_apply`, `tip_finalize`) to the checkpoint height.
4. The fold resumes there and climbs only the tail over on-disk bodies:
   `current header tip − checkpoint height` blocks.

The anchor→tip replay canary
(`tools/scripts/replay_canary.sh`) is built around a ~45-minute tail fold on
the present chain length: that is the band its pass/fail bounds are centred on
(300 s floor, 7200 s ceiling — `tools/scripts/replay_canary.sh:128-129`),
not a figure any run has reported here. Method 2's full genesis fold takes
hours longer.

`-refold-from-anchor` is an explicit opt-in flag; `-load-verify-boot` reaches
the same reset automatically on a normal boot when a matching verified
snapshot is present and `coins_kv` is not already the proven authority —
with no snapshot present, or a SHA3 mismatch, the predicate is false and the
current boot path (cold-import seed) runs unchanged.

**This path is transparent-state only.** It marks the Sprout and Sapling
anchor/nullifier history below the checkpoint as empty rather than forging
it, which raises both `utxo_apply.anchor_backfill_gap` and
`utxo_apply.nullifier_backfill_gap` — see
[`docs/RUNBOOK.md`](../RUNBOOK.md) "Shielded-History Wedge" for the cure. The
resulting posture is `release_assisted`, not the `sovereign`
(`coins_kv_contains_refold_marker`) bit — the currently-proven sovereignty
path is the complete consensus-state bundle install,
[`docs/node/sovereign-cutover-runbook.md`](sovereign-cutover-runbook.md).

Rules:
- The import flags **only run on an empty datadir** (or one below the legacy
  tip). They refuse if our active tip already meets/exceeds legacy.
- Legacy data is acceleration only. It must match compiled SHA3 windows,
  runtime windows, local consensus checks, or z23 quorum before it
  elevates the verification level.
- Force reimport after a first run:
  `build/bin/z23 -reimport-utxos -datadir="$HOME/.zclassic-c23"`

The live/default legacy reference is the `zclassicd` systemd user service.
`zclassicd-peer.service` is only the operator-specific example unit committed
under `platform/deploy/examples/`.

### Legacy chain oracle boundary

All direct reads from local legacy `zclassicd` RPC go through
`engine/modules/rpc/include/rpc/legacy_rpc_client.h` for transport and `engine/modules/rpc/include/rpc/legacy_chain_oracle.h` for
typed chain data such as block hashes, MMB leaves, and chainwork. Boot-time MMB
catchup, fast-sync offer construction, FlyClient proof fallback, and the
zclassicd drift oracle share that transport instead of parsing JSON-RPC in
their own service code.

This boundary keeps legacy compatibility behind a small adapter. Assisted
snapshot acceptance still checks the manifest, advertised header proof,
PoW/chainwork, finality policy, and payload SHA3. Those checks do not promote
peer state to sovereignty; background full-history verification must do that.

---

## Verification Layers

Sync methods can reach different verification states. Background services must promote
assisted state only after full-history verification reaches the serving tip and
complete state commitments match. Current checks include:

| Service | What it verifies |
|---------|------------------|
| `bg_hash_verify` | SHA256d of every block header |
| `bg_validation`  | Equihash, ECDSA, Groth16, merkle roots |
| Boot checks      | UTXO count + XOR commitment vs checkpoint |
| Post-import      | SHA3-256 full UTXO set vs hardcoded commitment |

See [`validation/VALIDATION_MATRIX.md`](../validation/VALIDATION_MATRIX.md) for the
full per-stage matrix. Neither that matrix nor this table carries throughput
figures; measured numbers live in [`BENCHMARKS_LOG.md`](../quality/BENCHMARKS_LOG.md).

Self-healing recovery mechanisms (missing UTXO, reorg unwind, wrong block on
disk, stale `coins_best_block`, download stall) are documented in
[`validation/VALIDATION_MATRIX.md`](../validation/VALIDATION_MATRIX.md) → "Sync &
Self-Healing Source Map".

Background validation also repairs a block index that claims `HAVE_DATA` when
the indexed body cannot be hash-verified from disk. The validator pauses at
that exact height, records the existing reducer body-read note, and remains
stop-responsive while the condition engine clears only the false disk claim
and queues the exact active-chain hash from peers. A prior fetch-log row is not
proof of repair; validation resumes only after the replacement body itself is
readable and hash-correct. Persisted cursor reuse likewise requires the
current coverage schema, so missing legacy coverage metadata cannot authorize
a completed walk.

---

## Data Directory

```
~/.zclassic-c23/
├── node.db                  SQLite (UTXOs, block index, node state, wallet)
├── node.db-{wal,shm}        WAL companion files
├── consensus_snapshot.db    SQLite (snapshot under construction or applied)
├── blocks/
│   ├── blk*.dat             Block data (4B magic + 4B size + block)
│   ├── rev*.dat             Undo data for reorgs
│   └── index/               LevelDB block index (legacy / cold-import only)
├── block_index.bin          Optional flat file cache (instant restart load)
├── mmb_leaves.bin           Merkle Mountain Belt leaf cache
├── file_manifest.bin        File-service chunk manifest
├── explorer/                Block-explorer cache (factoids, CSS)
├── tor_data/                Embedded Tor state (unless -no-tor is passed)
├── .cookie                  RPC auth cookie
└── node.log                 Structured event log
```

`node_state` SQLite keys are documented in
[`validation/VALIDATION_MATRIX.md`](../validation/VALIDATION_MATRIX.md) → "SQLite
`node_state` keys".

Finality policy: `ZCL_FINALITY_DEPTH=10`. Heights `<= tip - 10` are treated as
immutable for reorg refusal, snapshot eligibility, rolling SHA3 anchors,
block-window reuse, and diagnostics. Steady-state reorgs of 10 blocks or less
are allowed; 11-block reorgs are refused. IBD can still resolve deeper
competition before a verified immutable anchor is installed. These decisions are
centralized in `core/modules/validation/include/validation/sync_evidence_policy.h`. `COINBASE_MATURITY=100`
remains a consensus spend-maturity rule and does not control reorg depth or
immutable-prefix policy.

Snapshot protocol: z23 peers must speak
`FAST_SYNC_PROTOCOL_VERSION=2` and `FAST_SYNC_SNAPSHOT_SCHEMA_VERSION=1`.
Missing v2 fields, zero chainwork, non-final anchors, missing MMR/MMB roots,
or stale schemas are rejected. Legacy/non-v2 data may still be used locally
for bootstrap acceleration, but it is not verified P2P snapshot sync.

Quorum model: votes are grouped by source class — local z23, local
zclassicd, remote z23 peers. Remote votes are keyed by unique peer and
expire by time-to-live (TTL); rolling-anchor commits require a matching
source-class quorum
when multiple classes are available. Splits halt anchor extension and are
visible
through the quorum/oracle dumpstate surface.

Rolling anchors: runtime SHA3 windows are persisted only for fully immutable
windows with local block bytes present, normal oracle policy, and quorum
approval. On load, runtime anchor files are checksum-, schema-, alignment-, and
continuity-checked against compiled anchors; failures discard the runtime file.

---

## Sync pace

A host that needs the node to use less CPU (the phone app reacting to thermal
status) writes one word to `<datadir>/pace`:

| Word     | Effect |
| -------- | ------ |
| `normal` | Default. Identical to a node that never reads the file. |
| `gentle` | One proof pre-verification worker; the reducer drain sleeps for as long as each round took (at most 250 ms). Below-tip history backfill queues no new body requests. |
| `pause`  | No pre-verification workers; the reducer drain does nothing; gap_fill queues no downloads and history backfill requests nothing; the staged-sync supervisor skips its drains. P2P stays connected. |

The node re-reads the file at most once per second; a missing, empty or
unrecognised file means `normal`. The pace never changes a validation verdict.
`z23 status` reports the applied pace as `pace`, and the `getnodepace` RPC
returns it as `"pace":"gentle"` beside a `body_history` object.

During `pause`:

- Header and body stages stop advancing, so H* holds still. Headers still
  arrive, because the header request chain and message thread live in sealed
  `core/`; the node keeps and stores them but does not validate further.
- Recovery is held. The chain-tip watchdog keeps its stall clock at zero and
  never requests a restart; condition remedies, the blocker escape sweep and
  the sticky escalator (including resnapshot and reindex rungs) do not run. The
  hold lasts two minutes past the end of the pause so detectors see the node
  advancing before they judge it, and the watchdog stall clock restarts from
  the moment the pause ends. Device-pressure conditions (disk full or low, memory
  pressure, segment corruption, clock skew, fsync slowness)
  keep running during the hold, so a long pause cannot let the disk fill or
  memory climb. The peer-floor condition is held, because its witness needs the
  chain to advance and would page about a pause the app chose; the connection
  manager's own dial scheduler keeps redialling below the floor during the hold.
- Synchronous block ingest is not background sync. A block the owner submits
  or mines (`submitblock`, `generate`), an at-tip relay block and every
  compact-block announcement reach `reducer_ingest_block`, which drains unpaced
  and returns its true verdict while the node is paused. A node that is behind
  and paused therefore still does at most one bounded drain burst (up to 2 s)
  per network block; catch-up is not fully paused, only background fetching and
  validation are.

## History backfill

A node that started from a snapshot is usable at the tip while it still
lacks the block bodies below it. By default it fetches them in the
background, which takes days and writes the whole chain to disk.
`-bodyhistorybackfill=` chooses the policy:

| Value | Effect |
| ----- | ------ |
| `throttled` | Default. Requests old bodies only while the download queue has headroom, so tip work goes first. |
| `off` | Requests no old bodies. The census still runs, so the node keeps reporting what it lacks. |
| `normal` | Requests old bodies without the queue headroom limit. |

`z23 status` ends its line with `history=<policy>:<status>`, where status is
`complete`, `incomplete` or `unknown`, and `z23 status --format=json` adds
`history_backfill`, `history_status` and `history_missing` (bodies not yet
proven held). `synced=yes` with `history=throttled:incomplete` means the node
follows the tip and is still downloading history. The `getnodepace` RPC
carries the same facts under `body_history`. `z23 dumpstate body_history`
gives the full census.

<!-- claim: symbol-present body_history_backfill_policy engine/modules/storage/src/body_history.c # one parser for the backfill policy word -->
<!-- claim: symbol-present nc_journey_history_append tools/command/native_command.c # status line history segment -->

`-utxomirror=off` skips the derived UTXO mirror service; the default `auto`
starts it.

<!-- claim: symbol-present ZCL_UTXO_MIRROR_MODE engine/composition/src/boot_runtime_sync_services.c # mirror service start gate -->

## Check sync status

Use `z23 status`, `z23 core sync status`, and
`z23 core sync validation`. The native RPC fallback is
`z23 getblockchaininfo`. Status and state
surfaces include sync phase, local/header/peer heights, immutable height,
snapshot anchor, UTXO root, chainwork/quorum verdict, watchdog state, last
recovery, and active acceleration source where available.

For OOM-kill recovery, memory-pressure diagnosis, and the exact stuck-tip /
nuclear-reset recovery commands (which file list to delete — this node has no
`chainstate/` LevelDB directory; that name belongs to the legacy `zclassicd`
sibling install), see [`RUNBOOK.md`](../RUNBOOK.md) §"Tip Regressed / Stuck on
Wrong Fork" and §"High Memory Usage". After any reset the node re-syncs via
Method 1 or 2 from its configured peers.

---

## Architecture

```
        NATIVE                                   LEGACY BOOTSTRAP
┌──────────────────────┬──────────────────┐  ┌────────────────────┐
│  Method 1: fastsync  │ Method 2: full   │  │ Method 3: from     │
│  z23 peer     │ P2P from genesis │  │ zclassicd          │
│  ~60 s design target │ hours to days    │  │ chainstate → SQLite│
│  (unproven — status  │                  │  │ ~60-74 s headers   │
│  in MVP.md C3)       │                  │  │ then a slow tail   │
│  NODE_ZCL23 + chunks │ headers + blocks │  │                    │
└──────────┬───────────┴────────┬─────────┘  └─────────┬──────────┘
           │                    │                      │
           ▼                    ▼                      ▼
         ┌───────────────────────────────────────────────┐
         │           UTXO SET (SQLite)                   │
         │  1.35M entries · coins_best_block @ tip       │
         └────────────────────┬──────────────────────────┘
                              ▼
         ┌───────────────────────────────────────────────┐
         │        BACKGROUND VERIFICATION                │
         │  bg_hash_verify · bg_validation · checkpoints │
         └───────────────────────────────────────────────┘
```
