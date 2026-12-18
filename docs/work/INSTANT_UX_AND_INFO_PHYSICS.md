<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Instant UX and Information-Physics Architecture

Role: `DESIGN`. Owner direction recorded on 2026-12-06. This note sets out the
first-principles latency and recomputation laws for making both Z23 user
experience and Z23 build/landing throughput feel instant, while keeping full
cryptographic verification and consensus sovereignty intact.

## Core thesis: minimize information movement and wasted work

Users experience **latency**, not batch throughput. Developers and autonomous
agents experience **feedback-loop latency**, not peak CPU utilization. Viewed
through information physics (causal dependency cones, deterministic content
identity, and minimum-information deltas), almost every multi-minute wait in
either the wallet or the build/land pipeline comes from one of four avoidable
losses:

1. **Destroying valid work on unrelated failures** (recomputing pure functions
   whose inputs did not change).
2. **Serializing disjoint causal cones** (making independent subsystems wait in
   one global line).
3. **Late discovery of cheap 1-bit facts** (waiting 900 seconds in a shared
   proof queue to discover a 1.5-second compiler warning).
4. **Polling and cold-start waiting in the UI** (forcing a user to stare at
   blank or searching states when cached truth and incremental push deltas
   already exist).

---

## Part 1: Instant User Experience (`<16 ms` First Paint, `<100 ms` Live State)

The pure-C23 wallet (`apps/z23wallet/`) already removes heavyweight runtimes
(under 448 KiB on Windows with native Win32/X11/Cocoa rendering and full
24-word recovery phrase support). To make it feel genuinely instant on every
launch and every action:
<!-- claim: file-present apps/z23wallet/z23wallet.mk # standalone C23 wallet build -->

### 1.1 Zero-millisecond Frame-1 paint from a signed local view cache

- Persist a non-secret, locally authenticated UI view snapshot (last synced
  height, last confirmed balances, last address roster, last backup-written
  fingerprint, last node status) inside the wallet's private state folder.
- Render the cached view immediately on frame 1 with a subtle freshness marker
  instead of flashing `"Looking for your node..."`, then reconcile seamlessly
  when the live node answers.
- Never persist private keys, seeds, recovery words, or RPC credentials in the
  view cache.

### 1.2 Replace HTTP polling with a push delta stream

- Polling JSON-RPC over loopback HTTP on a fixed timer adds artificial delay
  between an incoming transaction, faucet drip, or new block and the screen
  updating, while repeatedly serializing unchanged state.
- Expose a lightweight local push channel (event stream or long-poll delta
  feed) from the node so the wallet receives only state transitions (new tip,
  new mempool tx, balance delta, scan progress) within milliseconds of arrival.

### 1.3 One-icon self-booting node and wallet with silent A/B updates

- Opening the wallet should be a single action: if the local node service is
  not running, the wallet silently ensures it is started and displays clear,
  honest startup progress without spawning terminal windows or asking the user
  to juggle separate daemons.
- Keep testnet switching (`Edit -> Wallet connection -> Use public testnet`)
  and one-click PoW-rate-limited public faucet drips self-contained so users
  can try shielded transactions without local miners or extra background tools.
- Stage verified, signed release binaries into an inactive slot and perform an
  atomic A/B swap on next clean restart so upgrades never interrupt active use.

### 1.4 Minimum-information first-run bootstrap

- Downloading and replaying an entire multi-gigabyte chain history before a
  new user can see a receive address or verify a recent balance violates
  minimum-information transfer.
- Combine compact header sync, verified checkpoints, and targeted note
  scanning so a fresh wallet can generate addresses, receive funds, and show
  live status in seconds while full sovereign verification folds silently in
  the background.

---

## Part 2: Instant Builds and Landing Throughput

### 2.1 Content-addressed object reuse without whole-epoch quarantine

- Every compiled translation unit is a pure function of its preprocessed
  source, compiler identity, and flags: `obj_key = H(preprocessed_tu, cc, flags)`.
- When one translation unit fails to compile or link, its failure carries zero
  causal information about the other 3,000+ valid translation units.
- Quarantine or invalidate only the failing translation unit's key, never the
  entire verified object cache. On Windows release builds, preserving healthy
  objects turns a 30+ minute cold rebuild after a 1-line fix into a sub-minute
  delta compile and link.

### 2.2 Parallel proof of disjoint causal cones

- Standalone applications such as `apps/z23wallet/` and `apps/z23faucet/` link
  neither `core/` nor `engine/`. Their transitive build and test dependency
  cones are mathematically disjoint from node/consensus/engine changes, meaning
  edits in disjoint cones commute (`A o B == B o A`).
  <!-- claim: file-present apps/z23faucet/Makefile # standalone C23 testnet faucet -->
- Instead of serializing all submissions through one global proof train, prove
  disjoint cones concurrently across available builder hosts and fast-forward
  merge with a fast tree-commutation and manifest verification check.
- Preserve strict serial ordering whenever two changes touch overlapping
  dependency cones, shared headers, or consensus/custody boundaries.

### 2.3 Two-second cross-target pre-flight at queue admission

- Cross-compiler and cross-OS breaks (for example, Clang `-Wvla` or Windows
  GCC `-Werror=type-limits` and `-Werror=maybe-uninitialized` regressions
  introduced on Linux-only runs) are cheap 1-bit facts measurable in ~1-2
  seconds on changed translation units alone.
- Detecting them only after a 10-15 minute proof train creates a ~600x latency
  amplification and blocks every submission behind the bounced train.
- Run a bounded syntax/warning pre-flight (`clang -Wvla -fsyntax-only` and
  cross-target `x86_64-w64-mingw32-gcc -Werror -fsyntax-only` on changed `.c`
  files only) at submission/receive time so cross-target breaks fail fast
  before consuming queue slots.

### 2.4 Proof-reuse verification by Merkle content identity

- Extend the warm translation-unit cache and verdict Merkle accumulator
  (`CERTIFIED_DEVELOPMENT_PLAN.md`) so every passing test group records the
  exact content hash of its transitive source and fixture closure.
- Skip re-running test groups whose input closure hash is unchanged and backed
  by a valid signed verdict, focusing wall-clock budget strictly on the
  affected causal cone.

---

## Sequencing and ownership

1. **Build/land plane (highest leverage first):**
   - Preserve healthy content-addressed objects on single-TU build failure
     instead of whole-epoch quarantine.
   - Add 2-second cross-target `-fsyntax-only` pre-flight on changed TUs at
     queue admission.
   - Enable parallel proof + commutation merge for provably disjoint cones
     (starting with `apps/z23wallet/`, `apps/z23faucet/`, and `docs/`).
2. **Wallet UX plane:**
   - Signed local Frame-1 view cache in `apps/z23wallet/`.
   - Local push delta stream from `z23` replacing fixed-interval HTTP polling.
   - One-icon auto-booting node lifecycle and atomic A/B signed release swap.
   - Fast compact bootstrap ahead of background full-history folding.

See also [Certified development plan](CERTIFIED_DEVELOPMENT_PLAN.md),
[Forward plan](FORWARD_PLAN.md), and [Wire compile cache](WIRE_COMPILE_CACHE.md).
