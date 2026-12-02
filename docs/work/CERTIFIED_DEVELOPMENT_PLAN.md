<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Certified development

Role: DESIGN. The owner set this direction on 2026-12-01. The page is the
target and the order of travel, not an execution queue: each slice lands on
its own evidence through the native land queue. Every number is a dated
measurement with the command that reproduces it. Nothing here routes work to
a model; a note that does is stale on arrival.

## The model

Development is a replicated state machine with certified transitions. The
node already does this for money. The same abstractions apply to the tree.

| Chain | Development |
|---|---|
| state | the tree, content-addressed from path to blob |
| transaction | a commit: parent root to new root |
| validity predicate | the gate set the change requires |
| certificate | a signed proof receipt keyed by input hashes |
| validators | qualified signer keys, one per host and one per agent |
| finality | `main` advances to a root only when certificates cover every gate the policy requires for that change |

`main` becomes a chain of certificates. Any host checks its history in
logarithmic time per landing and reproduces every byte. A branch is a fork;
landing is finalizing one.

## Why: the loop as measured on 2026-12-01

Reproduce every line with `z23 dev land stats`.
<!-- claim: symbol-present dev.land.stats engine/composition/commands/dev.def # the leaf each number below comes from -->

- Service time: a landed row took median 720 s, p90 1136 s, over 24 h.
- Queue wait: median 157 s, p90 1633 s.
- First pass: 77 of 100 notes landed on their first row (126 notes); the rest
  paid the whole cycle again. 23 of 49 rows that day were resubmits.
- Failures: 122 per mille against the 50 target. Half were one environmental
  step, a network fetch inside the proof.
- The proof slot was 36 percent busy. Capacity is not the constraint; service
  time and retries are.
- No proof started warm, because the proof path trusts only what the slot
  built itself.
<!-- claim: symbol-present dp_warm_verifier_qualified tools/dev/dev_proof.c # the one rule both warm start and lane receipts need -->

First-pass yield and lead time are not yet reported by any leaf. Slice 1 adds
them so the hand measurement is retired, not repeated.

## Principles

1. **Trust by signature, not location.** A receipt is believed for its
   signer's qualification, never for the host that built it. Quorum is per
   risk class: one signer for documents, k-of-n for consensus and custody.
2. **Content-address everything.** A tree MMB over path and blob, an input
   hash per gate, a toolchain identity. A proof is then a Merkle diff:
   unchanged subtrees reuse signed receipts, so a document change proves in
   seconds and a code change proves its delta.
<!-- claim: file-present core/modules/chain/src/mmb.c # the structure, already in the consensus code -->
3. **Event-sourced and async.** Agents emit signed intents (claim, propose,
   review, land request). The fleet emits signed events (landed, failed with
   its gate, conflict, stale). State is a fold over that log. An agent
   submits a receipt and moves on; the event wakes its session.
4. **Agents are identities.** Every agent holds a key and a role. One writer
   per component is a lock in the ledger. Review by a non-author is two
   distinct keys. Telemetry is keyed on the agent, so no vendor is a
   category again.
5. **Learn from evidence, not notes.** Every outcome is a leaf in an
   evidence MMB. Lessons are a view derived from it, failures grouped by gate
   and path. The facts table keeps only verified structural rules.
6. **Hermetic by construction.** Every gate declares its inputs. An
   undeclared input, such as the network, is refused rather than retried.
7. **Scope every lifetime.** Scratch for one call comes from the reply's
   frame: `zcl_reply_alloc` hands it out and the kernel collects it when the
   reply is freed, so a handler allocates and writes no `free`, on any
   return path. Memory that must outlive the call keeps an explicit owner,
   a store, which releases it where it releases its own. A loop scopes
   its per-item scratch with a mark taken inside the loop body and
   released at its end; the memory is handed out again, a mark is spent
   by its release, and one collected early is refused before anything is
   touched, so scopes nest without a lifetime walked by hand. The
   `raw-free` ratchet counts every `free` in the handler layer and only
   goes down.
 <!-- claim: symbol-present zcl_reply_alloc engine/modules/kernel/include/kernel/command_registry.h # the reply owns a scratch frame -->
 <!-- claim: symbol-present zcl_frame_free platform/modules/base/include/base/frame.h # one release point per frame -->
 <!-- claim: symbol-present zcl_frame_mark platform/modules/base/include/base/frame.h # a loop scopes its per-item scratch -->
 <!-- claim: gate-passes check-hardening-ratchet # raw-free rows only shrink -->

## What stays

Proof before integration: consensus and custody forbid land-then-revert.
Exact receipts. One pusher of `main`. No slice below removes a gate. They
move gates to where the bytes are warm and trust them by rule.

## Layers

| Layer | Holds | Already in the tree |
|---|---|---|
| L0 identity | host and agent keys, registered and revocable | the hybrid release signer; the board's signatures |
| L1 addressing | tree MMB, per-gate input hashes, toolchain id | the MMB; the impact rules that map a change to groups |
| L2 certificates | the receipt schema; an MMB over receipts | the proof signer; the receipt ledger |
| L3 policy | change class to gates and quorum, as data | nothing yet |
| L4 integrator | verifies, rebases, proves the uncovered delta, pushes | the queue and its measured reading |
| L5 agent protocol | signed intents and events; the bounded orient read | the brief; the mind; the wiki |
| L6 intelligence | a hash-addressed oracle; lessons derived from evidence | the resident mind; the wiki |

<!-- claim: symbol-present zid_hybrid_release_verify contexts/wallet/modules/zid/src/zid_hybrid.c # L0: Ed25519 and SLH-DSA, both required -->
<!-- claim: symbol-present fleet.board.post engine/composition/commands/fleet_board.def # L0: every board post is signed -->
<!-- claim: file-present cognition/controllers/include/controllers/agent_impact_rules.def # L1: the change-to-groups map -->
<!-- claim: symbol-present dev.proof.signer engine/composition/commands/dev.def # L2 -->
<!-- claim: symbol-present fleet.receipt.append engine/composition/commands/fleet.def # L2 -->
<!-- claim: symbol-present ZCL_BRIEF_THROUGHPUT tools/command/native_devagent_brief.h # L5: the orient read carries the loop's health -->
<!-- claim: symbol-present dev.fleet.mind.ask engine/composition/commands/mind.def # L6 -->
<!-- claim: symbol-present fleet.wiki.find engine/composition/commands/fleet_board.def # L6 -->

## Slices, in dependency order

Each lands alone and leaves the tree working.

| # | Slice | Done when | Status on 2026-12-01 |
|---|---|---|---|
| 1 | Telemetry at orient | `lab brief` carries the 24 h throughput, and `dev land stats` reports first-pass yield and lead time | landed 2026-12-02 |
| 2 | Hermetic proofs | every proof step declares its inputs and none opens the network | measured, not started |
| 3 | Receipt schema | the proof emits a receipt per gate with its input hash, verdict and log hash; receipts append to an MMB whose root is published; nothing consumes it yet | not started |
| 4 | Keys and policy | a qualified signer set and the per-class gate and quorum table live in a `.def`; the integrator accepts a qualified receipt | not started; the land-path design slice owns the first trust rule |
| 5 | Lane proofs | a lane proves its delta warm and signs; the queue becomes the integrator and runs only the uncovered gates | not started |
| 6 | Agent identities | claims and reviews are signed; the board is the event log; events wake sessions | not started |
| 7 | Evidence MMB | the wiki is a view over signed outcomes | not started |

The receipt of slice 3 carries the base root, the candidate root, the
toolchain identity and the signer. Slices 3 and 4 are independent of the
queue path and can land while it is being redesigned.

## Decision rules for any agent

- A change that makes `main` believe a location instead of a signature moves
  against this design.
- A new gate declares its inputs in the same change.
- A handler writes no `free`: its scratch comes from the reply's frame.
  A new `free` in the handler layer moves against this design; lower a
  `raw-free` row instead.
- Replace a note that names a model, a host or a tier as the reason for a
  decision with a measurement, or delete it.
- Measure before and after with `z23 dev land stats`. A slice that moves
  neither service time, first-pass yield nor lead time is not a win.
- Escalate only for consensus or custody risk, a destructive production
  action, a spend, or an assertion that would need weakening.

## Related

- [Developing](../dev/DEVELOPING.md): the procedure this design upgrades.
- [C23 development-loop performance ledger](../dev/C23_DEV_LOOP_PERFORMANCE.md):
  the frozen benchmark and build profiles.
- [ZRS1 hybrid release signature](PQ_HYBRID_RELEASE_SIGNATURE.md): the signer
  L0 reuses.
- [Forward plan](FORWARD_PLAN.md#now): the work order these slices join.
