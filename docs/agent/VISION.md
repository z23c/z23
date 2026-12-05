<!-- Copyright 2026 Rhett Creighton - Apache License 2.0 -->

# Development system vision

The [North Star](../../README.md#north-star) says what Z23 is for: software
made for you, not imposed on you. This page says how Z23 is built and grown by
people and AI agents together, and what the development system is converging
on. Each section states the target and what exists on `main` today.

Commands: `discover.wiki`, `lab.run`, `lab.test`, `code.kpi`

## The mission

*Own your money. Command your machines. Build your world. Then share the
fire.* **Your Personal Compute Network** brings those four pillars together.
Connect the devices you own, put spare CPU to work on parallel builds, tests,
and AI runs, and keep your code, data, and decisions under your control. The
owner chooses which AI to use. Each pillar has a way to measure progress and
a gap to close.

| Line | What it is in Z23 | Number to watch | Next gap |
|---|---|---|---|
| Own your money | Verify ZClassic with your own full node and keep custody through its shielded wallet. Consensus, custody and node health always come first. | `z23 milestone`: MVP criteria met, out of 8 | Qualify all [MVP criteria](../quality/MVP.md), including the sustained soak and exact parity |
| Command your machines | Pair and join devices, read their live vitals, and direct development jobs to authorized peers. The three verbs below give AI clients one command registry. | [Fleet scorecard](../work/FLEET_SCORECARD.md) and engines `z23-engine-unit --list` can drive | Qualify automatic CPU balancing across device classes, including Mac, Windows, and phone parity. Add Astra and Kimi rows. |
| Build your world | Use idle compute for parallel build and test jobs. [One file is the unit](#one-file-is-the-unit) from lab file to plugin, Commons package, and reproduced result. | Lab files promoted to signed plugins with `lab.promote` | Count promotions and reproductions on another node. Extend pooled compute to AI runs. |
| Share the fire | Share apps and receipts peer to peer. Give newcomers a first app and starter cards drawn from the lab's own backlog. | Commits that credit an outside contributor with a `Contributed by` line | Qualify an independent app journey and deliver the starter cards and history-based leaderboard as `lab` commands |

<!-- claim: symbol-present lab.promote engine/composition/commands/lab.def # live lab-to-plugin leaf -->
<!-- claim: symbol-present fleet.join engine/composition/commands/fleet_enrol.def # add a machine to the fleet -->
<!-- claim: symbol-present ops.mesh.pair.plan engine/composition/commands/ops.def # machine pairing -->
<!-- claim: symbol-present fleet.vitals.table engine/composition/commands/fleet.def # live machine vitals -->
<!-- claim: symbol-present dev.fleet.job engine/composition/commands/dev.def # development jobs on authorized peers -->
<!-- claim: symbol-present zcl_native_handle_app_publish tools/command/native_app_publish_command.c # peer-to-peer app publication -->

## The 1000x Killer-App Vision

The North Star is one self-contained, zero-dependency C23 binary that lets
people own money, create software, reproduce it independently and reward its
authors. The multiplier comes from the four pillars working together:

```text
+------------------------------+  +-------------------------------------+
| Sovereign Shielded Money     |  | Self-Evolving P2P C23 Software      |
| ZClassic node + wallet + Tor |  | Factory: source/package swarm, AI   |
| Transparent + shielded keys  |  | wiki / lab / card, repeatable builds|
+---------------+--------------+  +------------------+------------------+
                |                                    |
                v                                    v
        +-----------------------------------------------------+
        | ONE SELF-REPRODUCING C23 BINARY                       |
        | build -> verify -> share -> reproduce -> reward      |
        | P2P work / review / reproduction / patronage receipts |
        +-----------------------------------------------------+
                ^                                    ^
                |                                    |
+---------------+--------------+  +------------------+------------------+
| Zero-Dep Native              |  | 100-Year Hash-Only Post-Quantum     |
| Cross-Platform GUI           |  | Verification: FIPS 205 SLH-DSA +    |
| Linux / macOS / Windows      |  | SHA3, exact source identity         |
+------------------------------+  +-------------------------------------+
```

The target replaces centralized cloud, registry, app-store and corporate
software gatekeepers with locally controlled tools and independently checked
peer evidence. The Commons would carry content-addressed source and packages;
deterministic local and cross-architecture builds would let receivers verify
each target's outputs. Humans and AI agents would use the same open economic
loop to build, review, reproduce and reward software.

**Architectural target:** self-reproduction means receiving an exact source
and toolchain closure, rebuilding locally and sharing independently verified
results. It does not authorize autonomous edits, execution or spending.
`HASH_PQ_ONLY` means FIPS 205 SLH-DSA and SHA3 for new authentication and
source verification: zero new ECC and zero lattice. It leaves existing ZClassic
consensus unchanged. “100-year” names a design horizon for durable verification, not a
proven security lifetime or a claim that existing shielded money is
post-quantum. Zero dependency and native GUI parity across all three desktop
platforms are end-state goals, not blanket release qualifications.

**Verified scope on `main`:** the bounded command and proof primitives
identified by the claim markers below are the evidence baseline. The mission
table, three verbs and factory section distinguish those primitives from
open work, including cross-host proof transport and durable quarantine.
They do not establish an end-to-end self-reproducing binary, universal
cross-architecture reproducibility, complete GUI parity or a deployed
patronage economy. Verify a release against its exact source and receipts;
the four-pillar diagram describes the destination.

## The idea

Every piece of work is **one file and an oracle**. The file runs against
reality in milliseconds, and the result is kept as a signed receipt that any
node can reuse. Everything else follows from that.

The repository measured this before it was a principle:
[the historical flash unit record](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/agent/FLASH_UNIT.md) recorded agents finishing 0 of 10 multi-file
tasks and 2 of 2 single-file tasks with a pinned test. Small context, one
oracle and immediate ground truth are what make an agent reliable and cheap.

## Three verbs

An agent arriving at any node needs three verbs:

| Verb | Question it answers | Today |
|---|---|---|
| `z23 wiki` | Where is it? One nested tree of docs topics, commands and lessons. | `discover.wiki`, `discover.read` |
| `z23 lab` | Does it work? One C23 file, compiled and run confined, JSON result and receipt. | `lab.run`, `lab.test`, `lab.show` |
| `z23 card` | What should I do next? A task sized to the model taking it. | `work.list`, `work.show`: board cards (`z23 card`, `z23 card show <id>`); lab cards carry `lab_file`, `cases`, `token_budget` |

The CLI and the MCP server are two views of one command registry with one
JSON envelope. Claude Code, Codex or a person at a terminal receive identical
answers; harness adapters stay thin and replaceable.

## One file is the unit

New capability grows along one path, not into the core binary:

```text
lab file  ->  plugin  ->  commons package  ->  reproduced result
```

- A file that passes its oracle becomes a signed plugin without a rewrite.
  Target: a one-shot plugin kind (interface 2) that runs the installed,
  signed executable once per call through the same confined runner as the
  lab, so a plain `main` reading stdin and writing stdout is already a plugin.
- A product is a set of one-file plugins, each with its own cases.
- The core (consensus, custody, network) stays small and sealed; the
  repository's capability grows while the core does not.

## Receipts are shared memory

Every lab run, test group and landing yields a receipt keyed by the hash of
its exact inputs. An agent looks up a result before computing it, first on its
own node, then on peers. This is how agents share work without a central
server: Z23 is peer to peer and permissionless, with no signup, and each node
runs its own Z23.

## Decentralized P2P software factory

To build C23 software asynchronously across untrusted machines and many AI
models without collapsing into rebase storms or trust bottlenecks, the factory
separates three cryptographic roles:

1. **Propose (async, untrusted models).** Stateless workers consume bounded,
   content-addressed context capsules (`vcs_zcode_agent_context_v1`) and emit
   patches inside canonical path scopes (`vcs_zcode_write_scope_v1`), never
   holding node custody or landing authority.
2. **Prove (deterministic P2P verifiers).** Independent verifiers key every
   build and check by its complete input closure (`vcs_component_proof_key_v1`).
   Caller obligations bind a callee's exported `contract_root`
   (`vcs_component_contract_root`) rather than its private implementation, so
   private edits reuse caller proofs (`vcs_proof_admission_run`). Verifiers
   sign tickets into per-issuer MMR logs.
3. **Admit and quarantine (quorum policy, zero relay trust).** Receivers enforce
   independent-signer quorum and candidate-domain exclusion locally
   (`vcs_proof_reuse_decide`). In the receiver library today, any issuer
   signing conflicting tickets or checkpoints yields a compact, self-verifying
   fraud proof (`zcl.proof_equivocation.v1`) that another in-memory receiver
   can verify standalone and ingest to quarantine that issuer immediately
   without history sync. Cross-host P2P transport gossip and durable
   CAS/store-rebuild survival across restarts are tracked separately (deployed
   quarantine acceptance requires receipt of proof bytes on another host,
   exclusion from reuse, and the same decision after store rebuild).

<!-- claim: symbol-present vcs_zcode_agent_context_validate contexts/commons/modules/vcs/include/vcs/zcode_agent_context.h # bounded context capsule -->
<!-- claim: symbol-present vcs_zcode_write_scope_overlaps contexts/commons/modules/vcs/include/vcs/zcode_write_scope.h # disjoint write-scope predicate -->
<!-- claim: symbol-present vcs_component_contract_root contexts/commons/modules/vcs/include/vcs/proof_ticket.h # interface contract identity -->
<!-- claim: symbol-present vcs_proof_admission_run contexts/commons/modules/vcs/include/vcs/proof_admission.h # contract-bounded proof reuse -->
<!-- claim: symbol-present vcs_proof_equivocation_verify_wire contexts/commons/modules/vcs/include/vcs/proof_reuse.h # standalone fraud-proof verification -->
<!-- claim: symbol-present vcs_proof_receiver_export_equivocation contexts/commons/modules/vcs/include/vcs/proof_reuse.h # portable fraud-proof export -->
<!-- claim: symbol-present vcs_proof_receiver_ingest_equivocation contexts/commons/modules/vcs/include/vcs/proof_reuse.h # peer quarantine ingest -->

The remaining bottlenecks on the path from today's tree to that target are
structural, not more post-hoc gates: cross-host relocatable TU compilation
without host-cwd leakage ([separate-verifier.md](../work/separate-verifier.md)),
signed capability-scoped write envelopes enforced before build admission,
blob-hash memoization of file-local lint gates, and structured failure receipts
that feed directly back into async repair capsules.

## Cards sized to the model

A card names one file, its cases and a budget. Most cards should be small
enough for the fastest, cheapest model to finish. Lab cases provide test evidence;
every change still requires non-author review. Volunteers
take cards from any node and return receipts.

## The binary always improves

No command tier is frozen or hidden. Every leaf has a quality measure on the
scoreboard (`z23 code kpi`), and the weakest leaves become the next cards.
Floors in `tools/lint/kpi_floor.txt` only tighten. Deleting code while every
oracle still passes counts as progress.

## Nothing private in the loop

Every step a maintainer performs (landing, release, cleanup) is a `z23`
command, not a host script. A release ships the command-line binary and its
documentation together, so `z23 wiki` and `z23 lab` work on any installed
node, not only inside a checkout.

## How progress is measured

| Measure | Target | Today |
|---|---|---|
| New agent to first useful result | under 1 minute, three commands | not measured |
| Lab compile and run, warm | under 300 ms | 135 ms on a build host |
| Small-model card completion | above 80% | not measured |
| Tokens per landed card | falling | not measured |
| Duplicate helper bodies | falling | tracked by `check-kpi-floor` |

## Where this stands

Not the agent start. The contract is [`../../AGENTS.md`](../../AGENTS.md).
The one loop is [`../THE_Z23_WAY.md`](../THE_Z23_WAY.md). The work order is
[`../work/FORWARD_PLAN.md`](../work/FORWARD_PLAN.md). Lab procedure is
[`../dev/LAB.md`](../dev/LAB.md). `plugin.call` and `lab.promote` are
current leaves. Completion rate and tokens per card are not measured.
