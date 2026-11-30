<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# HANDOFF — current state

This maintainer page explains how to re-check hosted-node evidence. It records
no current live observation. Historical handoffs describe their dated runs;
recheck the selected node before acting. Authority comes from
[AGENTS.md](../../AGENTS.md), with work ordered by
[the current plan](../work/FORWARD_PLAN.md#now). The development loop is
[The Z23 way](../THE_Z23_WAY.md); procedure is [Developing](../dev/DEVELOPING.md).

Do not copy heights, peer counts, wallet amounts, soak hours, restart counts
or binary hashes into durable documentation. Retain exact observations in the
existing operator evidence system.

## 0-LATEST

On an assigned operator host, inspect the selected runtime:

```sh
z23 core status brief
z23 ops health
z23 ops state --subsystem=reducer_frontier
make agent-doctor ARGS=--json
```

Check which lane and running executable each result describes. An unavailable
artifact comparison is unknown; a mismatch does not prove the selected
artifact is fresh for the checkout. Keep wallet-bearing status output private.
Use [RUNBOOK.md](../RUNBOOK.md) and [SYNC.md](../node/SYNC.md) for diagnosis.

<!-- claim: symbol-present ops.state engine/composition/commands/ops.def # typed frontier status -->

## Landing and lane handoff (2026-09-11)

The [dated handoff](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/agent/HANDOFF.md)
is historical evidence, including its pending tasks and observations.
The [fleet communications handoff](https://github.com/z23c/z23/blob/c90fcd2b22b730827bf66d20eaedf1b8dce310f8/docs/work/FLEET_COMMS_HANDOFF.md)
records observations from 2026-11-25.
Current integration follows [Developing, section 6](../dev/DEVELOPING.md#6-integrate-and-push-a-coherent-slice).
Inspect `dev land status --seq=N` for the submitted sequence. A queued request
is not publication. A queue rebase can change the prepared commit; proof must
bind the exact candidate and inputs. Reconcile an unknown outcome before retrying.
Check the land status before taking a step. Do not call `dev land step` while
`step.lock` is held.

## How to read the ledgers

Use the existing operator-owned reachability, source-identity, intervention
and soak evidence. Keep these observations distinct:

- Loopback success does not establish external reachability.
- A height difference does not establish hash agreement; compare hashes at a
  common height.
- Process uptime and systemd restart counts do not count operator interventions.
- Isolated test receipts do not establish live-node acceptance.
- Source identity does not prove identical executable bytes.

Inspect the saved evidence and its timestamps; never infer a fresh result from
an old handoff. Status checks do not require installing a watcher or timer.

## Lanes

| Lane | Purpose |
|---|---|
| live | Public daily-driver node; never delete or reindex its datadir. |
| dev | Isolated build/test lane. |
| soak | Long-uptime / weekly evidence lane; do not churn it during development. |

`z23 ops lanes` reports the `zcl.operator_lane.v1` role and restart policy.
`make deploy-dev`, `make deploy-dev-fast` and `make agent-deploy-fast` are
Phase-0 contained: they refuse before service, datadir or generation mutation.

`make lane-health` is a read-only three-lane status check. It reports
lag from the live lane, memory pressure, role readiness and soak-evidence
eligibility. A running soak
lane with `soak_eligible=false` is not earning clean evidence. It also reports
`bootstrapstatus.snapshot_loader`, snapshot seed height and `recovery_hint`.
`make lane-recover LANE=dev|soak` is a read-only planner; its public apply
switches refuse mutation and it rejects the live lane. Do not stop the
reference node or start services as part of orientation. Current service procedures live in
[NODE_SERVICE.md](../node/NODE_SERVICE.md).

<!-- claim: symbol-present ZCL_LANE_RECOVERY_APPLY tools/scripts/lane_recover.sh # public recovery mutation refuses -->

## Operator invariants

Prove recovery on an isolated datadir copy before a live operation. Preserve
canonical state, wallets, identities and verified archives. A successful boot
alone is not chain-progress evidence. Follow the
[shielded-history import and binding rules](../node/shielded-history-importer.md)
and replay consensus-predicate
changes under [CONSENSUS_PARITY_DOCTRINE.md](../CONSENSUS_PARITY_DOCTRINE.md).
Record restarts, unit changes and binary replacements in the existing
intervention evidence; recording an intent does not authorize the operation.

[Transaction laboratory](../quality/TRANSACTION_LAB.md) and
[live transaction demonstrations](../quality/LIVE_TRANSACTION_DEMONSTRATIONS.md)
separate isolated proof from broadcast authority.

## MVP status

[MVP.md](../quality/MVP.md) and `z23 milestone` own acceptance criteria and
member evidence. A passing `make mvp-verify` member supports a status change;
process uptime does not establish soak acceptance. Use `make soak-evidence-report`
for the recorded soak evidence.

<!-- claim: symbol-present mvp-verify Makefile # acceptance verifier -->

## Pointers

- [Current work](../work/FORWARD_PLAN.md#now)
- [Agent traps](AGENT_TRAPS.md)
- [Copy-first recovery](../TENACITY.md)
- [Sovereign cure design](../work/self-verified-tip-plan.md)
- [Cutover and revert](../node/sovereign-cutover-runbook.md)

History remains available with `git log --follow -- docs/agent/HANDOFF.md`.
