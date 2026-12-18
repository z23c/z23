<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Native landing and historical train observations

Not a second queue. The contract is [`../../AGENTS.md`](../../AGENTS.md).
The one loop is [`../THE_Z23_WAY.md`](../THE_Z23_WAY.md): lane, brief,
verify, review, land. Landing procedure is
[`../dev/DEVELOPING.md`](../dev/DEVELOPING.md#6-integrate-and-push-a-coherent-slice).
This page records route boundaries and historical train measurements.

## Current route

Eligibility is the command schema, the source-qualified executor, local
receiver policy, the exact proof receipt, and native queue state. A board
post or a worker identity cannot replace any of them. The catalog names
submission, status, bounded stepping or driving, and exact-pair publication
attachment. Run heavy proof through `devbuild --wait`. Retain native locks
and repository presets. No permanent lead is required: an authorized worker
can take an eligible transition after confirming current ownership. Queue
order and leases stay native state. Landing does not start a resident proof
watcher. Keep services, timers, coding timers, watchers, and development
nodes disabled unless the operator authorizes them. A missing driver is a
diagnostic, not permission to install a background service.

## Exact acceptance and recovery

- Fetch and record the current `origin/main`. An eligible receipt binds the
  exact candidate and advertised base; a moving base requires native
  revalidation. Source or compiled-catalog ambiguity must refuse.
- Validate signatures under local trust policy, licensing, the clean landing
  tree, generated artifacts, and the exact complete receipt. A successful
  process exit, cached summary, or queued request is insufficient.
- Preserve every unrelated queue item, dirty checkout, active lease, and
  canonical node. Do not remove locks or change thresholds to force progress.
- A push with an unknown outcome must be reconciled against the remote before
  any retry. Never redispatch an unknown push or bypass the pre-push hook.
- After publication, independently verify the exact remote `origin/main`
  identity and report the candidate, any native integration commit, receipts,
  and refusals separately.

Generated-artifact reconciliation and vendor qualification belong to the
native implementation and its gates. Regenerate through the owning targets;
do not hand-merge competing generated catalogs or copy another lane's build
outputs. Native lane preparation copies qualified prerequisites onto
independent inodes; hardlinks would alter shared inode metadata and disturb
other exact proofs. Preserve a partially prepared lane on refusal and report
its observed state rather than deleting it.

The local filesystem landing queue does not establish a complete decentralized
signed-commit promoter. Planned commuting tickets or fleet protocols are not
permission to skip a dimension; only implemented receiver admission can accept
exact reusable evidence.

The historical [commuting-ticket proposal](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/archive/COMMUTING_TICKETS.md)
proposed a signed PASS per complete test-group input closure, keyed by source,
toolchain and harness. It is not an admission contract. A reduced or stale
compiled catalog cannot define the complete group universe. Source, toolchain,
harness, isolation, selection and receiver policy all remain part of exact
admission; a signature or key alone does not prove correctness or eligibility.
Documentation may affect generated inputs, build rules or acceptance policy.
A proposed zero-reproof or single-group expectation is not a guarantee without
complete exact-input qualification and receiver admission. Use native receipts
for current observations, not historical cost estimates.

## Red main: park, do not bisect

When main itself is red on one test group, the driver's circuit breaker
(`tools/command/native_dev_land_red_breaker.h`) stops charging innocent rows
for it. A settled failure naming test group G parks instead of failing when
the outcomes ledger already holds `ZCL_LAND_RED_MAIN_K` (default 2) failed
rows on G within `ZCL_LAND_RED_MAIN_AGE_S` (default 7200 s) and after the last
landing that cleared G, from distinct lanes (worktree plus note) with pairwise
disjoint changed files; while G is red (a row parked on G within the age bound)
further failures on G park too. A parked row stays `queued` with phase
`parked` and `red_main` naming G; a train failing G is never bisected: its
members prove alone, so rows that do not run G still land, and each one that
fails only G is parked. A row that changes the source file of group G under `tests/harness/src/` is never
parked, and a lane failing its own change again, or overlapping files, never
counts.

A proof whose test log shows G passing clears it: that row carries the
`cleared` marker to its landing and every row parked on G returns to the
queue to rebase and take a complete fresh proof (a conflict is the normal
conflict state). Parked rows are also released when the newest one is older
than the age bound, or the episode began more than `ZCL_LAND_RED_MAIN_MAX_S`
(default 43200 s) ago. `dev land status` prints `main red on G since seq S: N
parked` (`main_red_breaker` in JSON) and the trip posts one `main_red` board
note per episode.

Parking only delays a row. Nothing lands without its own full green proof, no
group is skipped or excused, and consensus and custody groups get no waiver:
they are parked and reproven exactly like every other group.
`ZCL_LAND_RED_MAIN=0` turns the breaker off.

## Historical observations: 2026-09-04

These records explain earlier batching choices. They are not current resource
limits, proof costs, timer instructions, or authority for a new queue.

| Observation | Recorded value |
|---|---|
| Withdrawn train | 135 commits, 1,036 files |
| Why withdrawn | Impact planning took about an hour; each main move invalidated its exact base. |
| Historical batching policy | A train carries at most four lanes in a fixed order. |
| Proof duration | 15 to 45 minutes per box. |
| Release build inside that proof | About 20 minutes. |
| Loaded box | Load 450, disk-bound; proof children exited 124 before a historical timeout override. |

Old shell loops, `zcode land` replacement plans, and train-keeper activation
recipes are not the current worker route. Consult the current native catalog
and DEVELOPING.md instead of reviving those mechanisms.
