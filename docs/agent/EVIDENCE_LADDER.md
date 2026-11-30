<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Evidence ladder

Not a second loop. The contract is [`../../AGENTS.md`](../../AGENTS.md).
The one loop is [`../THE_Z23_WAY.md`](../THE_Z23_WAY.md): lane, brief,
verify, review, land. Procedure is
[`../dev/DEVELOPING.md`](../dev/DEVELOPING.md), one section at a time.
This page says what an observation can support. It is not another ledger.

## Use the cheapest meaningful refutation first

| Stage | Observation | Limit of the claim |
|---|---|---|
| Local behavior | Focused acceptance observing the changed invariant. | A unit pass alone does not establish consensus, custody, or public-node acceptance. |
| Registered tests | Canonical runner verdict with exact selected groups and executed/reused/failed/skipped counts. | Zero matches, stale catalogs, unrun groups, and cached summaries alone are not green. |
| Lint and generated artifacts | Required gates at the affected scope; owning generators reproduce tracked outputs. | Empty scans and weakened pins are not passes. A simpler function passes its complexity pin with a note; `check-cyclomatic-complexity --tighten-baseline` lowers the pin, and nothing raises it. |
| Exact proof | Native receiver admits a complete receipt for the exact candidate/base and its declared dimensions. | Evidence establishes only its bound claim; signatures and hashes alone do not establish correctness. |
| Publication | Native receipt-gated landing outcome, followed by independent remote identity verification. | A clean checkout, board row, handoff, or queued request is not publication. |

Run heavy proof through `devbuild --wait`, keep job presets and native
locks, and freeze the inputs. Report exact reuse separately from a fresh
run. A proof is not full-suite cold unless its receipt says so, and a prior
pass does not cover a new base. This ladder does not authorize public
hot-swap or activation. Qualified activation APIs keep their own
boundaries. A resident save loop is optional only when explicitly
authorized. Keep services, timers, watchers, and nodes disabled unless
requested. A refusal is not permission to substitute pathname execution or
a weaker gate. A failed stage names its input, dimension, refusal, and log
or receipt. Retry only after the cause is fixed. Do not create a parallel
ledger, wait on a person as the scheduler, or require a permanent lead.

## Historical measurements: node1, 2026-08/09

These are recorded observations from earlier implementations. Derive current
counts and costs from the qualified binary and the actual run.

| Observation | Historical measurement |
|---|---|
| Owning-group lookup | About 10 ms. |
| Hot-swap comparison | 31x faster than a rebuild; under 2 s was a target, not a measured universal bound. |
| Focused cold test | Seconds to a minute. |
| Fast lint | 32 gates, about 10 s warm. |
| Full lint | 211 gates, 25 minutes cold, 2 minutes warm. |
| Exact proof | 15 to 45 minutes per box; release build about 20 minutes. |
| Engine territory query | 24 files routed to 6 groups, none unrouted; 74 public functions: 67 reached, 7 unreached, 0 unknown. Complete data returned at 2490 ms against a 900 ms budget. |

Routing identifies registered groups. Reach identifies functions called by test
entry points. Those are different observations and must not be added together.

## Designs that are not acceptance requirements

The earlier six-rung design proposed an on-chain anchor for a receipt-ledger
root and resource classes `build:<host>`, `proof:<host>`, and `vendor:<name>`.
Those proposals are not evidence of implementation, a reason to require an
on-chain write, or permission to spend funds. Existing receipt/CAS/task
objects remain the authorities; consult current code and receiver policy
before claiming any proposed feature is complete.
