<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# ADR-0012: The Z23 way

- **Status:** Accepted 2026-10-22.
- **Deciders:** Project maintainer.

---

## Context

On 2026-10-22 two land queues were frozen and deploys sat 144 commits behind
`main`. A lane that held a valid receipt could push `main` directly, so the
queue was not the only road. Generated files caused the most churn: the
capability inventory alone changed 202 times in 10 days, and every refresh
raced every other landing. Tooling commits had also grown into a large share
of `main` with no measure of whether they helped.

The project needs one road to `main`, one place the queue lives, one inner
loop, and a budget for work about the work.

## Decision

| Topic | Decision |
| --- | --- |
| Route to main | `build/bin/z23-dev dev land submit --worktree=<lane>` on the land host. Only the land driver pushes `main`; the native pre-push hook (`tools/dev/z23_git_hook.c`, installed by `make install-hooks`) refuses every other `main` push. |
| Queue host | The land host runs the single land queue and its resident driver (`z23-land-step.timer`). |
| Generated docs | Not tracked (wave 2). Built into `build/gen/` by make targets; gates recompute them and nothing compares against a stored copy. |
| Inner loop | `make check ONLY=<exact ids>` (renamed from `agent-verify`, which stays one release as an alias). `ONLY=` is exact; substring matching uses `MATCH=`. |
| Full lint | Once per landed tree, in the land proof. Lane lint is optional feedback. |
| Work order | `docs/work/FORWARD_PLAN.md#now`, at most 7 ranked items, product first. Claims go through the native `dev.agent` registry; `cards.jsonl` holds volunteer slices linking to NOW items. |
| Command spelling | `build/bin/z23-dev dev ...` for dev leaves; `z23 ...` for node leaves. |
| Lab code home | `cognition/`. `tools/` holds only build-time programs and gates. |
| Test placement | `tests/<room>/` mirrors the source room. |
| Meta budget | KPI `meta_share_7d`, target at most 30% of `main` commits; queue enforcement only if it stays over target for 2 weeks. Tooling commits cite the KPI they move, before and after. |
| New tables | A new `.def` must delete at least 2 hand-kept lists. |

## Consequences

Not a second loop. The contract is [`../../AGENTS.md`](../../AGENTS.md).
The one loop is [`../THE_Z23_WAY.md`](../THE_Z23_WAY.md): lane, brief,
verify, review, land. Procedure is
[`../dev/DEVELOPING.md`](../dev/DEVELOPING.md), one section at a time.
The decision table above is the record. A refused `main` push is the hook
working. The landing queue folds and amends nothing. The legacy bash
lander, its queue binary, and its unit are removed; the native driver is
the only lander. Meta-budget enforcement stays advisory unless the share
remains over target for two consecutive weeks.
