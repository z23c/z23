# zdistcook

Deterministic, capability-aware dispatch for distributed asset creation. The
library coordinates offline cooking while interactive simulation remains local.
It performs no allocation, starts no threads, and keeps every session, worker,
task, artifact slot, and graph workspace in caller-owned storage.

## Stages

`zdc_stage_kind` covers lighting, geometry, texture, terrain, animation, and
visual regression work. Required capabilities are hard constraints. Preferred
capabilities select a worker class first, with transfer plus execution time as
the next ordering rule. Any capable healthy worker remains eligible for stages
with a processor fallback.

## Cooking model

Register up to 64 tasks, add explicit dependency edges, then register workers.
A task begins without edges; `zdc_add_dependency` rejects missing endpoints,
duplicates, and cycles without changing the session.

`zdc_plan_batch` computes each ready task's key from its source, recipe,
toolchain, and sorted dependency output digests. A content-store hit becomes
`ZDC_TASK_CACHED` without worker execution. Other tasks receive bounded
in-flight assignments. The caller executes them and commits the exact key,
output digest, and saved time with `zdc_complete_task`.

`zdc_worker_disconnect` takes the worker offline and requeues all of its
in-flight tasks. Their retry counts increase, while committed artifacts remain
untouched. A later batch places them on healthy fallback workers.

`zdc_mark_source_changed` dirties only the edited task and its transitive
dependents. Unaffected completed tasks retain their cached outputs and are
accounted as reuse on the next run. Use `zdc_reset_stats` between runs;
`cached_count` and `executed_count` then describe one complete cook.

The tests pin the deterministic 64-bit artifact-key golden
`10f4d353a289b106`, compare a one-worker cook with an interrupted four-worker
cook across all 12 artifacts, verify exact incremental execution counts, and
check fail-closed validation by byte comparison.
