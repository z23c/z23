# zcompute

An advisory C23 planner for independent build, asset, simulation and render
shards. Callers supply the shards, storage and results. The library never
dispatches work or reserves resources.

## Planning

Zero-initialize a `zcomp_plan`, attach up to 64 workers and 64 jobs, and
call `zcomp_assign`. A successful call fills `count` placements in dependency
order. Failure leaves count zero. Job IDs must be unique. Unknown, repeated
and cyclic dependencies fail before cache lookup. Among ready jobs the first
in input order wins. `zcomp_topo_schedule` exposes this order separately.

Each bit in `allowed_workers` permits the worker at that array index. A zero
mask permits no execution. All required capabilities and both memory minima
must match. Use zero required capabilities for portable jobs. Express
`estimated_local_us` in unthrottled single-core local time and supply
effective parallel core counts for this workload. The estimate assumes
linear scaling, independent links and no queue delay.

- Execution costs ceil(local time × 100 / (cores × (100 − thermal_pct))).
- Remote transfer adds RTT and ceil(8 × total bytes / link Mbps) microseconds.
  Local transfer costs zero.
- Zero cores, full throttle, missing remote bandwidth and costs beyond
  uint64_t exclude a worker. Equal costs favor local, then lower index.

## Disconnect recovery

After assigning a plan, call `zcomp_replan_after_disconnect` with job-index and
worker-index bitmasks for completed jobs and newly offline workers. Completed
placements stay byte-identical, including their output digests. Only unfinished
jobs are considered again. Offline workers are removed from every allowed
mask; the ordinary assignment rules still enforce capabilities, memory,
thermal limits and dependencies.

`preserved_completed` counts untouched placements. `reassigned_jobs` counts
all unfinished jobs newly placed for execution, whether or not their worker
changed. `cache_hits` counts unfinished jobs satisfied by the cache; these
lookups do not change cache recency. `unschedulable_jobs` includes jobs with
no surviving worker and jobs blocked by an unschedulable dependency. A cached
result can still satisfy a job whose dependency cannot run.

The makespan starts at recovery time. Completed and cached jobs finish at zero.
Every other job starts after its dependencies and earlier work assigned to the
same worker. If unschedulable jobs exist, the makespan covers only work that
can run, the function returns false and the original plan remains unchanged;
the result still describes the rejected candidate. Invalid counts, masks,
graphs, placements or aliases return false without changing either the plan
or result.

The result digest is FNV-1a-64 over both masks, job and worker counts, the
makespan, then each dependency-order record. Each record contains job ID,
state, worker, transfer, execution, output digest, saved time and finish time.
All integers use little-endian bytes. States are 0 for preserved, 1 for
execution, 2 for cache and 3 for unschedulable.

## Real-time local pin

`zcomp_should_offload_realtime` compares measured local execution with remote
round-trip latency. Remote latency is two RTTs plus ceil(8 × total bytes /
link Mbps), plus remote execution scaled by ceil(100 / (100 − thermal_pct)).
The guard returns true only when that total is strictly below local execution
and no greater than the frame budget. Full local or remote throttling, zero
remote bandwidth, arithmetic overflow and aliased buffers fail closed without
writing the output. After any other valid calculation the output receives the
exact total, even when the decision stays local.

## Results

Attach an optional `zcomp_cache` with a caller-owned slots array, its capacity
and initial count zero. Use distinct storage for lookup output. Inserts,
updates and hits move entries to the front. A full cache drops the last entry.
A hit needs no worker and returns SIZE_MAX in the worker field. Hits update
recency even if a subsequent job cannot be placed.

Include job options and dependency content in the input digest and identify
the toolchain separately. FNV-1a-64 is a noncryptographic fingerprint. Verify
untrusted outputs independently. The caller records completed outputs with
`zcomp_cache_put`. The planner never predicts an output digest.

`zcomp_plan_json` writes a NUL-terminated summary. Zero indicates an invalid
plan or insufficient space. Read large unsigned JSON numbers with integer
precision.

## Example

Compile `src/zcompute.c` and `src/zcomp_recover.c` with either `app/main.c` or
`tests/test_zcompute.c` using `-std=c23 -Iinclude`. The demo uses worker
indices 0 (local CPU), 1 (remote CPU) and 2 (remote GPU). The shader and
packing stay local, the remote CPU processes the mesh, the GPU simulates and
renders, and a cached build saves 60000 microseconds. The summary hashes to
`65a741cb5630bfd6`.

Apache-2.0. See LICENSE.
