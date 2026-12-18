# zgpuframe

`zgpuframe` is a standalone ISO C23 frame scheduler using the ISO C library
and caller-owned storage. It has no package dependencies or allocation calls.
The demo prints a deterministic JSON report.

## Ring and timeline

`zgpuframe_init` takes separate context, metadata storage, and byte arena
objects. Frame counts range from 2 through 4. Retirement and sample capacities
are caller-selected within the array bounds. Overlapping objects are rejected.

`zgpuframe_begin` acquires the next ring slot and reserves its timeline value.
One frame can be acquired at a time. `zgpuframe_submit` publishes that value and
advances the ring. A slot whose earlier submission remains incomplete blocks the
next acquisition. `zgpuframe_poll` advances the completed timeline without
exceeding the submitted timeline and without moving it backward.

Handles carry an epoch, a per-slot generation, and a slot index. Reuse, device
loss, and recovery change the relevant identity, so stale submissions, staging
requests, retirement requests, and timestamp writes are rejected.

## Upload staging

`zgpuframe_stage` returns aligned storage associated with the acquired frame.
Alignments are nonzero powers of two. Each allocation record includes alignment
padding. A wrap also includes the unused bytes at the end of the arena. The
allocator accounts for every padding byte and has 64 allocation records.

Polling releases completed allocation records in submission order and advances
the ring tail. Returned pointers remain associated with their frame until that
frame completes. An empty allocation ring returns to offset zero.

## Deferred destruction

`zgpuframe_defer` appends a nonzero resource identifier at the acquired frame's
timeline. Duplicate identifiers in the pending queue are rejected. Polling
copies identifiers whose fences have completed into caller storage; the caller
then performs destruction. Output capacity can limit each drain, and a later
poll at the same completed value continues the drain.

## GPU timestamp spans

After a frame's fence completes, `zgpuframe_timestamps` records `end_ns -
begin_ns` once for that frame. Reversed spans and duplicate writes are rejected.
The sample ring retains the latest durations up to its configured capacity.

`zgpuframe_profile` sorts into caller-owned metadata scratch space and reports
nearest-rank p50, p95, p99, minimum, and maximum values. The rank for percentile
`p` across `n` samples is `ceil(p * n / 100)`.

## Device loss

The transition sequence is `READY -> LOST -> RECOVERING -> READY`.
`zgpuframe_mark_lost` invalidates frame handles, clears staging and timestamp
state, and resets timeline counters while retaining the destruction queue.
`zgpuframe_begin_recovery` enters the recovery state.
`zgpuframe_finish_recovery` drains every retained identifier and advances the
epoch. Insufficient output capacity leaves the recovery state and queue intact.
Epoch exhaustion transitions to `FAILED`.

Calls and returned staging pointers are externally serialized by the caller.
Output arrays and statistics structures are disjoint from the context, metadata,
and byte arena.

## Build and run

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zgpuframe.c tests/test_zgpuframe.c -o test_zgpuframe
./test_zgpuframe
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/zgpuframe.c app/main.c -o zgpuframe
./zgpuframe
```

The test executable prints one deterministic FNV-1a-64 digest. See
[LICENSE](LICENSE) for licensing.
