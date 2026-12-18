# zjobdag

Bounded frame job graph, critical-path scheduling, and work-stealing deques for
ISO C23. Every node, edge, walk slot, worker, and queue entry is supplied by
the caller. The package uses no dynamic storage, process facilities, or external
libraries.

## Graph construction

`zjd_init` binds disjoint arrays. `order_capacity` must be at least
`node_capacity`. An empty edge array may use a null pointer and zero capacity.
Storage overlap, size overflow, and invalid arguments are reported with
`zjd_status`.

`zjd_add_job` registers a unique `job_id`, a nonzero microsecond cost, a nonzero
64-bit worker affinity mask, and a priority class. `zjd_add_edge` names the
predecessor and successor IDs. Self edges, duplicate edges, unknown IDs, and
cycles are rejected. A rejected edge leaves the graph unchanged.

Each accepted edge refreshes every `critical_path_us`. This value is the job cost
plus the largest downstream critical path, with checked addition. The graph
digest covers job attributes, critical paths, and directed edges.

## Deques and execution

`zjd_deque_push` and `zjd_deque_pop` are owner bottom operations with LIFO
behavior. `zjd_deque_steal` scans from the top and removes the first entry whose
mask contains the thief's worker bit. Remaining entries retain their order.
Full, empty, and no-compatible-entry results are distinct.

`zjd_runtime_init` binds one deque per worker and prepares the graph. The queue
capacity per worker must be at least the graph node count. Up to 64 workers are
available. Ready jobs are ranked by longer critical path, higher priority class,
and lower job ID. They are inserted from lowest to highest rank so the owner
bottom yields the highest rank first. Worker assignment balances queued and
running entries among compatible workers, with the lower worker index breaking
ties.

The callback runs once at each job start. Returning false marks that job failed
at its virtual finish time. A failed or cancelled job cancels every downstream
job. Independent branches continue. Fan-in is decremented once per completed
incoming edge, and a job starts only when every predecessor has succeeded.
Cancellation also clears queued entries as they are encountered, without a wait
cycle.

The executor advances virtual finish times; it does not create threads. Deque
operations are serialized by the caller. Jobs finishing at the same time are
completed by worker index. `zjd_result` reports virtual makespan, terminal state
counts, and a deterministic graph-and-event digest. `zjd_runtime_prepare` resets
all runtime state for an identical replay. `zjd_cancel` can cancel a prepared,
non-running job and its downstream graph before execution.

## Build and run

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/deque.c src/runtime.c src/zjobdag.c tests/test_zjobdag.c \
  -o test_zjobdag
./test_zjobdag

cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/deque.c src/runtime.c src/zjobdag.c app/main.c -o zjobdag_demo
./zjobdag_demo
```

The tests cover diamond and staged graphs, exact fan-in, critical-path priority,
single- and two-worker traces, affinity-filtered stealing, LIFO and FIFO ends,
cycle rollback, failure propagation, explicit cancellation, deterministic
replays, null inputs, capacity limits, storage overlap, and arithmetic overflow.
