# zjobexec

A C23 executor for single jobs, dependency graphs, and parallel ranges. A pool
keeps 1–32 OS threads alive across submissions. It uses caller-provided storage
and performs no explicit heap allocation.

## Submit and collect work

1. Fill a `zje_storage` with worker and job-slot arrays. Choose a power-of-two
   queue capacity at least as large as the job-slot count and at least two.
   Supply one deque ring per worker and one inbox ring per worker plus one for
   shared submissions. Initialize the pool with `zje_init`.
2. Start with a zero-initialized `zje_batch` and supply a callback and its
   indexed result array. Submit with `zje_submit`, `zje_submit_graph`, or
   `zje_parallel_for`. Multiple batches can be active if their job slots fit
   in the pool. Release completed batches to return their slots.
3. Use `zjd_prepare` before submitting a graph and keep it immutable through
   release. A job becomes ready when its last predecessor settles. A failed or
   cancelled predecessor causes its dependent to be cancelled once all of the
   dependent's predecessors settle. Independent branches can still finish.
4. Wait for one job with `zje_wait_job` or for the batch with `zje_wait`. Use
   `zje_merge` for a serial visit in node or chunk index order. A callback
   writes only its own slot and can read the results of its direct
   predecessors. A merge receives a null result for a failed or cancelled
   job.
5. Call `zje_release` after all other users of the completed batch have
   finished. Call `zje_destroy` after external API callers have finished.
   Destruction drains pending work and joins every worker.

The range API splits `[begin, end)` into consecutive chunks. A nonzero grain
fixes chunk boundaries across pool sizes. A zero grain chooses boundaries
using worker, slot, and result capacity. Batch and per-job cancellation are
cooperative. Running callbacks can poll `info->cancelled` to stop early.

## Scheduling and measurement

Unrestricted successors go to their releasing worker's bounded deque. The
owner takes the newest job while another worker can steal the oldest. Ready
jobs with restricted masks go to an eligible worker's inbox. Affinity bits
identify logical pool workers. Use zero for unrestricted single jobs and
ranges, and use `UINT64_MAX` when creating unrestricted DAG nodes.

The pool exposes its peak number of overlapping callbacks and per-worker
counts of completed callbacks and stolen jobs. Batch reports carry elapsed
wall-clock nanoseconds, and an optional profiling context records batch
durations. The demo hashes only the ordered computation results.
