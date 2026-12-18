# zassetpipe

Bounded asynchronous asset preparation in C23. The caller supplies all graph
storage; the package performs no heap allocation. Assets have an eight-byte or
32-byte source hash, a cook-options hash, a kind, a byte size, and up to eight
dependency edges. A pipeline holds up to 64 nodes.

## Graph and requests

`zap_init` binds a caller array and the queue, job, and byte limits.
`zap_register` copies an asset and its dependency list. `zap_add_dependency`
adds an edge to an idle asset and detects cycles before changing storage.
Registration and edge errors leave the graph unchanged.

`zap_request` schedules the requested asset and its transitive dependencies.
Requests for the same pending asset join the existing work and can raise its
priority. A later request after FAILED or CANCELLED starts a fresh attempt.
`zap_dispatch` selects the highest-priority dependency-ready job, with the
lowest node id breaking ties. A parent is eligible after every dependency is
READY.

## Backpressure and completion

Dispatch accounts for each active job's declared byte size. A job starts when
both the job-slot and byte budgets have room; otherwise it remains pending.
A smaller ready job can use remaining room while a larger job waits.
`ZAP_BACKPRESSURE` distinguishes a resource wait from `ZAP_EMPTY`.

`zap_finish` matches the node id and dispatched generation, then records READY,
FAILED, or CANCELLED. FAILED and CANCELLED states flow through every blocked
dependent. Shared dependencies use demand counts so one finished request does
not release storage still needed by another request.

`zap_cancel` changes pending work to CANCELLED and releases its demand. Active
work changes to CANCELLING and keeps its byte and job charges until its worker
reports CANCELLED. Dependencies no longer needed by another request are also
cancelled or asked to stop.

## Content deduplication and digest

The deduplication key is the source hash together with the cook-options hash,
including each hash width. A matching READY node satisfies a request
immediately. Matching active work suppresses a second dispatch and promotes
the waiting node when the first result is READY. Registrations with the same
key but different kind or byte size are rejected as inconsistent.

`zap_digest` computes FNV-1a-64 over a fixed little-endian encoding. Nodes are
ordered by content key, kind, and size; dependency edges use canonical ranks.
Pointer values, structure padding, generation counters, and demand counts are
excluded. The digest covers the graph, observable states, priorities, limits,
and active accounting.

## Build and test

```sh
flags="-std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude"
src="src/zassetpipe.c src/zap_runtime.c src/zap_digest.c"
cc $flags $src tests/test_zassetpipe.c -o test_zassetpipe
./test_zassetpipe
cc $flags $src app/main.c -o zassetpipe_demo
./zassetpipe_demo
```

The tests cover topological dispatch, cycle atomicity, byte and slot limits,
cancellation, failure propagation, ready and active deduplication, invalid
arguments, capacity and aliasing checks, integer overflow, both hash widths,
and a fixed digest known answer.

See `LICENSE` for licensing.
