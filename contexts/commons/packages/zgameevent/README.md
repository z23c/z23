# zgameevent

`zgameevent` is a fixed-capacity typed event bus for deterministic simulation.
The caller supplies two event arrays and one subscription array; no storage is
acquired by the package. Zero-initialize the bus before its first `zge_init`.
Re-initialize a live bus directly to preserve its subscription generation
history. Source and target handles are opaque 64-bit values, so
scene node and entity handles can be used directly.

Events have a type bit index from 0 through 31, one of four priorities, a
64-bit delivery tick and sequence number, source and target handles, and up to
64 payload bytes. Each dispatch phase selects due events by delivery tick
ascending, priority descending, then sequence ascending. Sequence numbers are
assigned only after an emission passes every validation check.

A callback emits into the other queue. Once the current phase is empty, that
queue becomes the next cascade phase. `max_cascade_depth` counts phases after
the initial phase, and zero disables callback emissions. An emission beyond
the limit returns `ZCONTRACT_DENIED`. Future-tick events remain pending and
are consolidated when dispatch ends. Dispatch ticks must be monotonic.

Subscriptions filter by type mask and optional exact source or target handle;
a zero handle is a wildcard. Callbacks run in ascending subscription slot
index for each canonically ordered event. New subscriptions made by a callback
become eligible after the current event. Unsubscription takes effect immediately
for matching, while physical removal waits until subscriber iteration finishes.
Pass subscription handles only to the issuing bus. Different buses may issue
identical values. Successful re-init invalidates every handle that bus
previously issued. Stale handles return `ZCONTRACT_STALE_HANDLE`. New
subscriptions take successive generations across re-inits and return
`ZCONTRACT_OVERFLOW` when the bus exhausts the generation space.

Full queues and subscription arrays return `ZCONTRACT_CAPACITY`. Invalid,
aliased, oversized, past-tick, and reentrant requests are rejected before bus
mutation. The replay digest is cumulative FNV-1a-64 over an explicit
little-endian encoding of every dispatched event, including its actual payload
bytes and excluding native structure padding.

Build and run the package acceptance scenario from the repository root:

```sh
./build/bin/z23-capsule check zgameevent --root=.
```
