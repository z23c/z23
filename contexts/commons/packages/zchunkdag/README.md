# zchunkdag

A bounded, allocation-free C23 planner. The caller translates a project into
an array of typed contracts. Array indices are stable node IDs. The example
in app/main.c models seven Z23 World packages feeding M3 flight and M5
electronics, then a final integration.

## Planning and completion

Call `zcd_plan` with 1–64 specs in any order. Every duration is positive.
Leaves budget 1–1500 lines and can depend on other leaves. Integration
milestones have zero line budget and at least one dependency. An edge can
stay at the same tier or advance, and T4 requires a direct T3 input. Up to
eight distinct prerequisites are allowed. Every query validates the entire
graph, including disconnected components.

`zcd_ready_queue` lists pending nodes with all prerequisites accepted, in
ascending ID order. Use `zcd_progress` to start one or refresh its positive
remaining seconds and seconds since last progress. Serialize updates from
asynchronous workers. Pass a caller-verified nonzero 32-byte root to
`zcd_mark_accepted` for ready or running work. The planner stores the root
once. It does no cryptographic verification. The demo uses fixture roots.

`zcd_critical_path` sums remaining seconds along the longest unfinished
dependency chain assuming unlimited parallel workers. Accepted work contributes
zero. For ties it keeps the first maximum in dependency order and ascending
ID traversal passes. Diagnostic bits identify one critical chain, all pending
nodes waiting on prerequisites, and running nodes idle for at least the
positive threshold. Bit zero represents node zero.

## Routing

Supply a snapshot of measured outcomes relevant to the task class, one row
per distinct nonzero family ID. Use disjoint accepted, failed and stalled
counts within a 16-bit sample window per counter. Include all attempts in
elapsed seconds and micro-USD totals. A healthy family has more acceptances
than stalls and at least as many acceptances as failures. Review specs must
identify the author family, which cannot audit the work.

`zcd_route_node` selects a ready node's eligible family minimizing
`cost * (accepted + failed + 2 * stalled) / accepted²`. Ties prefer fewer
elapsed seconds per acceptance, then lower family ID. Integer products keep
comparisons exact over the full input range. Routing does not reserve work.

All buffers belong to the caller. Provide initialized inputs of the declared
length and separate output storage. False clears every supplied result to
zero. Failed progress and acceptance leave the existing graph unchanged.

## Local test

From the package directory, build src/zchunkdag.c with tests/test_zchunkdag.c
or app/main.c using a C23 compiler and `-Iinclude`. The test hashes observed
results as little-endian 64-bit words using FNV-1a-64.

Apache-2.0. Copyright 2026 Rhett Creighton.
