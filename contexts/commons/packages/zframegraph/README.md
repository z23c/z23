# zframegraph

`zframegraph` is an isolated ISO C23 multi-queue GPU render-graph compiler.
It culls unused passes, schedules the live DAG, emits layout/access barriers
and timeline semaphore pairs, and aliases transient VRAM. All persistent
storage and scratch space are caller-owned; the library uses no heap and only
the ISO C library. Device submission and synchronization objects belong to the
caller.

## Declaration and culling

Initialize `zfg_graph` with resource, pass, usage, and dependency arrays.
Resource and pass IDs are dense array indices below their respective capacities.
A pass targets `ZFG_GRAPHICS`, `ZFG_ASYNC_COMPUTE`, or `ZFG_TRANSFER`. Each
usage names one `ZFG_READ`, `ZFG_WRITE`, `ZFG_PRESENT`, or `ZFG_DISCARD` plus
its exact destination layout and access mask. One resource may appear at most
once per pass.

Resource usages infer writer-to-reader, writer-to-writer, and reader-to-writer
dependencies. `zfg_add_dependency` adds explicit ordering. Either API rejects
a cycle without changing the declared graph. Duplicate edges are rejected by
the explicit API and coalesced when inferred.

Present usages and writes to external resources are output sinks. Passes marked
`ZFG_PASS_SIDE_EFFECT` are also sinks. Compilation marks these passes and walks
backward through dependencies; everything else is culled. Thus an unused debug
pass has no effect on the plan, while a marked pass and all of its ancestors
stay live.

## Schedule and synchronization

The schedule repeatedly selects the lowest-ID ready pass. Each scheduled pass
owns a contiguous barrier range and wait range in the plan. Barriers carry the
old/new layouts, source/destination accesses, resource IDs, and flags. Initial
hazards use the resource's declared imported state. A discard may start from
`ZFG_LAYOUT_UNDEFINED`.

Whenever consecutive uses of one resource change queues, the plan appends a
signal/wait pair. Its signal pass is the earlier use and its wait pass is the
later use. Values increase from one in schedule order and denote one shared
timeline. A pair is emitted for graphics, async compute, and transfer changes
in either direction. Pipeline barriers still describe the exact layout and
access transition at the waiting pass.

## Transient VRAM

Live transient intervals use inclusive first and last schedule positions. Two
intervals overlap when either contains the other's endpoint; in particular,
ending and beginning in the same pass is overlap. Whole VRAM slots are reused
only by nonoverlapping intervals with sufficient size and compatible alignment.
The allocator chooses slots in `(first, last, resource ID)` order. Its fixed
slot chain means each new occupant has one exact predecessor.

Every occupied-slot reuse emits `ZFG_BARRIER_ALIAS` with the previous resource,
`old_layout = ZFG_LAYOUT_UNDEFINED`, the previous final access as source, and
the new first access as destination. Cross-queue reuse also emits an alias
semaphore pair. The allocation table permits an independent quadratic check:
overlapping intervals must never have overlapping byte ranges.

`naive_bytes` is the byte-size sum of live transient resources, excluding all
culled resources. `peak_bytes` is the highest allocated slot end, including
alignment padding. `saved_bytes` is their positive difference, or zero. The
compiled-plan digest is deterministic FNV-1a-64 over canonical little-endian
schedule, barrier, semaphore, allocation, and report fields. It is a change
indicator, not an authentication mechanism.

After storage validation, a later compilation failure clears output counts and
report fields. Supply enough output capacity for the live plan; `ZFG_ERR_FULL`
never returns a partial plan.
Arithmetic overflow, uninitialized resources, invalid layouts/accesses,
misaligned or overlapping storage, and null required pointers fail closed.
Calls using the same graph or workspace must be serialized.

## Verification

From the repository root:

```sh
mkdir -p build/zframegraph
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zframegraph/include \
  contexts/commons/packages/zframegraph/src/*.c \
  contexts/commons/packages/zframegraph/tests/test_zframegraph.c \
  -o build/zframegraph/test
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zframegraph/include \
  contexts/commons/packages/zframegraph/src/*.c \
  contexts/commons/packages/zframegraph/app/main.c \
  -o build/zframegraph/app
./build/zframegraph/test
./build/zframegraph/app selftest
./build/bin/z23-lint check-hardening-ratchet
./build/bin/z23-capsule check zframegraph --root=.
```

Apache-2.0. See [LICENSE](LICENSE).
