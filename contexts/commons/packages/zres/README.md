# zres

A deterministic C23 resource cache over a caller-owned array. The store tracks
metadata only. The caller supplies 64-bit keys and content hashes, owns the
payloads and handles their disposal. No runtime dependencies or heap storage.

## Use

Initialize a store with 1 to 65,536 slots. Keep the array at a stable address,
serialize access, and discard all handles before reinitialization. Handles are
local to one store lifetime. Bits 0–15 select a slot, 16–47 hold its generation,
and 48–63 hold its kind. Generation starts at one. Evicting the last generation
retires that slot permanently.

Insert returns zero on duplicate (kind, key), exhausted capacity or byte
overflow. New entries have revision one and no holds. Hashes may repeat.
Hash lookup returns the most recently used match of that kind. Both lookups
include stale entries and return zero on a miss. Check the state through
`zres_get` before using the payload. Its borrowed pointer may describe another
resource after eviction, so retain a handle across mutations.

Insertion, successful acquisition, pinning and reload move an entry to the
newest end. Inspection, release and unpin leave order unchanged. References
and pins are independent counted holds. Underflow and overflow fail without
mutation. Set `byte_budget` and call `zres_evict_to_budget` explicitly after
changes. It skips held entries and removes eligible entries oldest first,
stopping as soon as the budget is met. False means protected bytes prevent
success. Earlier evictions stand. A full table within budget rejects insertion.

## Dependencies

`zres_add_dep(parent, child)` records up to eight distinct children per parent.
Repeated edges succeed. Edges do not hold resources. Reload replaces the
hash and size, advances the revision even for identical content, and makes
the root ready while marking every other reachable dependent stale. Rebuild
stale resources by reloading them. Eviction propagates staleness too and
removes incident edges. Adding an edge alone leaves states unchanged.

Handle validation and counted holds take constant time. Lookup and insertion
scan at most the table capacity. Each invalidation walks reverse edges using
an iterative stack inside the slots, scanning live entries once per reached
node. Worst-case time is quadratic per reload or victim with fixed fan-out.

## Build

```sh
cc -std=c23 -Iinclude src/zres.c tests/test_zres.c -o test_zres
./test_zres
cc -std=c23 -Iinclude src/zres.c app/main.c -o demo
./demo
```

Licensed under Apache-2.0.
