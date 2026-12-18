# ztexstream

Caller-owned C23 texture mip residency metadata with screen-feedback smoothing,
a bounded staging ring, upload fences, and deterministic budget eviction.
All arrays are supplied by the caller and must be disjoint from each other,
the manager, input batches, and output batches. Storage lifetime stays with the caller.

## Asset model

Register each texture with nonzero dimensions, a dimension-compatible mip count,
and one nonzero byte size per mip. Mip zero is finest. The descriptor's
`pinned_tail_mips` selects the coarse tail; those mips become resident during
registration and are never eviction candidates. Registration refuses a tail
that does not fit the remaining VRAM budget. Each non-tail mip must fit the
staging ring, one frame's upload limit, and the total VRAM budget.
Texture identifiers are unique and
are kept in numeric order for deterministic scheduling and digests.

`active_vram_bytes` accounts for resident and in-flight mips. An upload reserves
VRAM and staging space when emitted, so the budget holds before as well as after
fence completion. `resident_vram_bytes` increases only when the upload fence
is retired. The query functions return read-only views of texture and mip state.

## Frame sequence

For each frame, optionally call `ztexstream_feedback` with the next frame number,
then call `ztexstream_tick` once with that same number and the latest completed
fence. Multiple feedback batches for one frame are allowed. Repeated entries for
a texture select the highest coverage and then the finest requested mip. A tick
with no queued feedback treats every texture as off-screen.

The first visible request establishes its target immediately. Later target
changes require the same request for two consecutive visible frames; an isolated
request therefore cannot move the stabilized target. Coverage uses a deterministic
four-frame weighted response. Recent visible use updates the residency LRU clock.

A texture has at most one upload in flight. Missing mips are emitted from the
coarse resident tail toward the stabilized target. Higher smoothed coverage wins;
recent use and then the lower texture identifier break ties. The output capacity,
per-frame byte limit, ring capacity, ticket capacity, and VRAM budget all bound
the emitted list. If a mip cannot fit, scheduling continues with lower-priority
textures for that frame. An empty list is ordinary backpressure.

Staging offsets remain occupied until their fences complete. In-flight mips are
not eviction candidates. When more room is needed, eviction selects off-screen
or lower-priority resident mips first, then the oldest LRU entry, then the finest
mip and lowest texture identifier. Visible mips in a stabilized target chain are
protected. Every pinned tail remains resident.

The digest covers configuration, feedback state, mip residency, LRU clocks,
ring occupancy, and live tickets using numeric fields only. It is a deterministic
regression checksum, not a content-integrity mechanism.

Build and run from this directory:

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/*.c tests/test_ztexstream.c -o test_ztexstream
./test_ztexstream
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/*.c app/main.c -o ztexstream_demo
./ztexstream_demo
```
