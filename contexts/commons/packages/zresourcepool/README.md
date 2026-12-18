# zresourcepool

A caller-owned ISO C23 resource residency pool for meshes, textures,
materials, animations, audio, and shaders.

The pool uses content-key deduplication and typed generational handles. It
supports 64-bit keys, 256-bit asset identifiers, or both together. Repeated
acquisition returns the same handle and increments its reference count. A
retired entry can be reacquired before reclamation without replacing its
payload or changing its handle.

All slots, hash buckets, and retirement nodes are supplied by the caller. The
pool performs no heap allocation. Retirement is deferred by a caller-selected
number of frames. Only zero-reference evictable entries are considered for
ordered reclamation; pinned and in-flight entries are never selected. Budget
admission plans evictions before changing state, so a refused acquisition or
hot replacement leaves the pool unchanged.

Hot replacement preserves the handle and content key while advancing the
asset revision and updating its opaque payload and byte footprint. Resolving a
view checks the encoded generation, encoded kind, and optional expected kind.

The example program runs shared-residency, deferred-retirement, resurrection,
ordered budget-eviction, pin-protection, and hot-reload scenarios with 64
slots, three deferred frames, a 64 MiB CPU budget, and a 128 MiB GPU budget.
The test program additionally checks exact accounting, deterministic eviction
order, transactional budget refusal, stale handles, and invalid operations. It
pins a deterministic 64-bit golden digest.
