# zcellpack

Persistent, addressable world-region packages with asynchronous collision-first residency.

## Binary format

A region blob starts with `ZCPK`, format version 1, signed `(cx, cy, cz)` cell coordinates, and a 32-byte deterministic SHA3-256 content digest. Six typed sections follow in canonical order:

1. geometry, beginning with a coarse hierarchical-LOD proxy prefix;
2. physics collision;
3. navigation;
4. materials;
5. lighting;
6. entity records.

All integer fields are little-endian. Section offsets are eight-byte aligned, padding is zero, and the digest covers the header, table, padding, and payloads with the digest field treated as zero. The reader uses byte-wise integer decoding, so corrupt input never causes an unaligned typed load. Validation rejects truncation, trailing bytes, noncanonical bounds, bad alignment, unsupported versions, and digest mismatches. `zcp_section_at` and `zcp_hlod_at` borrow zero-copy views; `zcp_unpack` copies one section into caller storage.

## Residency pipeline

All manager arrays and cache storage belong to the caller. No operation allocates heap memory.

`zcp_manager_add` validates and registers a persistent blob. Each `zcp_manager_tick` maps the view and velocity lookahead onto the `zcell` grid, protects needed cells, retires distant cells, and emits bounded requests. Request order is global and strict:

1. every needed collision section;
2. every needed coarse geometry proxy;
3. remaining full-detail sections.

A section can complete in multiple bounded transfers. Completed sections enter the content-addressed chunk cache pinned to their owning cell. `COLLISION_READY`, `HLOD_READY`, and `FULL_READY` expose independent milestones. `zcp_collision_ready_at` requires collision data in both the containing cell and the cell one grid step along the latest velocity.

Loads behind a reversed trajectory are cancelled and stale operation identifiers cannot complete. Distant cells pass through the `zcell` dormant and evicting states before their cached sections are unpinned and released. Whole-package admission and actual completed-byte accounting are both bounded.

## Reproducible scenario

The app and tests pack regions `(0,0,0)` and `(1,0,0)`, verify round trips and tamper rejection, then move a viewer across their boundary with a 64-byte frame limit. The scenario checks early proxy activation, collision readiness before crossing, full visual completion, reversal cancellation, departure eviction, budget compliance, and a deterministic digest.

```sh
./build/bin/z23-capsule check zcellpack --root=.
```
