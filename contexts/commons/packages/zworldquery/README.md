# zworldquery

Unified spatial, raycast, frustum, cell, and component-mask queries over live world entities.

## Storage and lifecycle

`zwq_init` takes disjoint caller-owned arrays for entities, cell links, spatial buckets, and handle buckets. The package performs no dynamic storage acquisition. One cell link is required for every grid cell touched by every registered AABB, including closed-face contact. Registration and update preflight the complete destination span and return `ZCONTRACT_CAPACITY` without mutation when links or entity slots are insufficient.

Handles must be valid `zcontract_handle` values and unique within the index. Duplicate registration returns `ZCONTRACT_DENIED`; update, removal, or description of an absent handle returns `ZCONTRACT_STALE_HANDLE`. A cell size and every storage capacity must be nonzero.

## Filters and ordering

A filter accepts an entity when all `required_mask` bits are present, no `excluded_mask` bit is present, and at least one layer bit overlaps a nonzero `layer_mask`. A zero layer mask accepts every layer. Component queries begin with the rarest required component instead of scanning all entities.

Spatial results contain each handle at most once and are sorted by squared distance from the query reference point to the closest point on the entity AABB, then by handle. The reference point is the box center, sphere center, nearest-query center, cell center, or frustum origin. Component results use handle order. A nonzero output capacity returns the best results that fit. Zero capacity, null outputs, overlapping storage, non-finite geometry, and inverted bounds are rejected.

Sphere and nearest queries include closed-boundary contact. `zwq_query_frustum` uses six planes with inside defined by `dot(normal, point) + offset >= 0`. Their intersection must be bounded and have positive volume. Frustums whose interior cannot be established within floating-point precision are rejected. Culling is conservative. A box must overlap the vertex AABB and have at least one corner on or inside each plane, with outward tolerance for roundoff. Different corners may satisfy different planes, so some boxes disjoint from the frustum can still be returned. The match predicate is independent of cell size. Broad-phase cell ranges are bounded by `ZWQ_QUERY_CELL_LIMIT`.

`zwq_raycast` treats `delta` as the complete displacement and reports `t` in `[0, 1]`. It uses bounded cell traversal and returns the closest hit plus an optional list ordered by `(t, handle)`. No hit is represented by a zero closest handle or an empty all-hits list. `ZWQ_RAY_CELL_LIMIT` bounds traversal.

## Verify

Run the package capsule check for `zworldquery` from the repository root.

The test program builds 128 entities, compares component, overlap, nearest, raycast, and frustum results with brute-force oracles, checks lifecycle and capacity behavior, and verifies a pinned 64-bit golden digest against the demo scenario.
