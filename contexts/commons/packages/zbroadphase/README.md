# zbroadphase

A dynamic three-dimensional AABB tree for collision candidates and visibility.
All storage belongs to the caller. See `app/main.c` for a moving pair.

## Storage and motion

Give `zb_init` a tree and a separate array of `2*N-1` nodes for N proxies.
The slot count must be positive and below `UINT32_MAX`. Keep both objects
at stable addresses and leave their fields to the library. Handles and
cursors belong to one initialization of one tree. A failed insertion returns
a handle with slot `ZB_NONE`. Removing a proxy invalidates its generation.
Slots retire at generation exhaustion and changes stop at revision exhaustion.

Each leaf carries tight bounds and a larger box padded on both sides by the
margin, then extended in the direction of velocity by velocity times the
prediction interval. A contained move only updates tight bounds and the
revision. Escaping the box triggers reinsertion with a new prediction.
Coordinates, expanded bounds, velocity, query components and scalar inputs
must be finite with magnitude at most 1e140. Margin, interval and ray limit
are nonnegative. Closed boxes may have zero extent.

Insertion searches for the least increase in surface area before balancing.
A minimum priority queue in the node array orders subtrees by inherited
enlargement. The incoming area bounds the extra cost from below. An AVL
join descends the shorter side of a tall selected subtree, then rotations
and refits restore balance up to the root. Search can visit the entire tree.
Tree height stays logarithmic.

## Queries

- `zb_pairs` returns the total pair count and writes up to the supplied
  capacity. Pass a null buffer with zero capacity to count. Invalid arguments,
  overlapping storage and count overflow return `SIZE_MAX`. Each leaf searches
  only later subtrees in traversal order. Smaller slot comes first within a
  pair. Dense scenes may produce quadratically many pairs.
- `zb_cast` uses origin plus a nonzero direction times a parameter in the
  closed interval from zero to limit. Direction need not have unit length.
- `zb_cull` keeps a box when every plane has at least one corner satisfying
  `dot(normal, point) + offset >= 0`. Use six nonzero inward normals.
- Both cursors advance with `zb_next` in tree order. Slot `ZB_NONE` signals
  completion or invalidation. Any successful change invalidates cursors.
  Internal tests use padded bounds and final tests use tight bounds.

`zb_measure` reports maximum edge depth and summed node area divided by
root area. The ratio is zero for an empty tree and one for a zero-area root.
`zb_digest` mixes binary64 bounds, topology, generations, settings and
revision in slot order, excluding scratch space and addresses.
