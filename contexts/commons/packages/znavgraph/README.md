# znavgraph

Hierarchical region navigation graph in pure ISO C23: bounded, caller-owned
node and edge tables, deterministic binary-heap A*, dynamic obstacle
invalidation through a generation counter, and a coarse region connectivity
query that proves a target unreachable before the fine search runs. The
package allocates nothing. Every table, scratch buffer and result belongs to
the caller and is passed in with its capacity.

## Model

`znavgraph_graph` holds two caller-owned tables and a generation counter.
`znavgraph_node` carries a 3D position, a region identifier and a
`traversable` flag. `znavgraph_edge` is directed with a strictly positive,
finite cost, a `blocked` flag and a `portal` tag. The library sets the tag
exactly when the endpoints lie in different regions, so no caller can mistag
a boundary edge. Undirected links are two directed edges of equal cost:
`znavgraph_add_edge_pair` appends both or neither and yields two adjacent
identifiers.

Regions are dense: `0 .. region_count - 1`, bounded by `region_capacity`.
A node or edge identifier is `ZNAVGRAPH_NONE` when absent and never a valid
index. Tables are built through the API; a full table answers
`ZNAVGRAPH_NO_SPACE` without touching its contents, and a malformed request
such as a zero, negative or non-finite cost answers `ZNAVGRAPH_INVALID`.

## Search

`znavgraph_find_path` runs A* with a straight-line (Euclidean) heuristic over
node positions. The open set is an indexed binary min-heap ordered by `f`,
then by node identifier, so identical tables always expand the same nodes in
the same order and equal-cost ties resolve to the lowest identifiers. The
result is optimal whenever every edge cost is at least the straight-line
distance it covers. Nodes and edges that are blocked, and edges into
untraversable nodes, are never expanded. A relaxation whose accumulated cost
leaves the finite range is ignored.

`znavgraph_workspace` is caller-owned scratch: one `znavgraph_search_node`
and one heap slot per node the graph can hold, and one adjacency slot per
edge. Set the pointers and capacities; each search rebuilds the index and
overwrites the rest. A workspace smaller than the graph answers
`ZNAVGRAPH_NO_SPACE`, and storage that overlaps the graph tables or the path
output answers `ZNAVGRAPH_INVALID`.

## Dynamic obstacles

`znavgraph_set_edge_blocked` and `znavgraph_set_node_traversable` flip the
flags in place. Every real change advances `generation`; repeating an edit
that is already in effect does not. A `znavgraph_path` records the generation
it was computed under, so `znavgraph_path_stale` detects any later topology
edit in constant time, with no walk over the path. An unreachable answer is
empty but carries the generation too, so negative results cache the same way.
`znavgraph_path_traversable` is the exact check instead: every node on the
path is traversable and every consecutive pair is joined by an unblocked
edge. A path can be traversable again and still stale; only a fresh search
re-establishes optimality.

## Coarse connectivity

`znavgraph_regions_connected` follows directed, unblocked portals with
traversable endpoints. Each newly reached region triggers one scan of the
node table to queue all its traversable nodes, including exits distinct
from the entry. The coarse walk assumes internal travel is possible, so
same-region queries return `true` and only the fine search confirms a route.
Every boundary crossing is a portal, so `false` lets `znavgraph_find_path`
return `ZNAVGRAPH_UNREACHABLE` before starting A*.

## Status

`ZNAVGRAPH_OK` reports success. `ZNAVGRAPH_UNREACHABLE` is a valid query with
no route: an untraversable endpoint, a target no portal chain reaches, or a
target whose every route overflows the cost range; the path is empty and
carries the current generation so a negative result can be cached too.
`ZNAVGRAPH_INVALID` reports malformed arguments, out-of-range identifiers,
missing storage or aliasing storage. `ZNAVGRAPH_NO_SPACE` reports a full
table, a short path buffer or a small workspace; a short path buffer reports
the required length in `node_count`.

## Build and test

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_znavgraph.c -lm -o test_znavgraph
./test_znavgraph
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o znavgraph
./znavgraph selftest
```

The test asserts every scenario and prints one deterministic 64-bit digest,
`5d4041df102e5467`, over statuses, costs and node sequences. It compares the
search with an exact uniform-cost reference over a four-region lattice in
four blocking states, blocks and reopens edges and nodes to check reroutes,
unreachable results and the generation counter, resolves an equal-cost tie to
the lower identifier, stores a self-loop it never takes, rejects invalid
costs and coordinates, fills every table, and passes NULL, empty, short and
aliasing storage. `tests/znavgraph_oracle.inc` holds the lattice builder and
the reference search and is included by `tests/test_znavgraph.c`.

## Layout

- `src/znavgraph.c` table lifecycle, obstacle edits, generation, path checks
- `src/znavgraph_search.c` validation, adjacency index, A*, path emission
- `src/znavgraph_heap.c` indexed binary min-heap with identifier tie-breaks
- `src/znavgraph_region.c` coarse portal connectivity
- `app/main.c` a two-region demonstration with `selftest`

## License

Apache-2.0. See `LICENSE`.
