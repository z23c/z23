# zassetgraph

Bounded content-addressed asset dependency DAG with a canonical cook order,
fail-closed cycle rejection, incremental dirty propagation and a conservative
reverse asset-to-lighting-region invalidation index.

Pure ISO C23, Apache-2.0, `hash-based content addressing` (the only primitive is FIPS 202
SHA3-256). Storage is entirely caller-owned: the library allocates nothing,
starts no threads and loads no code at runtime.

## Storage model

- A `zag_dag` owns three caller arrays: `zag_node[max_nodes]` (one slot per
  dense asset id), `zag_arc[max_arcs]` and `zag_work_bytes(max_nodes)` work
  bytes. Every entry point rejects NULL, zero capacity, misaligned or
  overlapping storage with `ZAG_ERR_ARG`.
- Asset kinds are MESH, MATERIAL, TEXTURE, LIGHT, PROBE and PREFAB. Every node
  carries a 32-byte content hash and a version.
- An arc runs from parent (dependency) to child (dependent); the child is
  cooked strictly after the parent.
- A `zag_lightdep` index owns `zag_tile_slot[max_tiles]`, `zag_binding[max_bindings]`
  and `zag_tile_link[max_links]`. Tiles carry `(region_id, lightmap_tile_id, probe_id)`.

## Guarantees

- `zag_add_edge` rejects range errors, self-loops, duplicates, absent nodes,
  capacity overflow and any arc that would close a cycle (`ZAG_ERR_CYCLE`)
  without touching the stored graph.
- `zag_topo_sort` returns the lexicographically smallest topological order
  (ties broken by ascending `asset_id`), so the cook order is the same on every
  machine whatever the insertion order.
- `zag_dirty_recook` returns exactly the changed assets plus their transitive
  dependents, in canonical order.
- `zag_lightdep_invalidate` returns the tiles bound to the changed subjects and,
  with `expand_indirect_neighbors`, the 1-ring tiles that can receive one
  indirect bounce from them. Direct and bounce-only tiles are distinguished.
- `zag_digest` and `zag_lightdep_digest` are SHA3-256 over the canonical
  serialization; equal graphs share a digest whatever the insertion order.
- On any error the output count is 0.

## Build and test

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Icontexts/commons/packages/zassetgraph/include \
   contexts/commons/packages/zassetgraph/src/*.c contexts/commons/packages/zassetgraph/app/main.c -o zassetgraph-demo
cc -std=c23 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
   -Icontexts/commons/packages/zassetgraph/include contexts/commons/packages/zassetgraph/src/*.c \
   contexts/commons/packages/zassetgraph/tests/test_zassetgraph.c -o zassetgraph-test
```
