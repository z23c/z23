# zhlod

Spatial partition HLOD spatial proxy clustering, merged bounds, and distant draw-call reduction

## World-scale streaming

All storage is caller-owned; nothing allocates.

- **Tree** (`src/hlod_tree.c`): up to 4096 actors grouped into block, district
  and skyline proxies on an octree-aligned grid. Selection uses projected pixel
  size with an `enter_px` / `exit_px` hysteresis band.
- **Impostors** (`src/hlod_impostor.c`): view direction to three tiles and
  barycentric weights of an N x N hemi-octahedral atlas, plus the bake direction
  of each tile.
- **Streaming** (`src/hlod_budget.c`): priority-ranked loads with camera
  velocity lookahead, eviction under `max_vram_bytes`, pinning, and
  coarse-ancestor fallback so no actor is ever left uncovered.

The planner only tracks state: the caller performs the uploads, releases every
evicted resource before starting a load, and calls `zhlod_stream_complete`.
