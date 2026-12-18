# zcell

Open-world spatial cell residency and streaming lifecycle. Pure C23,
caller-owned storage, no heap, Apache-2.0.

The world is a grid of cubic cells addressed by signed 64-bit indices
from double-precision positions. zcell decides; the host does the I/O.

## One tick

1. `zcell_update` activates near cells and marks departed ones EVICTING.
2. Release each EVICTING cell's memory, then `zcell_transition` it to
   `ZCELL_UNLOADED`.
3. `zcell_prefetch_plan` lists untracked cells, most urgent first.
4. `zcell_admit` each one and start its load. On `ZCELL_ERR_BUDGET`, call
   `zcell_make_room` with the candidate's distance and retry later.
5. When a load finishes, move the cell to `ZCELL_RESIDENT`.

`app/main.c` is a complete minimal host.

## Guarantees and limits

- A cell loads inside `load_radius` of the predicted path and unloads
  outside `unload_radius`. Movement smaller than the difference, including
  the change in look-ahead, causes no reload. A sharp high-speed turn can
  cancel cells that were prefetched along the old heading.
- ACTIVE cells sleep only beyond `active_radius` plus the same band.
- Pinned or dirty cells are never evicted. ACTIVE cells and the player's
  own cell are never chosen to free memory.
- The budget is charged at admission and released at UNLOADED.
- Lookups scan the record array; size it for hundreds or low thousands of
  cells. Planning visits the bounding box of the path, so large radii
  relative to `cell_size` cost more.
