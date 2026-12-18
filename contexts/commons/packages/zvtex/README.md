# zvtex

Caller-owned C23 virtual texture residency metadata. Apache-2.0. HASH_PQ_ONLY.
The digest is a deterministic regression checksum with no authentication role.

Each texture has a square grid of 2^max_mip tiles per side at mip zero
(max_mip from 0 to 15). Pad smaller dimensions before encoding feedback.
Allocate zvtx_page_count(config) size_t entries and phys_slots_x times
phys_slots_y slots. Preload each texture's root into its row-major texture
index in the atlas before initialization. Roots remain pinned for the cache
lifetime. Keep all storage disjoint and leave cache fields under library control.

Pass one array of native uint32_t quadruples (tex_id, mip, tx, ty) as
zvtx_tile values to zvtx_plan once per frame. Use nondecreasing frame numbers.
Provide at least one scratch entry per distinct tile including residents,
preferably twice that for expected constant-time probing. SIZE_MAX indicates
failure with cache and output preserved. The planner touches sampled fallback
pages, skips residents and emits missing pages by descending mip then descending
hit count, breaking ties by texture and row-major order. The output capacity,
frame budget and unpinned slot count all bound the result.

For each upload, serialize target selection, physical copy and publication
against all other operations and GPU readers. Fence prior sampling before
overwriting a slot. Publish only after the copy completes. On failure restore
any overwritten contents before resuming sampling. The library handles metadata
only. Eviction scans the atlas for the oldest unpinned frame, preferring earlier uploads on ties.
Resolution walks parents by halving both coordinates until a resident tile is
found. Use the returned mip to adjust the sample coordinates within that tile.

Build from this directory with
`cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zvtex.c -o test_zvtex`.
Substitute app/main.c for the test file to run the simulated upload example.
