# zvirtualtex

A dependency-free ISO C23 runtime for software-managed GPU virtual textures.
It maps logical textures up to 131,072 × 131,072 pixels onto a fixed physical
atlas and streams the tiles requested by GPU feedback. The 60-frame demo
models a 16 × 16 km world with 32 physical slots and an eight-upload frame cap.

## Storage and setup

All storage belongs to the caller. Initialize a `zvt_atlas` with
`columns * rows` slots and `zvt_atlas_hash_count(columns, rows)` hash words.
The hash uses linear probing at a maximum 50% load and backshift deletion for
expected O(1) lookup. A doubly linked list tracks unpinned slots in LRU order.
Free slots fill in index order. Pinned slots consume budget for the atlas
lifetime. Atlas dimensions are in slots and each axis is limited to 256.

Allocate a `zvt_page_table` for each texture ID using
`zvt_page_table_count(width, height, tile_size)` words per table. Texture IDs
are indices into the caller's table array. Zero-initialize unused descriptors.
Keep the atlas descriptor at a stable address and initialize atlas and tables
together when resetting residency.
All textures using an atlas share its power-of-two tile size. Gutter width is
in pixels on each side. The caller supplies full padded, guttered tile images.
Use adjacent logical texels for interior gutters and extend the image edge
through the unused interior and gutter at the outer boundary.

The logical mip pyramid halves each extent with ceiling division until both
reach one. At each mip the entry dimensions are the logical dimensions divided
by the tile size and rounded up. This gives each child page an ancestor at
`(x >> 1, y >> 1)`. Supply source mips using this geometry, including for
non-power-of-two textures. GPU targets can store each level in a separate
integer image, in padded array layers, or in a packed image with per-level
origin and extent. Levels with one page can repeat, so directly using the mip
chain of one GPU texture would drop levels.

Before rendering a texture, use `zvt_plan_upload` and `zvt_apply_upload` to
install its `(mip_count - 1, 0, 0)` tile with `pin = true`. Optionally pin
additional coarse tiles through the same API. Once a root is installed, every
entry points at its source page or the finest resident ancestor. Installing
or evicting a tile updates its affected descendants, stopping at resident
children. CPU and GPU atlas budgets are separate. The GPU atlas has pixel
dimensions `(columns, rows) * (tile_size + 2 * gutter)`. Add four bytes per
page-table entry, plus any padding imposed by the selected GPU layout, when
accounting for VRAM. Choose atlas dimensions your GPU supports.

## Feedback and uploads

1. Read back tightly packed `(tex_id, mip, x, y)` records in four `uint32_t`
   lanes. Emit the desired page even when the shader sampled a fallback.
   Repeated records count toward coverage. Allocate one `zvt_request` per
   feedback record to hold the resolver's scratch data.
2. Call `zvt_feedback` with the upload budget and command capacity.
   Invalid or unbootstrapped pages are ignored. The resolver touches the
   sampled slots, deduplicates feedback, and orders misses by decreasing
   coverage, decreasing mip number, then increasing texture ID, row and
   column. Each command names a physical slot and any tile it displaces.
   Repeat feedback in later frames to retry misses beyond the upload budget.
3. Stage source data and reserve transfer capacity before applying the
   commands in order. Process an uninterrupted prefix and replan if an upload
   fails to stage. A stale eviction command fails if its victim or LRU
   position has changed. Keep prior GPU readers fenced before recycling a
   slot, then make the tile copies and associated page writes visible before
   the next sampling pass. Retain the staged transfers and dirty rectangles
   for retry if GPU submission fails after applying commands. Serialize access
   to an atlas, its tables and their buffers.
4. For each modified mip, `zvt_page_dirty` returns the bounding rectangle of
   entries written since the last clear. It uses half-open coordinates.
   Read from `entries + levels[mip].offset` with a row pitch of
   `levels[mip].columns` words. Upload that rectangle and clear it after the
   upload has been accepted and ordered. Clean levels require no transfer.

## Shader coordinates

Read the indirection image with an integer texel fetch. `RGBA8_UINT` returns
physical slot X, physical slot Y, resident mip, and flags in that order.
For a `uint32_t` image they occupy bit ranges 0–7, 8–15, 16–23 and 24–31.
Flag bit 0 means valid and bit 1 means pinned. On a big-endian host, unpack
words explicitly when constructing RGBA byte data.

The float32 operations below match `zvt_sample_virtual`. Use the same
rounding and avoid reassociation at page boundaries.

```text
p = clamp(uv, 0, 1) * float2(logical_width, logical_height)
q = min(uint2(p), logical_extent - 1)
page = (q / tile_size) >> desired_mip
slot, resident_mip, flags = fetch(desired_mip, page)
ancestor = page >> (resident_mip - desired_mip)
stride = tile_size + 2 * gutter
local = p / float(1 << resident_mip) - float2(ancestor * tile_size)
within = clamp(local + gutter, 0.5, stride - 0.5)
atlas_uv = (float2(slot * stride) + within) / float2(atlas_slots * stride)
```

A successful software sample returns the normalized atlas coordinates, slot
index, and resident mip. With a gutter of at least one texel, bilinear
filtering can cross the virtual tile edge using that tile's own gutter.
Use atlas level zero and transform explicit virtual gradients with
`logical_extent / (2^resident_mip * atlas_pixel_extent)` if using
anisotropy. The gutter must cover the actual filter footprint. Use a
conservative anisotropy limit or clamp the footprint to the tile when needed.
The sampler exercises coordinate parity and seam continuity on a linear
reference image. Differences in content between mip levels and hardware
filter behavior depend on the caller's tile data and GPU.

## Build and run

From this directory with a C23 compiler such as GCC 14 or newer:

```sh
gcc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude src/*.c tests/test_zvirtualtex.c -o zvt-test
./zvt-test
gcc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude src/*.c app/main.c -o zvt-demo
./zvt-demo
```

The demo reports each frame's cache hit and fallback rates, upload count,
and a deterministic digest of the 60-frame stream. Its VRAM figure models a
four-byte-per-pixel atlas plus tightly packed four-byte page entries.
