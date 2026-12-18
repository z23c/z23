/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVIRTUALTEX_H
#define ZVIRTUALTEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZVT_MAX_EXTENT 131072u
#define ZVT_MAX_MIPS 18u
#define ZVT_NO_SLOT UINT32_MAX
#define ZVT_PAGE_VALID 1u
#define ZVT_PAGE_PINNED 2u

/* Also the GPU feedback record layout in four uint32_t lanes. */
typedef struct {
    uint32_t tex_id, mip, x, y;
} zvt_tile;

typedef struct {
    zvt_tile tile;
    uint32_t prev, next;
    bool pinned;
} zvt_slot;

typedef struct {
    zvt_slot *slots;
    uint32_t *hash;
    uint32_t capacity, used, hash_mask;
    uint32_t oldest, newest;
    uint32_t columns, rows, tile_size, gutter;
} zvt_atlas;

/* Half-open, in page texels. x0 == x1 denotes an empty rectangle. */
typedef struct {
    uint32_t x0, y0, x1, y1;
} zvt_rect;

typedef struct {
    size_t offset;
    uint32_t columns, rows;
    zvt_rect dirty;
} zvt_level;

typedef struct {
    uint32_t *entries;
    const zvt_atlas *owner;
    zvt_level levels[ZVT_MAX_MIPS];
    uint32_t tex_id, width, height, tile_size, mip_count;
} zvt_page_table;

typedef struct {
    zvt_tile tile, evicted;
    uint32_t slot;
    bool has_eviction, pin;
} zvt_upload_cmd;

typedef struct {
    zvt_tile tile;
    size_t coverage;
} zvt_request;

typedef struct {
    float u, v;
    uint32_t slot, resident_mip;
} zvt_sample;

/* Counts are in elements. A zero required size indicates invalid geometry. */
size_t zvt_atlas_hash_count(uint32_t columns, uint32_t rows);
bool zvt_atlas_init(zvt_atlas *atlas, uint32_t columns, uint32_t rows,
                    uint32_t tile_size, uint32_t gutter,
                    zvt_slot *slots, size_t slot_count,
                    uint32_t *hash, size_t hash_count);
uint32_t zvt_atlas_find(const zvt_atlas *atlas, zvt_tile tile);
bool zvt_atlas_touch(zvt_atlas *atlas, uint32_t slot);

size_t zvt_page_table_count(uint32_t width, uint32_t height, uint32_t tile_size);
bool zvt_page_table_init(zvt_page_table *table, uint32_t tex_id,
                         uint32_t width, uint32_t height, uint32_t tile_size,
                         uint32_t *entries, size_t entry_count);
bool zvt_page_read(const zvt_page_table *table, zvt_tile tile, uint32_t *texel);
uint32_t zvt_page_pack(uint8_t x, uint8_t y, uint8_t mip, uint8_t flags);
bool zvt_page_dirty(const zvt_page_table *table, uint32_t mip, zvt_rect *rect);
bool zvt_page_clear_dirty(zvt_page_table *table, uint32_t mip);

/* tables[tile.tex_id] owns the tile. Initialize each root before rendering.
 * Keep the atlas address stable after the first root is installed.
 * Planning leaves residency unchanged. Apply only once the tile is staged
 * and the caller can order the GPU copies before the next sampling pass. */
bool zvt_plan_upload(const zvt_atlas *atlas, const zvt_page_table *tables,
                     size_t table_count, zvt_tile tile, bool pin,
                     zvt_upload_cmd *command);
bool zvt_apply_upload(zvt_atlas *atlas, zvt_page_table *tables,
                      size_t table_count, const zvt_upload_cmd *command);

/* scratch_count must cover feedback_count. Invalid/unready tiles are ignored.
 * The resolver touches sampled slots and plans up to min(budget, cmd_count)
 * uploads. Apply the resulting command prefix in order. */
bool zvt_feedback(zvt_atlas *atlas, const zvt_page_table *tables, size_t table_count,
                  const zvt_tile *feedback, size_t feedback_count,
                  zvt_request *scratch, size_t scratch_count,
                  zvt_upload_cmd *commands, size_t cmd_count,
                  size_t max_uploads_per_frame, size_t *written);

/* Coordinates use float32 normalized edge UVs. Finite inputs clamp to [0, 1]. */
bool zvt_sample_virtual(const zvt_atlas *atlas, const zvt_page_table *table,
                        uint32_t mip, float u, float v, zvt_sample *sample);

#endif
