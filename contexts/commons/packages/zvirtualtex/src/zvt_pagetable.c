/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvirtualtex/zvirtualtex.h>

#include <string.h>

static uint32_t ceil_div(uint32_t n, uint32_t d)
{
    return (n - 1) / d + 1;
}

static size_t layout(uint32_t width, uint32_t height, uint32_t tile_size,
                     zvt_page_table *table)
{
    if (!width || !height || width > ZVT_MAX_EXTENT || height > ZVT_MAX_EXTENT ||
        !tile_size || tile_size > ZVT_MAX_EXTENT || (tile_size & (tile_size - 1)))
        return 0;
    size_t offset = 0;
    for (uint32_t mip = 0; mip < ZVT_MAX_MIPS; mip++) {
        uint32_t columns = ceil_div(width, tile_size);
        uint32_t rows = ceil_div(height, tile_size);
        if (columns > (SIZE_MAX / sizeof(uint32_t) - offset) / rows)
            return 0;
        if (table)
            table->levels[mip] = (zvt_level){.offset = offset, .columns = columns, .rows = rows};
        offset += (size_t)columns * rows;
        if (width == 1 && height == 1) {
            if (table)
                table->mip_count = mip + 1;
            return offset;
        }
        width = ceil_div(width, 2);
        height = ceil_div(height, 2);
    }
    return 0;
}

size_t zvt_page_table_count(uint32_t width, uint32_t height, uint32_t tile_size)
{
    return layout(width, height, tile_size, NULL);
}

bool zvt_page_table_init(zvt_page_table *table, uint32_t tex_id,
                         uint32_t width, uint32_t height, uint32_t tile_size,
                         uint32_t *entries, size_t entry_count)
{
    if (!table || !entries)
        return false;
    zvt_page_table initialized = {
        .entries = entries, .tex_id = tex_id, .width = width, .height = height,
        .tile_size = tile_size,
    };
    size_t needed = layout(width, height, tile_size, &initialized);
    if (!needed || entry_count < needed)
        return false;
    memset(entries, 0, needed * sizeof *entries);
    *table = initialized;
    return true;
}

static size_t entry_index(const zvt_level *level, zvt_tile tile)
{
    return level->offset + (size_t)tile.y * level->columns + tile.x;
}

bool zvt_page_read(const zvt_page_table *table, zvt_tile tile, uint32_t *texel)
{
    if (!table || !texel || tile.tex_id != table->tex_id || tile.mip >= table->mip_count)
        return false;
    const zvt_level *level = &table->levels[tile.mip];
    if (tile.x >= level->columns || tile.y >= level->rows)
        return false;
    *texel = table->entries[entry_index(level, tile)];
    return true;
}

uint32_t zvt_page_pack(uint8_t x, uint8_t y, uint8_t mip, uint8_t flags)
{
    return (uint32_t)x | (uint32_t)y << 8 | (uint32_t)mip << 16 | (uint32_t)flags << 24;
}

bool zvt_page_dirty(const zvt_page_table *table, uint32_t mip, zvt_rect *rect)
{
    if (!table || !rect || mip >= table->mip_count)
        return false;
    *rect = table->levels[mip].dirty;
    return rect->x0 != rect->x1;
}

bool zvt_page_clear_dirty(zvt_page_table *table, uint32_t mip)
{
    if (!table || mip >= table->mip_count)
        return false;
    table->levels[mip].dirty = (zvt_rect){0};
    return true;
}

static void mark_dirty(zvt_rect *r, uint32_t x, uint32_t y)
{
    if (r->x0 == r->x1) {
        *r = (zvt_rect){x, y, x + 1, y + 1};
        return;
    }
    if (x < r->x0)
        r->x0 = x;
    if (y < r->y0)
        r->y0 = y;
    if (x >= r->x1)
        r->x1 = x + 1;
    if (y >= r->y1)
        r->y1 = y + 1;
}

static void repoint(zvt_page_table *table, zvt_tile tile, uint32_t texel, bool top)
{
    zvt_level *level = &table->levels[tile.mip];
    if (tile.x >= level->columns || tile.y >= level->rows)
        return;
    uint32_t *entry = &table->entries[entry_index(level, tile)];
    if (*entry == texel)
        return;
    /* A resident child owns its entire subtree until another resident boundary. */
    if (!top && (*entry >> 24 & ZVT_PAGE_VALID) && (*entry >> 16 & 255u) == tile.mip)
        return;
    *entry = texel;
    mark_dirty(&level->dirty, tile.x, tile.y);
    if (!tile.mip)
        return;
    tile.mip--;
    tile.x *= 2;
    tile.y *= 2;
    for (uint32_t y = 0; y < 2; y++) {
        for (uint32_t x = 0; x < 2; x++) {
            zvt_tile child = {tile.tex_id, tile.mip, tile.x + x, tile.y + y};
            repoint(table, child, texel, false);
        }
    }
}

/* Called only by the atlas after validating the residency transition. */
void zvt_page_repoint(zvt_page_table *table, zvt_tile tile, uint32_t texel)
{
    repoint(table, tile, texel, true);
}
