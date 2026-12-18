/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvirtualtex/zvirtualtex.h>

#include <string.h>

void zvt_page_repoint(zvt_page_table *table, zvt_tile tile, uint32_t texel);

static bool tile_equal(zvt_tile a, zvt_tile b)
{
    return a.tex_id == b.tex_id && a.mip == b.mip && a.x == b.x && a.y == b.y;
}

static uint32_t tile_hash(zvt_tile tile)
{
    uint32_t hash = tile.tex_id * UINT32_C(0x9e3779b9) ^ tile.mip * UINT32_C(0x85ebca6b)
                  ^ tile.x * UINT32_C(0xc2b2ae35) ^ tile.y * UINT32_C(0x27d4eb2f);
    hash ^= hash >> 16;
    hash *= UINT32_C(0x7feb352d);
    hash ^= hash >> 15;
    hash *= UINT32_C(0x846ca68b);
    return hash ^ (hash >> 16);
}

size_t zvt_atlas_hash_count(uint32_t columns, uint32_t rows)
{
    if (!columns || !rows || columns > 256 || rows > 256)
        return 0;
    size_t count = 2;
    while (count < 2u * columns * rows)
        count *= 2;
    return count;
}

bool zvt_atlas_init(zvt_atlas *atlas, uint32_t columns, uint32_t rows,
                    uint32_t tile_size, uint32_t gutter,
                    zvt_slot *slots, size_t slot_count,
                    uint32_t *hash, size_t hash_count)
{
    size_t needed = zvt_atlas_hash_count(columns, rows);
    if (!atlas || !needed || !slots || !hash || hash_count < needed ||
        slot_count < columns * rows || !tile_size || tile_size > ZVT_MAX_EXTENT ||
        (tile_size & (tile_size - 1)) || gutter > tile_size)
        return false;
    *atlas = (zvt_atlas){
        .slots = slots, .hash = hash, .capacity = columns * rows,
        .hash_mask = (uint32_t)(needed - 1), .oldest = ZVT_NO_SLOT, .newest = ZVT_NO_SLOT,
        .columns = columns, .rows = rows, .tile_size = tile_size, .gutter = gutter,
    };
    memset(hash, 0, needed * sizeof *hash);
    return true;
}

/* Hash cells store slot + 1, with zero denoting an empty probe terminator. */
static uint32_t hash_cell(const zvt_atlas *atlas, zvt_tile tile)
{
    uint32_t cell = tile_hash(tile) & atlas->hash_mask;
    while (atlas->hash[cell] &&
           !tile_equal(atlas->slots[atlas->hash[cell] - 1].tile, tile))
        cell = (cell + 1) & atlas->hash_mask;
    return cell;
}

uint32_t zvt_atlas_find(const zvt_atlas *atlas, zvt_tile tile)
{
    if (!atlas || !atlas->capacity)
        return ZVT_NO_SLOT;
    return atlas->hash[hash_cell(atlas, tile)] - UINT32_C(1);
}

static void hash_erase(zvt_atlas *atlas, zvt_tile tile)
{
    uint32_t mask = atlas->hash_mask;
    uint32_t hole = hash_cell(atlas, tile);
    for (uint32_t cell = (hole + 1) & mask; atlas->hash[cell]; cell = (cell + 1) & mask) {
        uint32_t home = tile_hash(atlas->slots[atlas->hash[cell] - 1].tile) & mask;
        if (((hole - home) & mask) < ((cell - home) & mask)) {
            atlas->hash[hole] = atlas->hash[cell];
            hole = cell;
        }
    }
    atlas->hash[hole] = 0;
}

static void lru_remove(zvt_atlas *atlas, uint32_t index)
{
    zvt_slot *slot = &atlas->slots[index];
    if (slot->prev == ZVT_NO_SLOT)
        atlas->oldest = slot->next;
    else
        atlas->slots[slot->prev].next = slot->next;
    if (slot->next == ZVT_NO_SLOT)
        atlas->newest = slot->prev;
    else
        atlas->slots[slot->next].prev = slot->prev;
}

static void lru_append(zvt_atlas *atlas, uint32_t index)
{
    zvt_slot *slot = &atlas->slots[index];
    slot->prev = atlas->newest;
    slot->next = ZVT_NO_SLOT;
    if (atlas->newest == ZVT_NO_SLOT)
        atlas->oldest = index;
    else
        atlas->slots[atlas->newest].next = index;
    atlas->newest = index;
}

bool zvt_atlas_touch(zvt_atlas *atlas, uint32_t slot)
{
    if (!atlas || slot >= atlas->used)
        return false;
    if (!atlas->slots[slot].pinned && atlas->newest != slot) {
        lru_remove(atlas, slot);
        lru_append(atlas, slot);
    }
    return true;
}

static const zvt_page_table *table_for(const zvt_atlas *atlas,
                                       const zvt_page_table *tables, size_t count,
                                       zvt_tile tile)
{
    if (!atlas || !atlas->capacity || !tables || tile.tex_id >= count)
        return NULL;
    const zvt_page_table *table = &tables[tile.tex_id];
    uint32_t texel;
    if ((table->owner && table->owner != atlas) || table->tile_size != atlas->tile_size ||
        !zvt_page_read(table, tile, &texel))
        return NULL;
    return table;
}

static bool upload_allowed(const zvt_atlas *atlas, const zvt_page_table *tables,
                           size_t count, zvt_tile tile, bool pin)
{
    const zvt_page_table *table = table_for(atlas, tables, count, tile);
    if (!table || zvt_atlas_find(atlas, tile) != ZVT_NO_SLOT)
        return false;
    uint32_t root = table->mip_count - 1;
    if (tile.mip == root)
        return pin;
    return (table->entries[table->levels[root].offset] >> 24 & ZVT_PAGE_VALID) != 0;
}

bool zvt_plan_upload(const zvt_atlas *atlas, const zvt_page_table *tables,
                     size_t table_count, zvt_tile tile, bool pin, zvt_upload_cmd *command)
{
    if (!command || !upload_allowed(atlas, tables, table_count, tile, pin))
        return false;
    bool evict = atlas->used == atlas->capacity;
    uint32_t slot = evict ? atlas->oldest : atlas->used;
    if (slot == ZVT_NO_SLOT)
        return false;
    *command = (zvt_upload_cmd){.tile = tile, .slot = slot, .has_eviction = evict, .pin = pin};
    if (evict)
        command->evicted = atlas->slots[slot].tile;
    return true;
}

static bool eviction_fallback(const zvt_atlas *atlas, const zvt_page_table *tables,
                              size_t count, const zvt_upload_cmd *command, uint32_t *fallback)
{
    uint32_t slot = command->slot;
    if (atlas->used != atlas->capacity || slot != atlas->oldest ||
        slot >= atlas->used || atlas->slots[slot].pinned ||
        !tile_equal(atlas->slots[slot].tile, command->evicted))
        return false;
    zvt_tile parent = command->evicted;
    const zvt_page_table *old = table_for(atlas, tables, count, parent);
    if (!old)
        return false;
    parent.mip++;
    parent.x /= 2;
    parent.y /= 2;
    return zvt_page_read(old, parent, fallback) && (*fallback >> 24 & ZVT_PAGE_VALID);
}

bool zvt_apply_upload(zvt_atlas *atlas, zvt_page_table *tables,
                      size_t table_count, const zvt_upload_cmd *command)
{
    if (!command || !upload_allowed(atlas, tables, table_count, command->tile, command->pin))
        return false;
    uint32_t slot = command->slot;
    if (command->has_eviction) {
        uint32_t fallback;
        if (!eviction_fallback(atlas, tables, table_count, command, &fallback))
            return false;
        zvt_page_repoint(&tables[command->evicted.tex_id], command->evicted, fallback);
        hash_erase(atlas, command->evicted);
        lru_remove(atlas, slot);
    } else {
        if (slot != atlas->used || slot >= atlas->capacity)
            return false;
        atlas->used++;
    }
    atlas->slots[slot] = (zvt_slot){.tile = command->tile, .pinned = command->pin};
    atlas->hash[hash_cell(atlas, command->tile)] = slot + 1;
    if (!command->pin)
        lru_append(atlas, slot);
    uint8_t flags = ZVT_PAGE_VALID | (command->pin ? ZVT_PAGE_PINNED : 0);
    uint32_t texel = zvt_page_pack((uint8_t)(slot % atlas->columns),
                                   (uint8_t)(slot / atlas->columns),
                                   (uint8_t)command->tile.mip, flags);
    tables[command->tile.tex_id].owner = atlas;
    zvt_page_repoint(&tables[command->tile.tex_id], command->tile, texel);
    return true;
}
