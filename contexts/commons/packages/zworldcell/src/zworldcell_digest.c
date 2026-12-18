/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldcell_internal.h"

static uint64_t feed_byte(uint64_t hash, unsigned char byte)
{
    return (hash ^ byte) * UINT64_C(1099511628211);
}

static uint64_t feed_word(uint64_t hash, uint64_t word, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash = feed_byte(hash, (unsigned char)word);
        word >>= 8;
    }
    return hash;
}

static size_t resident_count(const zwc_manager *manager)
{
    size_t count = 0;
    for (size_t i = 0; i < manager->capacity; ++i)
        count += manager->cells[i].state != ZWC_UNLOADED;
    return count;
}

static size_t next_resident(const zwc_manager *manager,
                            zwc_coord previous, bool have_previous)
{
    size_t selected = ZWC_NPOS;
    for (size_t i = 0; i < manager->capacity; ++i) {
        zwc_coord coord = manager->cells[i].coord;
        int after = have_previous ? zwc_coord_compare(coord, previous) : 1;
        if (manager->cells[i].state == ZWC_UNLOADED || after <= 0) continue;
        if (selected == ZWC_NPOS ||
            zwc_coord_compare(coord, manager->cells[selected].coord) < 0)
            selected = i;
    }
    return selected;
}

static uint64_t feed_cell(uint64_t hash, const zwc_cell *cell)
{
    unsigned flags = (unsigned)cell->dirty | ((unsigned)cell->pinned << 1) |
                     ((unsigned)cell->flush_pending << 2);
    hash = feed_word(hash, (uint32_t)cell->coord.x, 4);
    hash = feed_word(hash, (uint32_t)cell->coord.y, 4);
    hash = feed_word(hash, (uint32_t)cell->coord.z, 4);
    hash = feed_word(hash, (uint32_t)cell->state, 4);
    hash = feed_word(hash, cell->ram_bytes, 8);
    hash = feed_word(hash, cell->vram_bytes, 8);
    return feed_word(hash, flags, 1);
}

zwc_status zwc_residency_digest(const zwc_manager *manager, uint64_t *out)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t count, index = ZWC_NPOS;
    zwc_coord previous = {0};
    if (!out || !zwc_valid(manager)) return ZWC_ERR_INVALID;
    if (zwc_output_alias(manager, out, sizeof *out)) return ZWC_ERR_INVALID;
    *out = 0;
    count = resident_count(manager);
    for (size_t i = 0; i < count; ++i) {
        index = next_resident(manager, previous, i != 0);
        if (index == ZWC_NPOS) return ZWC_ERR_INVALID;
        previous = manager->cells[index].coord;
        hash = feed_cell(hash, &manager->cells[index]);
    }
    *out = hash;
    return ZWC_OK;
}
