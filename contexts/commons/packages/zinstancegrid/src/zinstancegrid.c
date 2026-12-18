/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "grid_internal.h"

#include <float.h>
#include <math.h>

#define HANDLE_TAG UINT8_C(0x69)

static int compare(zcell_coord a, zcell_coord b)
{
    if (a.x != b.x)
        return a.x < b.x ? -1 : 1;
    if (a.y != b.y)
        return a.y < b.y ? -1 : 1;
    return (a.z > b.z) - (a.z < b.z);
}

static bool valid_storage(const zigrid_storage *s)
{
    return s && s->cells && s->pages && s->entries && s->slots &&
           s->cell_count && s->page_count && s->page_size && s->meshes &&
           s->materials && isfinite(s->cell_size) && s->cell_size > 0 &&
           s->cell_size <= FLT_MAX;
}

static bool valid_extent(const zigrid_storage *s)
{
    uint64_t slots = (uint64_t)s->page_count * s->page_size;
    return slots <= UINT32_MAX && zi_array_fits(slots, sizeof(zigrid_entry)) &&
           zi_array_fits(slots, sizeof(zigrid_slot)) &&
           zi_array_fits(s->page_count, sizeof(zigrid_page)) &&
           zi_array_fits(s->cell_count, sizeof(zigrid_cell)) &&
           s->meshes <= UINT32_MAX / ZIGRID_LODS / s->materials;
}

static enum zcontract_err directory_total(const zigrid_storage *s, uint64_t *total)
{
    for (uint32_t i = 0; i < s->cell_count; ++i) {
        if (i && compare(s->cells[i - 1].coord, s->cells[i].coord) >= 0)
            return ZCONTRACT_INVALID_ARG;
        if (s->cells[i].authored_count > s->page_size)
            return ZCONTRACT_CAPACITY;
        *total += s->cells[i].authored_count;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zigrid_init(zigrid *g, const zigrid_storage *s)
{
    if (!g || !valid_storage(s))
        return ZCONTRACT_INVALID_ARG;
    if (!valid_extent(s))
        return ZCONTRACT_OVERFLOW;
    uint64_t total = 0;
    enum zcontract_err err = directory_total(s, &total);
    if (err)
        return err;
    double size = s->cell_size;
    *g = (zigrid){
        .storage = *s,
        .mapping = {size, size, size, 2 * size, 0, 0, 1},
        .authored_total = total,
        .active = ZIGRID_NONE,
        .slots_available = s->page_count * s->page_size
    };
    for (uint32_t i = 0; i < s->cell_count; ++i)
        s->cells[i].page = ZIGRID_NONE;
    for (uint32_t i = 0; i < s->page_count; ++i)
        s->pages[i] = (zigrid_page){.next = i + 1};
    s->pages[s->page_count - 1].next = ZIGRID_NONE;
    for (uint32_t i = 0; i < g->slots_available; ++i)
        s->slots[i] = (zigrid_slot){
            .handle = zcontract_handle_pack(i, 1, HANDLE_TAG), .entry = ZIGRID_NONE, .next = i + 1
        };
    s->slots[g->slots_available - 1].next = ZIGRID_NONE;
    return ZCONTRACT_OK;
}

const zigrid_cell *zigrid_find(const zigrid *g, zcell_coord coord)
{
    if (!g)
        return NULL;
    uint32_t lo = 0, hi = g->storage.cell_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const zigrid_cell *cell = &g->storage.cells[mid];
        int order = compare(coord, cell->coord);
        if (!order)
            return cell;
        if (order < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return NULL;
}

const zigrid_page *zigrid_resident(const zigrid *g, zcell_coord coord)
{
    const zigrid_cell *cell = zigrid_find(g, coord);
    return cell && cell->page != ZIGRID_NONE ? &g->storage.pages[cell->page] : NULL;
}

const zigrid_entry *zigrid_page_entries(const zigrid *g, zcell_coord coord)
{
    const zigrid_cell *cell = zigrid_find(g, coord);
    return cell && cell->page != ZIGRID_NONE ? &g->storage.entries[zi_base(g, cell->page)] : NULL;
}

uint32_t zi_take_slot(zigrid *g)
{
    uint32_t index = g->free_slot;
    g->free_slot = g->storage.slots[index].next;
    --g->slots_available;
    return index;
}

void zi_release_slot(zigrid *g, uint32_t index)
{
    zigrid_slot *slot = &g->storage.slots[index];
    slot->entry = ZIGRID_NONE;
    if (zcontract_handle_advance(&slot->handle) == ZCONTRACT_OK) {
        slot->next = g->free_slot;
        g->free_slot = index;
        ++g->slots_available;
    }
}

const zigrid_entry *zigrid_frame_entry(const zigrid *g, uint32_t id)
{
    if (!g || id >= zi_slots(g) || g->storage.slots[id].entry == ZIGRID_NONE)
        return NULL;
    return &g->storage.entries[g->storage.slots[id].entry];
}

const zigrid_entry *zigrid_get(const zigrid *g, zcontract_handle handle)
{
    uint32_t id = zcontract_handle_unpack(handle).index;
    const zigrid_entry *entry = zigrid_frame_entry(g, id);
    return entry && entry->handle == handle ? entry : NULL;
}
