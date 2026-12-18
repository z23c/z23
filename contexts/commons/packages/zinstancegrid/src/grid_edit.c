/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "grid_internal.h"

static enum zcontract_err destination(const zigrid *g, const zigrid_instance *instance,
                                      zigrid_entry *entry, uint32_t *page)
{
    zcell_coord coord;
    enum zcontract_err err = zi_prepare(g, instance, entry, &coord);
    if (err)
        return err;
    const zigrid_cell *cell = zigrid_find(g, coord);
    if (!cell || cell->page == ZIGRID_NONE)
        return ZCONTRACT_NOT_FOUND;
    *page = cell->page;
    return ZCONTRACT_OK;
}

static void record_count(zigrid *g, uint32_t page)
{
    zigrid_page *p = &g->storage.pages[page];
    p->dirty = true;
    g->storage.cells[p->cell].authored_count = p->count;
}

enum zcontract_err zigrid_add(zigrid *g, const zigrid_instance *instance,
                             zcontract_handle *handle)
{
    if (!g || !instance || !handle)
        return ZCONTRACT_INVALID_ARG;
    zigrid_entry entry;
    uint32_t page;
    enum zcontract_err err = destination(g, instance, &entry, &page);
    if (err)
        return err;
    if (g->storage.pages[page].count == g->storage.page_size || !g->slots_available)
        return ZCONTRACT_CAPACITY;
    uint32_t slot = zi_take_slot(g);
    zi_append(g, page, entry, slot);
    record_count(g, page);
    ++g->resident_count;
    ++g->authored_total;
    *handle = g->storage.slots[slot].handle;
    return ZCONTRACT_OK;
}

static void erase(zigrid *g, uint32_t index, uint32_t page)
{
    zigrid_page *p = &g->storage.pages[page];
    zigrid_entry *entries = g->storage.entries;
    bool repair = zi_touches(p->bounds, entries[index].bounds);
    uint32_t last = zi_base(g, page) + --p->count;
    if (last != index) {
        entries[index] = entries[last];
        g->storage.slots[zcontract_handle_unpack(entries[index].handle).index].entry = index;
    }
    if (repair)
        zi_repair(g, page);
    record_count(g, page);
}

enum zcontract_err zigrid_remove(zigrid *g, zcontract_handle handle)
{
    if (!g)
        return ZCONTRACT_INVALID_ARG;
    if (!zigrid_get(g, handle))
        return ZCONTRACT_STALE_HANDLE;
    uint32_t slot = zcontract_handle_unpack(handle).index;
    uint32_t index = g->storage.slots[slot].entry;
    erase(g, index, index / g->storage.page_size);
    zi_release_slot(g, slot);
    --g->resident_count;
    --g->authored_total;
    return ZCONTRACT_OK;
}

static void replace(zigrid *g, uint32_t page, uint32_t index, zigrid_entry entry)
{
    zigrid_page *p = &g->storage.pages[page];
    zigrid_entry *row = &g->storage.entries[index];
    bool repair = zi_touches(p->bounds, row->bounds);
    entry.handle = row->handle;
    *row = entry;
    if (repair)
        zi_repair(g, page);
    else
        zi_expand(&p->bounds, entry.bounds);
    p->dirty = true;
}

enum zcontract_err zigrid_move(zigrid *g, zcontract_handle handle,
                              const zigrid_instance *instance)
{
    if (!g || !instance)
        return ZCONTRACT_INVALID_ARG;
    if (!zigrid_get(g, handle))
        return ZCONTRACT_STALE_HANDLE;
    uint32_t target;
    zigrid_entry entry;
    enum zcontract_err err = destination(g, instance, &entry, &target);
    if (err)
        return err;
    uint32_t slot = zcontract_handle_unpack(handle).index;
    uint32_t index = g->storage.slots[slot].entry;
    uint32_t source = index / g->storage.page_size;
    if (source == target) {
        replace(g, source, index, entry);
        return ZCONTRACT_OK;
    }
    if (g->storage.pages[target].count == g->storage.page_size)
        return ZCONTRACT_CAPACITY;
    erase(g, index, source);
    zi_append(g, target, entry, slot);
    record_count(g, target);
    return ZCONTRACT_OK;
}
