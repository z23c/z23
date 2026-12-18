/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "grid_internal.h"

void zi_append(zigrid *g, uint32_t page, zigrid_entry entry, uint32_t slot)
{
    zigrid_page *p = &g->storage.pages[page];
    uint32_t index = zi_base(g, page) + p->count;
    zigrid_slot *meta = &g->storage.slots[slot];
    meta->entry = index;
    entry.handle = meta->handle;
    g->storage.entries[index] = entry;
    if (!p->count++)
        p->bounds = entry.bounds;
    else
        zi_expand(&p->bounds, entry.bounds);
}

static enum zcontract_err validate_rows(const zigrid *g, const zigrid_instance *instances,
                                        uint32_t count, const zigrid_cell *cell)
{
    for (uint32_t i = 0; i < count; ++i) {
        zigrid_entry entry;
        zcell_coord coord;
        enum zcontract_err err = zi_prepare(g, &instances[i], &entry, &coord);
        if (err)
            return err;
        if (coord.x != cell->coord.x || coord.y != cell->coord.y || coord.z != cell->coord.z)
            return ZCONTRACT_OUT_OF_RANGE;
    }
    return ZCONTRACT_OK;
}

static uint32_t activate(zigrid *g, zigrid_cell *cell)
{
    uint32_t page = g->free_page;
    zigrid_page *pages = g->storage.pages;
    g->free_page = pages[page].next;
    pages[page] = (zigrid_page){
        .cell = (uint32_t)(cell - g->storage.cells), .prev = ZIGRID_NONE, .next = g->active
    };
    if (g->active != ZIGRID_NONE)
        pages[g->active].prev = page;
    g->active = page;
    cell->page = page;
    return page;
}

enum zcontract_err zigrid_load(zigrid *g, zcell_coord coord,
                              const zigrid_instance *instances, uint32_t count)
{
    if (!g || (!instances && count))
        return ZCONTRACT_INVALID_ARG;
    const zigrid_cell *cell = zigrid_find(g, coord);
    if (!cell)
        return ZCONTRACT_NOT_FOUND;
    if (cell->page != ZIGRID_NONE || count != cell->authored_count)
        return ZCONTRACT_INVALID_ARG;
    if (g->free_page == ZIGRID_NONE || count > g->slots_available)
        return ZCONTRACT_CAPACITY;
    enum zcontract_err err = validate_rows(g, instances, count, cell);
    if (err)
        return err;

    uint32_t page = activate(g, &g->storage.cells[cell - g->storage.cells]);
    for (uint32_t i = 0; i < count; ++i) {
        zigrid_entry entry;
        zcell_coord actual;
        (void)zi_prepare(g, &instances[i], &entry, &actual);
        zi_append(g, page, entry, zi_take_slot(g));
    }
    g->resident_count += count;
    return ZCONTRACT_OK;
}

enum zcontract_err zigrid_mark_saved(zigrid *g, zcell_coord coord)
{
    if (!g)
        return ZCONTRACT_INVALID_ARG;
    const zigrid_cell *cell = zigrid_find(g, coord);
    if (!cell || cell->page == ZIGRID_NONE)
        return ZCONTRACT_NOT_FOUND;
    g->storage.pages[cell->page].dirty = false;
    return ZCONTRACT_OK;
}

static void deactivate(zigrid *g, uint32_t page)
{
    zigrid_page *pages = g->storage.pages;
    zigrid_page p = pages[page];
    if (p.prev == ZIGRID_NONE)
        g->active = p.next;
    else
        pages[p.prev].next = p.next;
    if (p.next != ZIGRID_NONE)
        pages[p.next].prev = p.prev;
    g->storage.cells[p.cell].page = ZIGRID_NONE;
    pages[page] = (zigrid_page){.next = g->free_page};
    g->free_page = page;
}

enum zcontract_err zigrid_unload(zigrid *g, zcell_coord coord)
{
    if (!g)
        return ZCONTRACT_INVALID_ARG;
    const zigrid_cell *cell = zigrid_find(g, coord);
    if (!cell || cell->page == ZIGRID_NONE)
        return ZCONTRACT_NOT_FOUND;
    uint32_t page = cell->page;
    const zigrid_page *p = &g->storage.pages[page];
    if (p->dirty)
        return ZCONTRACT_DENIED;
    const zigrid_entry *rows = &g->storage.entries[zi_base(g, page)];
    for (uint32_t i = 0; i < p->count; ++i)
        zi_release_slot(g, zcontract_handle_unpack(rows[i].handle).index);
    g->resident_count -= p->count;
    deactivate(g, page);
    return ZCONTRACT_OK;
}
