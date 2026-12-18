/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldcell_internal.h"
#include <string.h>

static zwc_status at_state(zwc_manager *manager, size_t index,
                           zwc_state state)
{
    if (!zwc_valid(manager) || index >= manager->capacity)
        return ZWC_ERR_INVALID;
    return manager->cells[index].state == state ? ZWC_OK : ZWC_ERR_STATE;
}

zwc_status zwc_begin_load(zwc_manager *manager, size_t index)
{
    zwc_status status = at_state(manager, index, ZWC_PREFETCHING);
    if (status == ZWC_OK) manager->cells[index].state = ZWC_LOADING;
    return status;
}

static zwc_status stamp_use(zwc_manager *manager, size_t index)
{
    if (manager->use_clock == UINT64_MAX) return ZWC_ERR_OVERFLOW;
    manager->cells[index].last_used = ++manager->use_clock;
    return ZWC_OK;
}

zwc_status zwc_finish_load(zwc_manager *manager, size_t index)
{
    zwc_status status = at_state(manager, index, ZWC_LOADING);
    if (status != ZWC_OK) return status;
    status = stamp_use(manager, index);
    if (status == ZWC_OK) manager->cells[index].state = ZWC_RESIDENT;
    return status;
}

zwc_status zwc_touch(zwc_manager *manager, size_t index)
{
    zwc_state state;
    if (!zwc_valid(manager) || index >= manager->capacity)
        return ZWC_ERR_INVALID;
    state = manager->cells[index].state;
    if (state != ZWC_RESIDENT && state != ZWC_ACTIVE) return ZWC_ERR_STATE;
    return stamp_use(manager, index);
}

zwc_status zwc_activate(zwc_manager *manager, size_t index)
{
    zwc_status status = at_state(manager, index, ZWC_RESIDENT);
    if (status != ZWC_OK) return status;
    status = zwc_touch(manager, index);
    if (status == ZWC_OK) manager->cells[index].state = ZWC_ACTIVE;
    return status;
}

zwc_status zwc_begin_deactivate(zwc_manager *manager, size_t index)
{
    zwc_status status = at_state(manager, index, ZWC_ACTIVE);
    if (status == ZWC_OK) manager->cells[index].state = ZWC_DEACTIVATING;
    return status;
}

zwc_status zwc_finish_deactivate(zwc_manager *manager, size_t index)
{
    zwc_status status = at_state(manager, index, ZWC_DEACTIVATING);
    if (status == ZWC_OK) manager->cells[index].state = ZWC_RESIDENT;
    return status;
}

zwc_status zwc_set_dirty(zwc_manager *manager, size_t index, bool dirty)
{
    zwc_state state;
    if (!zwc_valid(manager) || index >= manager->capacity)
        return ZWC_ERR_INVALID;
    state = manager->cells[index].state;
    if (state != ZWC_RESIDENT && state != ZWC_ACTIVE &&
        state != ZWC_DEACTIVATING)
        return ZWC_ERR_STATE;
    manager->cells[index].dirty = dirty;
    return ZWC_OK;
}

zwc_status zwc_set_pinned(zwc_manager *manager, size_t index, bool pinned)
{
    if (!zwc_valid(manager) || index >= manager->capacity)
        return ZWC_ERR_INVALID;
    if (manager->cells[index].state == ZWC_UNLOADED ||
        manager->cells[index].state == ZWC_EVICTING)
        return ZWC_ERR_STATE;
    manager->cells[index].pinned = pinned;
    return ZWC_OK;
}

static zwc_status start_eviction(zwc_manager *manager, size_t index)
{
    zwc_cell *cell = &manager->cells[index];
    if (cell->state == ZWC_ACTIVE || cell->pinned) return ZWC_ERR_PROTECTED;
    if (cell->state != ZWC_RESIDENT) return ZWC_ERR_STATE;
    if (cell->dirty && manager->flush_clock == UINT64_MAX)
        return ZWC_ERR_OVERFLOW;
    cell->state = ZWC_EVICTING;
    cell->flush_pending = cell->dirty;
    cell->flush_order = cell->dirty ? ++manager->flush_clock : 0;
    return ZWC_OK;
}

zwc_status zwc_evict_cell(zwc_manager *manager, size_t index)
{
    if (!zwc_valid(manager) || index >= manager->capacity)
        return ZWC_ERR_INVALID;
    return start_eviction(manager, index);
}

zwc_status zwc_next_flush(const zwc_manager *manager, size_t *out_index)
{
    size_t selected = ZWC_NPOS;
    if (!out_index || !zwc_valid(manager)) return ZWC_ERR_INVALID;
    if (zwc_output_alias(manager, out_index, sizeof *out_index))
        return ZWC_ERR_INVALID;
    *out_index = ZWC_NPOS;
    for (size_t i = 0; i < manager->capacity; ++i) {
        const zwc_cell *cell = &manager->cells[i];
        if (cell->state != ZWC_EVICTING || !cell->flush_pending) continue;
        if (selected == ZWC_NPOS ||
            cell->flush_order < manager->cells[selected].flush_order)
            selected = i;
    }
    if (selected == ZWC_NPOS) return ZWC_ERR_NOT_FOUND;
    *out_index = selected;
    return ZWC_OK;
}

static zwc_status release_cell(zwc_manager *manager, zwc_cell *cell)
{
    if (manager->ram_used < cell->ram_bytes ||
        manager->vram_used < cell->vram_bytes)
        return ZWC_ERR_INVALID;
    manager->ram_used -= cell->ram_bytes;
    manager->vram_used -= cell->vram_bytes;
    memset(cell, 0, sizeof *cell);
    return ZWC_OK;
}

zwc_status zwc_abort_load(zwc_manager *manager, size_t index)
{
    if (!zwc_valid(manager) || index >= manager->capacity)
        return ZWC_ERR_INVALID;
    zwc_cell *cell = &manager->cells[index];
    if (cell->state != ZWC_PREFETCHING && cell->state != ZWC_LOADING)
        return ZWC_ERR_STATE;
    return release_cell(manager, cell);
}

zwc_status zwc_finish_eviction(zwc_manager *manager, size_t index)
{
    zwc_status status = at_state(manager, index, ZWC_EVICTING);
    if (status != ZWC_OK) return status;
    zwc_cell *cell = &manager->cells[index];
    if (cell->dirty || cell->flush_pending) return ZWC_ERR_FLUSH_PENDING;
    return release_cell(manager, cell);
}

zwc_status zwc_finish_flush(zwc_manager *manager, size_t index)
{
    zwc_cell *cell;
    zwc_status status = at_state(manager, index, ZWC_EVICTING);
    if (status != ZWC_OK) return status;
    cell = &manager->cells[index];
    if (!cell->dirty || !cell->flush_pending) return ZWC_ERR_STATE;
    return release_cell(manager, cell);
}

zwc_status zwc_abort_flush(zwc_manager *manager, size_t index)
{
    zwc_status status = at_state(manager, index, ZWC_EVICTING);
    if (status != ZWC_OK) return status;
    zwc_cell *cell = &manager->cells[index];
    if (!cell->dirty || !cell->flush_pending) return ZWC_ERR_STATE;
    cell->state = ZWC_RESIDENT;
    cell->flush_pending = false;
    cell->flush_order = 0;
    return ZWC_OK;
}

static void release_deficits(const zwc_manager *manager, uint64_t ram,
                             uint64_t vram, uint64_t deficits[2])
{
    uint64_t ram_room = manager->config.ram_budget - manager->ram_used;
    uint64_t vram_room = manager->config.vram_budget - manager->vram_used;
    deficits[0] = ram > ram_room ? ram - ram_room : 0;
    deficits[1] = vram > vram_room ? vram - vram_room : 0;
}

static bool older_candidate(const zwc_manager *manager, size_t a, size_t b)
{
    const zwc_cell *left = &manager->cells[a];
    const zwc_cell *right = &manager->cells[b];
    uint64_t left_distance, right_distance;
    if (left->last_used != right->last_used)
        return left->last_used < right->last_used;
    left_distance = zwc_distance2(manager, left->coord);
    right_distance = zwc_distance2(manager, right->coord);
    if (left_distance != right_distance) return left_distance > right_distance;
    return zwc_coord_compare(left->coord, right->coord) < 0;
}

static size_t select_victim(const zwc_manager *manager, const uint64_t deficits[2],
                            size_t previous)
{
    size_t selected = ZWC_NPOS;
    for (size_t i = 0; i < manager->capacity; ++i) {
        const zwc_cell *cell = &manager->cells[i];
        if (cell->state != ZWC_RESIDENT || cell->pinned) continue;
        if (!(deficits[0] && cell->ram_bytes) &&
            !(deficits[1] && cell->vram_bytes)) continue;
        if (previous != ZWC_NPOS && !older_candidate(manager, previous, i))
            continue;
        if (selected == ZWC_NPOS || older_candidate(manager, i, selected))
            selected = i;
    }
    return selected;
}

static void subtract_size(const zwc_cell *cell, uint64_t deficits[2])
{
    deficits[0] = cell->ram_bytes >= deficits[0] ? 0
        : deficits[0] - cell->ram_bytes;
    deficits[1] = cell->vram_bytes >= deficits[1] ? 0
        : deficits[1] - cell->vram_bytes;
}

zwc_status zwc_make_room(zwc_manager *manager, uint64_t ram_bytes,
                         uint64_t vram_bytes)
{
    uint64_t deficits[2];
    if (!zwc_valid(manager)) return ZWC_ERR_INVALID;
    if (ram_bytes > manager->config.ram_budget ||
        vram_bytes > manager->config.vram_budget)
        return ZWC_ERR_BUDGET;
    release_deficits(manager, ram_bytes, vram_bytes, deficits);
    for (size_t i = 0; i < manager->capacity; ++i)
        if (manager->cells[i].state == ZWC_EVICTING)
            subtract_size(&manager->cells[i], deficits);

    /* Deficits only shrink, so a skipped cell cannot become useful later.
       Walk the strict victim order without mutating cells, then replay it. */
    uint64_t remaining[2] = {deficits[0], deficits[1]};
    uint64_t flush_slots = UINT64_MAX - manager->flush_clock;
    size_t previous = ZWC_NPOS;
    while (remaining[0] || remaining[1]) {
        previous = select_victim(manager, remaining, previous);
        if (previous == ZWC_NPOS) return ZWC_ERR_BUDGET;
        const zwc_cell *cell = &manager->cells[previous];
        if (cell->dirty) {
            if (!flush_slots) return ZWC_ERR_OVERFLOW;
            --flush_slots;
        }
        subtract_size(cell, remaining);
    }
    while (deficits[0] || deficits[1]) {
        size_t selected = select_victim(manager, deficits, ZWC_NPOS);
        if (selected == ZWC_NPOS) return ZWC_ERR_STATE;
        zwc_status status = start_eviction(manager, selected);
        if (status != ZWC_OK) return status;
        subtract_size(&manager->cells[selected], deficits);
    }
    return ZWC_OK;
}
