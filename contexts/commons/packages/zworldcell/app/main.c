/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldcell/zworldcell.h"
#include <inttypes.h>
#include <stdio.h>

static zwc_cell cells[4];
static zwc_manager manager;

static int drain(unsigned *flushes)
{
    for (;;) {
        size_t index;
        zwc_status status = zwc_next_flush(&manager, &index);
        if (status == ZWC_ERR_NOT_FOUND) break;
        if (status != ZWC_OK || zwc_finish_flush(&manager, index) != ZWC_OK)
            return 0;
        ++*flushes;
    }
    for (size_t i = 0; i < manager.capacity; ++i)
        if (cells[i].state == ZWC_EVICTING &&
            zwc_finish_eviction(&manager, i) != ZWC_OK)
            return 0;
    return 1;
}

static int load(zwc_coord coord, unsigned *flushes)
{
    size_t index = zwc_find(&manager, coord);
    zwc_status status;
    if (index != ZWC_NPOS) return 1;
    status = zwc_request(&manager, coord, 10, 15, &index);
    if (status == ZWC_ERR_BUDGET) {
        if (zwc_make_room(&manager, 10, 15) != ZWC_OK || !drain(flushes))
            return 0;
        status = zwc_request(&manager, coord, 10, 15, &index);
    }
    return status == ZWC_OK && zwc_begin_load(&manager, index) == ZWC_OK &&
           zwc_finish_load(&manager, index) == ZWC_OK;
}

static int stream_step(int32_t step, size_t *previous, unsigned *flushes)
{
    zwc_coord current = {step, step / 32, step / 64};
    zwc_coord next = {step + 1, (step + 1) / 32, (step + 1) / 64};
    zwc_vec3 position = {step + 0.5, step / 32 + 0.5, step / 64 + 0.5};
    size_t index;
    if (zwc_set_player(&manager, position,
                       (zwc_vec3){1.0, 0.03125, 0.015625}) != ZWC_OK)
        return 0;
    if (*previous != ZWC_NPOS &&
        (zwc_begin_deactivate(&manager, *previous) != ZWC_OK ||
         zwc_finish_deactivate(&manager, *previous) != ZWC_OK))
        return 0;
    if (!load(current, flushes)) return 0;
    index = zwc_find(&manager, current);
    if (index == ZWC_NPOS || zwc_activate(&manager, index) != ZWC_OK ||
        zwc_set_dirty(&manager, index, true) != ZWC_OK)
        return 0;
    *previous = index;
    if (!load(next, flushes)) return 0;
    return manager.ram_used <= manager.config.ram_budget &&
           manager.vram_used <= manager.config.vram_budget;
}

int main(void)
{
    zwc_config config = {35, 50, 1.0, 2.0};
    size_t previous = ZWC_NPOS;
    unsigned flushes = 0;
    uint64_t digest;
    if (zwc_manager_init(&manager, cells, 4, config) != ZWC_OK) return 1;
    for (int32_t step = 0; step < 128; ++step)
        if (!stream_step(step, &previous, &flushes)) return 1;
    if (zwc_residency_digest(&manager, &digest) != ZWC_OK) return 1;
    if (printf("cells=128 flushes=%u ram=%" PRIu64 " vram=%" PRIu64
               " digest=%016" PRIx64 "\n", flushes, manager.ram_used,
               manager.vram_used, digest) < 0)
        return 1;
    return 0;
}
