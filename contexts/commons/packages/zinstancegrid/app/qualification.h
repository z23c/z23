/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIGRID_QUALIFICATION_H
#define ZIGRID_QUALIFICATION_H

#include "zinstancegrid/zinstancegrid.h"

enum {
    SIDE = 64, CELL_METRES = 250, WORLD_CELLS = SIDE * SIDE,
    LOCAL_PAGES = 9, PAGE_ROWS = (10000000 + WORLD_CELLS - 1) / WORLD_CELLS,
    LOCAL_ROWS = LOCAL_PAGES * PAGE_ROWS, MESHES = 2, MATERIALS = 2,
    KEYS = MESHES * MATERIALS * ZIGRID_LODS
};

typedef struct {
    zigrid_cell cells[WORLD_CELLS];
    zigrid_page pages[LOCAL_PAGES];
    zigrid_entry entries[LOCAL_ROWS];
    zigrid_slot slots[LOCAL_ROWS];
    zigrid_instance staging[PAGE_ROWS];
    struct zins_item items[LOCAL_ROWS];
    uint32_t ids[LOCAL_ROWS], cursor[KEYS], draw_key[KEYS];
    zins_draw_indirect draw[KEYS];
} qualification_storage;

static const zins_geometry qualification_geometry[MESHES * ZIGRID_LODS] = {
    {96, 0, 0}, {48, 96, 0}, {12, 144, 0}, {6, 156, 0},
    {192, 0, 64}, {96, 192, 64}, {24, 288, 64}, {6, 312, 64}
};

static zigrid_instance authored_row(zcell_coord coord, uint32_t index)
{
    uint32_t seed = ((uint32_t)(coord.x + SIDE / 2) * SIDE + (uint32_t)(coord.z + SIDE / 2))
                    * PAGE_ROWS + index;
    seed = (seed ^ (seed >> 16)) * UINT32_C(0x7feb352d);
    seed = (seed ^ (seed >> 15)) * UINT32_C(0x846ca68b);
    seed ^= seed >> 16;
    return (zigrid_instance){
        .position = {(float)coord.x * CELL_METRES + (float)(seed % 249) + 0.5f,
                     2 + (float)((seed >> 8) % 16),
                     (float)coord.z * CELL_METRES + (float)((seed >> 16) % 249) + 0.5f},
        .rotation = {1, 0, 0, 0}, .scale = 0.5f + (float)((seed >> 24) % 8) * 0.25f,
        .radius = 0.25f + (float)((seed >> 28) % 8) * 0.125f,
        .mesh = seed % MESHES, .material = (seed >> 1) % MATERIALS
    };
}

static bool world_open(zigrid *grid, qualification_storage *s, uint32_t total)
{
    for (uint32_t x = 0; x < SIDE; ++x)
        for (uint32_t z = 0; z < SIDE; ++z) {
            uint32_t i = x * SIDE + z;
            s->cells[i] = (zigrid_cell){
                .coord = {(int64_t)x - SIDE / 2, 0, (int64_t)z - SIDE / 2},
                .authored_count = total / WORLD_CELLS + (i < total % WORLD_CELLS)
            };
        }
    zigrid_storage storage = {
        s->cells, s->pages, s->entries, s->slots, WORLD_CELLS, LOCAL_PAGES, PAGE_ROWS,
        MESHES, MATERIALS, CELL_METRES
    };
    return zigrid_init(grid, &storage) == ZCONTRACT_OK;
}

static bool stream_local(zigrid *grid, qualification_storage *s, struct zcol_vec3 camera,
                         uint32_t *expected)
{
    zcell_coord center;
    if (zcell_coord_of(&grid->mapping, (zcell_vec3){camera.x, camera.y, camera.z},
                       &center) != ZCELL_OK)
        return false;
    *expected = 0;
    for (int x = -1; x <= 1; ++x)
        for (int z = -1; z <= 1; ++z) {
            zcell_coord coord = {center.x + x, center.y, center.z + z};
            const zigrid_cell *cell = zigrid_find(grid, coord);
            if (!cell)
                return false;
            uint32_t count = cell->authored_count;
            for (uint32_t i = 0; i < count; ++i)
                s->staging[i] = authored_row(coord, i);
            if (zigrid_load(grid, coord, s->staging, count) != ZCONTRACT_OK)
                return false;
            *expected += count;
        }
    return true;
}

static zigrid_view camera_view(float direction)
{
    return (zigrid_view){
        .origin = {125, 4, 125}, .forward = {0, 0, direction},
        .plane = {{1, 0, direction, 0}, {-1, 0, direction, 0},
                  {0, 1, direction, 0}, {0, -1, direction, 0},
                  {0, 0, direction, -3}, {0, 0, -direction, 400}},
        .max_distance = 320, .near_z = 3, .focal_pixels = 240,
        .lod_pixels = {48, 16, 4}, .min_pixels = 0.6f
    };
}

static zins_output frame_output(qualification_storage *s)
{
    return (zins_output){
        .capacity = LOCAL_ROWS, .buckets = KEYS, .ids = s->ids, .items = s->items,
        .cursor = s->cursor, .draw_key = s->draw_key, .draw = s->draw
    };
}

static bool counts_match(zigrid_stats stats, const zins_output *out,
                         uint32_t total, uint32_t resident)
{
    uint32_t packed = 0;
    for (uint32_t i = 0; i < out->draws; ++i) {
        if (out->draw[i].first_instance != packed)
            return false;
        packed += out->draw[i].instance_count;
    }
    return stats.authored_total == total && stats.resident_count == resident &&
           (uint64_t)resident * 100 < total && resident >= packed && packed > 0 &&
           packed == stats.visible_count && packed == out->visible &&
           stats.draw_batches == out->draws && stats.cells_culled > 0 &&
           stats.cells_visible > 0 && stats.cells_tested == LOCAL_PAGES &&
           stats.cells_culled + stats.cells_visible <= stats.cells_tested &&
           stats.instances_tested < resident;
}

#endif
