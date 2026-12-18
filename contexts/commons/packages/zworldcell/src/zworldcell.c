/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldcell_internal.h"
#include <math.h>
#include <string.h>

static bool real_ok(double value)
{
    double magnitude = value < 0.0 ? -value : value;
    return isfinite(value) && magnitude <= ZWC_REAL_LIMIT;
}

static bool vec_ok(zwc_vec3 value)
{
    return real_ok(value.x) && real_ok(value.y) && real_ok(value.z);
}

static bool config_ok(zwc_config config)
{
    return real_ok(config.cell_size) && config.cell_size > 0.0 &&
           real_ok(config.lookahead) && config.lookahead >= 0.0;
}

bool zwc_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t x, y;
    if (!a || !b || !a_size || !b_size) return false;
    x = (uintptr_t)a;
    y = (uintptr_t)b;
    return x <= y ? y - x < a_size : x - y < b_size;
}

bool zwc_valid(const zwc_manager *manager)
{
    if (!manager || manager->initialized != ZWC_INITIALIZED ||
        !manager->cells || !manager->capacity)
        return false;
    if (manager->capacity > SIZE_MAX / sizeof *manager->cells)
        return false;
    return config_ok(manager->config) &&
           manager->ram_used <= manager->config.ram_budget &&
           manager->vram_used <= manager->config.vram_budget;
}

bool zwc_output_alias(const zwc_manager *manager, const void *out,
                      size_t out_size)
{
    size_t bytes;
    if (!manager || !out) return false;
    bytes = manager->capacity <= SIZE_MAX / sizeof *manager->cells
        ? manager->capacity * sizeof *manager->cells : 0;
    return zwc_overlap(manager, sizeof *manager, out, out_size) ||
           zwc_overlap(manager->cells, bytes, out, out_size);
}

int zwc_coord_compare(zwc_coord a, zwc_coord b)
{
    if (a.x != b.x) return a.x < b.x ? -1 : 1;
    if (a.y != b.y) return a.y < b.y ? -1 : 1;
    if (a.z != b.z) return a.z < b.z ? -1 : 1;
    return 0;
}

static uint64_t axis_square(int32_t a, int32_t b)
{
    int64_t delta = (int64_t)a - (int64_t)b;
    uint64_t magnitude = delta < 0 ? (uint64_t)-delta : (uint64_t)delta;
    return magnitude * magnitude;
}

static uint64_t add_saturated(uint64_t a, uint64_t b)
{
    return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

uint64_t zwc_distance2(const zwc_manager *manager, zwc_coord coord)
{
    uint64_t distance = axis_square(coord.x, manager->player_cell.x);
    distance = add_saturated(distance, axis_square(coord.y,
                                                   manager->player_cell.y));
    return add_saturated(distance, axis_square(coord.z,
                                               manager->player_cell.z));
}

zwc_status zwc_manager_init(zwc_manager *manager, zwc_cell *cells,
                            size_t capacity, zwc_config config)
{
    size_t bytes;
    if (!manager || (!cells && capacity)) return ZWC_ERR_INVALID;
    if (!capacity) return ZWC_ERR_CAPACITY;
    if (capacity > SIZE_MAX / sizeof *cells) return ZWC_ERR_OVERFLOW;
    if (!config_ok(config)) return ZWC_ERR_INVALID;
    bytes = capacity * sizeof *cells;
    if (zwc_overlap(manager, sizeof *manager, cells, bytes))
        return ZWC_ERR_INVALID;
    memset(cells, 0, bytes);
    memset(manager, 0, sizeof *manager);
    manager->cells = cells;
    manager->capacity = capacity;
    manager->config = config;
    manager->initialized = ZWC_INITIALIZED;
    return ZWC_OK;
}

static bool axis_cell(double value, double size, int32_t *out)
{
    double scaled = value / size;
    int32_t whole;
    if (!isfinite(scaled) || scaled < (double)INT32_MIN ||
        scaled >= -(double)INT32_MIN)
        return false;
    whole = (int32_t)scaled;
    if (scaled < (double)whole) {
        if (whole == INT32_MIN) return false;
        --whole;
    }
    *out = whole;
    return true;
}

static zwc_status convert_position(const zwc_manager *manager,
                                   zwc_vec3 position, zwc_coord *out)
{
    double values[3] = {position.x, position.y, position.z};
    int32_t coordinates[3];
    if (!vec_ok(position)) return ZWC_ERR_INVALID;
    for (size_t axis = 0; axis < 3; ++axis)
        if (!axis_cell(values[axis], manager->config.cell_size,
                       &coordinates[axis]))
            return ZWC_ERR_OVERFLOW;
    out->x = coordinates[0];
    out->y = coordinates[1];
    out->z = coordinates[2];
    return ZWC_OK;
}

zwc_status zwc_position_cell(const zwc_manager *manager, zwc_vec3 position,
                             zwc_coord *out)
{
    zwc_status status;
    if (!out || !zwc_valid(manager)) return ZWC_ERR_INVALID;
    if (zwc_output_alias(manager, out, sizeof *out)) return ZWC_ERR_INVALID;
    *out = (zwc_coord){0};
    status = convert_position(manager, position, out);
    if (status != ZWC_OK) *out = (zwc_coord){0};
    return status;
}

zwc_status zwc_set_player(zwc_manager *manager, zwc_vec3 position,
                          zwc_vec3 velocity)
{
    zwc_coord cell;
    zwc_status status;
    if (!zwc_valid(manager)) return ZWC_ERR_INVALID;
    if (!vec_ok(velocity)) return ZWC_ERR_INVALID;
    status = convert_position(manager, position, &cell);
    if (status != ZWC_OK) return status;
    manager->position = position;
    manager->velocity = velocity;
    manager->player_cell = cell;
    return ZWC_OK;
}

size_t zwc_find(const zwc_manager *manager, zwc_coord coord)
{
    if (!zwc_valid(manager)) return ZWC_NPOS;
    for (size_t i = 0; i < manager->capacity; ++i)
        if (manager->cells[i].state != ZWC_UNLOADED &&
            !zwc_coord_compare(manager->cells[i].coord, coord))
            return i;
    return ZWC_NPOS;
}

const zwc_cell *zwc_cell_at(const zwc_manager *manager, size_t index)
{
    if (!zwc_valid(manager) || index >= manager->capacity) return NULL;
    return &manager->cells[index];
}

zwc_status zwc_request(zwc_manager *manager, zwc_coord coord,
                       uint64_t ram_bytes, uint64_t vram_bytes,
                       size_t *out_index)
{
    size_t available = ZWC_NPOS;
    if (!out_index || !zwc_valid(manager)) return ZWC_ERR_INVALID;
    if (zwc_output_alias(manager, out_index, sizeof *out_index))
        return ZWC_ERR_INVALID;
    *out_index = ZWC_NPOS;
    if (!ram_bytes && !vram_bytes) return ZWC_ERR_INVALID;
    for (size_t i = 0; i < manager->capacity; ++i) {
        if (manager->cells[i].state != ZWC_UNLOADED &&
            !zwc_coord_compare(manager->cells[i].coord, coord))
            return ZWC_ERR_STATE;
        if (manager->cells[i].state == ZWC_UNLOADED && available == ZWC_NPOS)
            available = i;
    }
    if (available == ZWC_NPOS) return ZWC_ERR_CAPACITY;
    if (ram_bytes > manager->config.ram_budget - manager->ram_used ||
        vram_bytes > manager->config.vram_budget - manager->vram_used)
        return ZWC_ERR_BUDGET;
    manager->cells[available] = (zwc_cell){
        .coord = coord, .state = ZWC_PREFETCHING,
        .ram_bytes = ram_bytes, .vram_bytes = vram_bytes
    };
    manager->ram_used += ram_bytes;
    manager->vram_used += vram_bytes;
    *out_index = available;
    return ZWC_OK;
}
