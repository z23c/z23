/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellpack_internal.h"

#include <math.h>
#include <string.h>

static int release_cached(zcp_manager *manager, zcp_cell *cell)
{
    for (unsigned s = 0; s < ZCP_SECTION_COUNT; ++s) {
        if (!(cell->cached & (1u << s)))
            continue;
        enum zcc_status status = zcc_pin(&manager->cache, cell->chunk_ids[s], false);
        if (status == ZCC_ERR_MISS)
            continue;
        if (status != ZCC_OK)
            return ZCP_ERR_CACHE;
        status = zcc_evict_one(&manager->cache);
        if (status != ZCC_OK && status != ZCC_ERR_MISS)
            return ZCP_ERR_CACHE;
    }
    return ZCP_OK;
}

static void discard_requests(zcp_manager *manager, zcell_coord coord)
{
    size_t i = 0;
    while (i < manager->request_count) {
        zcell_coord request = manager->requests[i].cell;
        if (request.x != coord.x || request.y != coord.y || request.z != coord.z) {
            ++i;
            continue;
        }
        zcp_remove_request(manager, i);
    }
}

int zcp_finish_evictions(zcp_manager *manager)
{
    for (size_t i = 0; i < manager->world.capacity; ++i) {
        zcell_record *record = manager->world.records + i;
        if (record->state != ZCELL_EVICTING)
            continue;
        zcell_coord coord = record->coord;
        zcp_cell *cell = zcp_cell_at(manager, coord);
        if (!cell)
            return ZCP_ERR_STATE;
        int status = release_cached(manager, cell);
        if (status != ZCP_OK)
            return status;
        discard_requests(manager, coord);
        memset(cell->loaded, 0, sizeof cell->loaded);
        memset(cell->inflight, 0, sizeof cell->inflight);
        cell->cached = 0;
        cell->wanted = 0;
        cell->hlod_state = ZHLOD_RES_ABSENT;
        if (zcell_transition(&manager->world, coord, ZCELL_UNLOADED) != ZCELL_OK)
            return ZCP_ERR_STATE;
    }
    zcp_recount_bytes(manager);
    return ZCP_OK;
}

static bool ready_for(const zcp_manager *manager, zcell_coord coord)
{
    return (zcp_manager_residency(manager, coord) & ZCP_COLLISION_READY) != 0;
}

bool zcp_collision_ready_at(const zcp_manager *manager, zcell_vec3 position)
{
    if (!manager || !manager->have_velocity)
        return false;
    zcell_coord current;
    if (zcell_coord_of(&manager->world.config, position, &current) != ZCELL_OK ||
        !ready_for(manager, current))
        return false;
    zcell_vec3 velocity = manager->velocity;
    double speed = sqrt(velocity.x * velocity.x + velocity.y * velocity.y +
                        velocity.z * velocity.z);
    if (!isfinite(speed) || speed == 0.0)
        return true;
    double step = manager->world.config.cell_size;
    zcell_vec3 ahead = {position.x + velocity.x / speed * step,
                        position.y + velocity.y / speed * step,
                        position.z + velocity.z / speed * step};
    zcell_coord next;
    if (zcell_coord_of(&manager->world.config, ahead, &next) != ZCELL_OK)
        return false;
    if (next.x == current.x && next.y == current.y && next.z == current.z)
        return true;
    return ready_for(manager, next);
}

static uint64_t hash_u64(uint64_t hash, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(value >> (i * 8));
    return zhlod_fnv1a(hash, bytes, sizeof bytes);
}

static uint64_t hash_coord(uint64_t hash, zcell_coord coord)
{
    hash = hash_u64(hash, (uint64_t)coord.x);
    hash = hash_u64(hash, (uint64_t)coord.y);
    return hash_u64(hash, (uint64_t)coord.z);
}

uint64_t zcp_manager_digest(const zcp_manager *manager)
{
    if (!manager || !manager->cells)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = hash_u64(hash, manager->resident_bytes);
    hash = hash_u64(hash, manager->issued_total);
    hash = hash_u64(hash, manager->completed_total);
    hash = hash_u64(hash, manager->cancelled_total);
    hash = hash_u64(hash, manager->admission_skipped);
    hash = hash_u64(hash, manager->request_count);
    for (size_t i = 0; i < manager->cell_count; ++i) {
        const zcp_cell *cell = manager->cells + i;
        hash = hash_coord(hash, cell->package.cell);
        hash = zhlod_fnv1a(hash, cell->package.content,
                           sizeof cell->package.content);
        for (size_t s = 0; s < ZCP_SECTION_COUNT; ++s)
            hash = hash_u64(hash, cell->loaded[s]);
        hash = hash_u64(hash, cell->cached | ((uint64_t)cell->wanted << 8) |
                        ((uint64_t)cell->hlod_state << 16));
        hash = hash_u64(hash, zcp_manager_state(manager, cell->package.cell));
    }
    return hash;
}

const char *zcp_status_string(int status)
{
    static const char *const names[] = {
        "ok", "invalid argument", "bad format", "out of bounds",
        "misaligned", "digest mismatch", "unsupported version", "capacity",
        "bad state", "budget", "not found", "overflow", "cache failure"
    };
    if (status < 0 || (size_t)status >= sizeof names / sizeof names[0])
        return "unknown";
    return names[status];
}
