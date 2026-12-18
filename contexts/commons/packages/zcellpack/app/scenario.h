/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_SCENARIO_H
#define ZCP_SCENARIO_H

#include "zcellpack/zcellpack.h"
#include <string.h>

union zcp_scenario_blob {
    uint64_t alignment;
    uint8_t bytes[1024];
};

struct zcp_scenario_result {
    uint64_t digest;
    bool round_trip;
    bool tamper_detected;
    bool collision_ready_before_crossing;
    bool hlod_before_crossing;
    bool full_after_crossing;
    bool reverse_cancelled;
    bool region_a_active;
    bool region_a_evicted;
    bool budget_ok;
    bool collision_first;
    int status;
};

struct zcp_scenario_storage {
    union zcp_scenario_blob blobs[3];
    uint8_t source[2][ZCP_SECTION_COUNT][192];
    uint8_t unpacked[192];
    zcp_view views[2];
    size_t sizes[2];
    zcp_manager manager;
    zcp_cell cells[2];
    zcell_record records[2];
    zcp_request requests[16];
    zcp_request issued[8];
    uint64_t cancelled[16];
    struct zcc_slot cache_slots[12];
    uint8_t cache_slab[12 * 256];
    zcp_frame frame;
};

static int zcp_scenario_pack(struct zcp_scenario_storage *s)
{
    static const uint8_t sizes[ZCP_SECTION_COUNT] = {192, 32, 48, 96, 40, 56};
    for (unsigned region = 0; region < 2; ++region) {
        zcp_section sections[ZCP_SECTION_COUNT];
        for (unsigned section = 0; section < ZCP_SECTION_COUNT; ++section) {
            for (unsigned i = 0; i < sizes[section]; ++i)
                s->source[region][section][i] =
                    (uint8_t)(region * 37u + section * 53u + i * 11u + (i >> 3));
            sections[section] = (zcp_section){s->source[region][section],
                                              sizes[section]};
        }
        zcell_coord coord = {(int64_t)region, 0, 0};
        int status = zcp_pack(s->blobs[region].bytes, sizeof s->blobs[region].bytes,
                              coord, sections, 24, &s->sizes[region]);
        if (status != ZCP_OK)
            return status;
        status = zcp_validate(s->blobs[region].bytes, s->sizes[region],
                              &s->views[region]);
        if (status != ZCP_OK)
            return status;
        for (unsigned section = 0; section < ZCP_SECTION_COUNT; ++section) {
            size_t written;
            status = zcp_unpack(&s->views[region], (zcp_section_id)section,
                                s->unpacked, sizeof s->unpacked, &written);
            if (status != ZCP_OK || written != sizes[section] ||
                memcmp(s->unpacked, sections[section].data, written) != 0)
                return status == ZCP_OK ? ZCP_ERR_STATE : status;
        }
    }
    return ZCP_OK;
}

static int zcp_scenario_manager(struct zcp_scenario_storage *s)
{
    zcp_manager_config config = {
        .cells = {.cell_size = 64.0, .active_radius = 56.0,
                  .load_radius = 64.0, .unload_radius = 72.0,
                  .prefetch_lead = 128.0, .lookahead_seconds = 2.0,
                  .max_budget_bytes = 2048},
        .stream = {.max_resident_bytes = 2048,
                   .max_upload_bytes_per_frame = 64, .max_ops_per_frame = 4},
        .textures = {.vram_budget_bytes = 2048, .staging_ring_bytes = 64,
                     .max_upload_bytes_per_frame = 64}
    };
    zcp_storage storage = {
        .cells = s->cells, .cell_capacity = 2,
        .records = s->records, .record_capacity = 2,
        .requests = s->requests, .request_capacity = 16,
        .cache_slab = s->cache_slab, .cache_slab_bytes = sizeof s->cache_slab,
        .cache_slots = s->cache_slots, .cache_slot_count = 12,
        .cache_stride = 256
    };
    int status = zcp_manager_init(&s->manager, &config, &storage);
    if (status == ZCP_OK)
        status = zcp_manager_add(&s->manager, s->blobs[0].bytes, s->sizes[0]);
    if (status == ZCP_OK)
        status = zcp_manager_add(&s->manager, s->blobs[1].bytes, s->sizes[1]);
    return status;
}

static bool zcp_scenario_collision_first(const struct zcp_scenario_storage *s)
{
    for (size_t i = 0; i < s->manager.cell_count; ++i) {
        const zcp_cell *cell = s->manager.cells + i;
        unsigned ready = zcp_manager_residency(&s->manager, cell->package.cell);
        if (!cell->wanted || (ready & ZCP_COLLISION_READY))
            continue;
        for (size_t j = 0; j < s->frame.issued_count; ++j)
            if (s->issued[j].kind != ZCP_REQUEST_COLLISION)
                return false;
    }
    return true;
}

static int zcp_scenario_tick(struct zcp_scenario_storage *s, double x,
                             double velocity, bool complete,
                             struct zcp_scenario_result *result)
{
    struct zgs_view view = {.position = {x, 32.0, 32.0},
                            .velocity = {velocity, 0.0, 0.0},
                            .prediction_seconds = 2.0};
    s->frame = (zcp_frame){.issued = s->issued, .issued_capacity = 8,
                           .cancelled = s->cancelled, .cancelled_capacity = 16};
    int status = zcp_manager_tick(&s->manager, &view, &s->frame);
    if (status != ZCP_OK)
        return status;
    if (!zcp_scenario_collision_first(s))
        result->collision_first = false;
    if (complete) {
        for (size_t i = 0; i < s->frame.issued_count; ++i) {
            status = zcp_manager_complete(&s->manager, s->issued[i].operation, true);
            if (status != ZCP_OK)
                return status;
        }
    }
    if (s->manager.resident_bytes > s->manager.stream.max_resident_bytes ||
        s->manager.world.resident_bytes > s->manager.world.config.max_budget_bytes ||
        s->frame.bytes_issued > 64 || s->frame.issued_count > 4)
        result->budget_ok = false;
    return ZCP_OK;
}

static bool zcp_scenario_cancelled(const struct zcp_scenario_storage *s,
                                   uint64_t operation)
{
    for (size_t i = 0; i < s->frame.cancelled_count; ++i)
        if (s->cancelled[i] == operation)
            return true;
    return false;
}

static int zcp_scenario_reverse(struct zcp_scenario_storage *s, unsigned tick,
                                double *velocity, uint64_t *operation,
                                struct zcp_scenario_result *result)
{
    if (tick == 10) {
        for (size_t i = 0; i < s->frame.issued_count; ++i) {
            if (s->issued[i].cell.x == 1 && s->issued[i].kind == ZCP_REQUEST_FULL) {
                *operation = s->issued[i].operation;
                continue;
            }
            int status = zcp_manager_complete(&s->manager, s->issued[i].operation, true);
            if (status != ZCP_OK)
                return status;
        }
        *velocity = -8.0;
    } else if (tick == 11) {
        result->reverse_cancelled = *operation != 0 &&
            zcp_scenario_cancelled(s, *operation) &&
            zcp_manager_complete(&s->manager, *operation, true) == ZCP_ERR_NOT_FOUND;
        *velocity = 8.0;
    }
    return ZCP_OK;
}

static unsigned zcp_scenario_observe(struct zcp_scenario_storage *s, double x,
                                     bool crossed, bool *collision_seen,
                                     struct zcp_scenario_result *result)
{
    zcell_coord a = {0, 0, 0};
    zcell_coord b = {1, 0, 0};
    unsigned ready = zcp_manager_residency(&s->manager, b);
    if (!crossed && (ready & ZCP_COLLISION_READY) &&
        zcp_collision_ready_at(&s->manager, (zcell_vec3){x, 32.0, 32.0}))
        *collision_seen = true;
    if (!crossed && zcp_hlod_active(&s->manager, b))
        result->hlod_before_crossing = true;
    zcell_state a_state = zcp_manager_state(&s->manager, a);
    if (a_state == ZCELL_RESIDENT || a_state == ZCELL_ACTIVE)
        result->region_a_active = true;
    if (result->region_a_active && a_state == ZCELL_UNLOADED)
        result->region_a_evicted = true;
    return ready;
}

static int zcp_scenario_walk(struct zcp_scenario_storage *s,
                             struct zcp_scenario_result *result)
{
    zcell_coord b = {1, 0, 0};
    double x = 8.0;
    double velocity = 8.0;
    uint64_t reverse_operation = 0;
    bool collision_seen = false;
    bool crossing_safe = true;
    bool crossed = false;

    for (unsigned tick = 0; tick < 256 && x < 120.0; ++tick) {
        int status = zcp_scenario_tick(s, x, velocity, tick != 10, result);
        if (status != ZCP_OK)
            return status;
        status = zcp_scenario_reverse(s, tick, &velocity, &reverse_operation, result);
        if (status != ZCP_OK)
            return status;
        unsigned ready = zcp_scenario_observe(s, x, crossed, &collision_seen, result);
        double next = x + velocity * 0.125;
        if (!crossed && next >= 64.0) {
            crossed = true;
            crossing_safe = (ready & ZCP_COLLISION_READY) != 0;
        }
        x = next;
    }
    int status = zcp_scenario_tick(s, x, velocity, true, result);
    if (status != ZCP_OK)
        return status;
    (void)zcp_scenario_observe(s, x, crossed, &collision_seen, result);
    result->collision_ready_before_crossing = collision_seen && crossing_safe;
    result->full_after_crossing = crossed &&
        (zcp_manager_residency(&s->manager, b) & ZCP_FULL_READY) != 0;
    result->digest = zcp_manager_digest(&s->manager);
    return ZCP_OK;
}

static int zcp_scenario_run(struct zcp_scenario_storage *s,
                            struct zcp_scenario_result *result)
{
    *result = (struct zcp_scenario_result){.budget_ok = true,
                                           .collision_first = true};
    int status = zcp_scenario_pack(s);
    if (status != ZCP_OK)
        return result->status = status;
    result->round_trip = true;
    memcpy(s->blobs[2].bytes, s->blobs[1].bytes, s->sizes[1]);
    s->blobs[2].bytes[s->sizes[1] - 1] ^= 1u;
    zcp_view invalid;
    result->tamper_detected =
        zcp_validate(s->blobs[2].bytes, s->sizes[1], &invalid) == ZCP_ERR_DIGEST &&
        zcp_validate(s->blobs[1].bytes, s->sizes[1] - 1, &invalid) == ZCP_ERR_BOUNDS;
    status = zcp_scenario_manager(s);
    if (status == ZCP_OK)
        status = zcp_scenario_walk(s, result);
    result->status = status;
    return status;
}

#endif
