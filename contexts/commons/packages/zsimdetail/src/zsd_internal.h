/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSD_INTERNAL_H
#define ZSD_INTERNAL_H

#include "zsimdetail/zsimdetail.h"

#include <math.h>
#include <string.h>

#define ZSD_MAGIC UINT32_C(0x5a534449)

static inline bool zsd_overlap(const void *a, size_t an,
                               const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;

    if (!an || !bn) return false;
    return x < y ? y - x < an : x - y < bn;
}

static inline bool zsd_vec_ok(zcell_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline bool zsd_config_ok(const zsd_config *config)
{
    return config && isfinite(config->reference_distance_m) &&
           config->reference_distance_m > 0.0 &&
           isfinite(config->reference_speed_mps) &&
           config->reference_speed_mps > 0.0 &&
           isfinite(config->hysteresis) && config->hysteresis >= 0.0 &&
           config->hysteresis < 0.25 && config->max_skip_ticks > 0;
}

static inline bool zsd_desc_ok(const zsd_entity_desc *desc)
{
    const uint32_t flags = ZSD_VISIBLE | ZSD_HERO_PINNED | ZSD_INTERACTING |
                           ZSD_QUEST | ZSD_COMBAT | ZSD_ACTIVE_COLLISION;

    if (!desc || !desc->entity || desc->kind < ZSD_NPC ||
        desc->kind > ZSD_INTERACTABLE || (desc->flags & ~flags) != 0 ||
        !zsd_vec_ok(desc->position) || !zsd_vec_ok(desc->velocity))
        return false;
    for (unsigned i = 0; i < ZSD_TIER_COUNT; ++i) {
        if (!isfinite(desc->cost_us[i]) || desc->cost_us[i] < 0.0)
            return false;
    }
    return true;
}

static inline bool zsd_ready(const zsd_allocator *allocator)
{
    return allocator && allocator->magic == ZSD_MAGIC &&
           allocator->records && allocator->capacity > 0 &&
           allocator->capacity <= SIZE_MAX / sizeof(*allocator->records) &&
           allocator->count <= allocator->capacity &&
           zsd_config_ok(&allocator->config);
}

static inline size_t zsd_find(const zsd_allocator *allocator,
                              uint64_t entity)
{
    for (size_t i = 0; i < allocator->capacity; ++i) {
        if (allocator->records[i].used &&
            allocator->records[i].desc.entity == entity)
            return i;
    }
    return SIZE_MAX;
}

static inline bool zsd_pinned(const zsd_record *record)
{
    return (record->desc.flags & ZSD_HERO_PINNED) != 0;
}

static inline double zsd_distance(zcell_vec3 a, zcell_vec3 b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

double zsd_importance(const zsd_record *record, zcell_vec3 camera,
                      const zsd_config *config);
zsd_tier zsd_natural_tier(const zsd_record *record, double score);
zsd_tier zsd_target_tier(const zsd_record *record, double score,
                         const zss_shed_plan *plan,
                         const zsd_config *config);
bool zsd_due(const zsd_record *record, const zsd_assignment *assignment,
             uint64_t tick_no, uint32_t max_skip_ticks,
             bool *starvation_due);
enum zcontract_err zsd_fit_budget(const zsd_allocator *allocator,
                                  const zsd_frame *frame,
                                  zsd_assignment *out, double *total_us,
                                  double by_kind_us[ZSD_SUBSYSTEM_COUNT]);

#endif
