/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSIMDETAIL_H
#define ZSIMDETAIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcell/zcell.h"
#include "zcontract/zcontract.h"
#include "zsimscale/zsimscale.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZSD_DEFAULT_CAPACITY 1024u
#define ZSD_SUBSYSTEM_COUNT 6u
#define ZSD_TIER_COUNT 5u

typedef enum zsd_subsystem {
    ZSD_NPC = 0,
    ZSD_VEHICLE,
    ZSD_PHYSICS_PROP,
    ZSD_ANIMATION,
    ZSD_AUDIO_EMITTER,
    ZSD_INTERACTABLE
} zsd_subsystem;

typedef enum zsd_tier {
    ZSD_HERO_60HZ = 0,
    ZSD_HIGH_30HZ,
    ZSD_MEDIUM_15HZ,
    ZSD_LOW_5HZ,
    ZSD_DORMANT_STAT
} zsd_tier;

enum zsd_entity_flag {
    ZSD_VISIBLE = 1u << 0,
    ZSD_HERO_PINNED = 1u << 1,
    ZSD_INTERACTING = 1u << 2,
    ZSD_QUEST = 1u << 3,
    ZSD_COMBAT = 1u << 4,
    ZSD_ACTIVE_COLLISION = 1u << 5
};

typedef struct zsd_config {
    double reference_distance_m;
    double reference_speed_mps;
    double hysteresis;
    uint32_t max_skip_ticks;
} zsd_config;

typedef struct zsd_entity_desc {
    uint64_t entity;
    zsd_subsystem kind;
    zcell_vec3 position;
    zcell_vec3 velocity;
    uint32_t flags;
    double cost_us[ZSD_TIER_COUNT];
} zsd_entity_desc;

typedef struct zsd_record {
    zsd_entity_desc desc;
    double importance;
    double dt_accum;
    zsd_tier tier;
    uint32_t skip_ticks;
    bool used;
} zsd_record;

typedef struct zsd_allocator {
    zsd_config config;
    zsd_record *records;
    size_t capacity;
    size_t count;
    uint64_t next_tick;
    uint32_t magic;
} zsd_allocator;

typedef struct zsd_frame {
    uint64_t tick_no;
    double dt;
    zcell_vec3 camera;
    uint64_t budget_us;
    uint64_t subsystem_budget_us[ZSD_SUBSYSTEM_COUNT];
} zsd_frame;

typedef struct zsd_assignment {
    uint64_t entity;
    zsd_subsystem kind;
    zsd_tier tier;
    size_t entity_index;
    double importance;
    double dt_accum;
    double cost_us;
    uint32_t phase;
    bool starvation_due;
    bool due;
} zsd_assignment;

typedef struct zsd_entity_state {
    zsd_tier tier;
    size_t entity_index;
    double importance;
    double dt_accum;
    uint32_t phase;
    uint32_t skip_ticks;
} zsd_entity_state;

typedef struct zsd_report {
    uint64_t tick_no;
    uint64_t budget_us;
    double total_assigned_us;
    double subsystem_assigned_us[ZSD_SUBSYSTEM_COUNT];
    double load_balance_ratio;
    uint32_t tier_counts[ZSD_TIER_COUNT];
    uint32_t hero_preserved_count;
    uint32_t due_this_tick_count;
    uint32_t shed_count;
    uint32_t starvation_due_count;
} zsd_report;

zsd_config zsimdetail_default_config(void);
uint32_t zsimdetail_stride(zsd_tier tier);

/* Capacity may exceed 1,024. The allocator and record array must not overlap. */
enum zcontract_err zsimdetail_init(zsd_allocator *allocator,
                                   zsd_record *records, size_t capacity,
                                   const zsd_config *config);
enum zcontract_err zsimdetail_add(zsd_allocator *allocator,
                                  const zsd_entity_desc *desc);
enum zcontract_err zsimdetail_update(zsd_allocator *allocator,
                                     const zsd_entity_desc *desc);
enum zcontract_err zsimdetail_remove(zsd_allocator *allocator,
                                     uint64_t entity);
enum zcontract_err zsimdetail_get(const zsd_allocator *allocator,
                                  uint64_t entity,
                                  zsd_entity_state *out);

/* out needs room for every registered entity, although only due entities are
 * returned. On failure allocator and report stay unchanged. Tick numbers must
 * be consecutive from zero. Hero pins are never demoted; an infeasible hero
 * workload returns ZCONTRACT_OVERFLOW. */
enum zcontract_err zsimdetail_step(zsd_allocator *allocator,
                                   const zss_governor *governor,
                                   const zsd_frame *frame,
                                   zsd_assignment *out, size_t out_capacity,
                                   zsd_report *report);

#ifdef __cplusplus
}
#endif

#endif
