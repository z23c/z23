/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIFESIM_H
#define ZLIFESIM_H

#include <stdbool.h>
#include <stdint.h>
#include "zinventory/zinventory.h"
#include "zpersistence/zpersistence.h"

enum {
    ZLS_RESIDENT_CAP = 16,
    ZLS_SCHEDULE_CAP = 12,
    ZLS_RELATION_CAP = 8,
    ZLS_MEMORY_CAP = 12,
    ZLS_DAY = 1440,
    ZLS_ADVANCE_CAP = 31 * ZLS_DAY,
    ZLS_NEED_MAX = 1000,
    ZLS_SAVE_CAP = 20000
};

#define ZLS_PLAYER_ID UINT32_MAX
#define ZLS_NEVER UINT64_MAX

typedef enum {
    ZLS_SHOPKEEPER, ZLS_DRIVER, ZLS_MECHANIC,
    ZLS_CLERK, ZLS_GUARD, ZLS_RESIDENT
} zls_occupation;

typedef enum {
    ZLS_SLEEP, ZLS_COMMUTE, ZLS_WORK, ZLS_SHOP, ZLS_SOCIALIZE, ZLS_LEISURE
} zls_activity;

typedef enum {
    ZLS_WITNESSED, ZLS_TRADE, ZLS_CONVERSATION, ZLS_FAVOR
} zls_memory_kind;

typedef struct {
    uint16_t end; /* Exclusive minute of day. Start is previous end or zero. */
    uint32_t location; /* Zero uses the default. Shopping always uses the store. */
    zls_activity activity;
} zls_block;

typedef struct {
    uint32_t id, home, workplace;
    zls_occupation occupation;
    uint8_t schedule_count;
    zls_block schedule[ZLS_SCHEDULE_CAP];
    uint16_t energy, hunger, social; /* 0..1000. Higher social means more need. */
    int64_t wallet, hourly_wage;
    zinv_bag bag;
} zls_profile;

typedef struct {
    uint32_t other;
    int16_t affinity; /* -100..100 */
} zls_relation;

typedef struct {
    uint64_t minute;
    uint32_t other; /* Zero is allowed for a witnessed event. */
    uint32_t detail;
    zls_memory_kind kind;
    uint8_t importance; /* 1..100 */
} zls_memory;

typedef struct {
    zls_profile profile;
    uint32_t location;
    zls_activity activity;
    uint8_t work_minutes;
    uint64_t purchased_day;
    uint64_t dialogue_flags;
    uint8_t relation_count, memory_count, memory_head;
    zls_relation relations[ZLS_RELATION_CAP];
    zls_memory memories[ZLS_MEMORY_CAP];
} zls_resident;

typedef struct {
    uint32_t keeper, item;
    int64_t price;
    zinv_bag stock;
} zls_store;

typedef struct {
    uint64_t minute;
    int64_t treasury;
    zls_store store;
    uint8_t count;
    zls_resident residents[ZLS_RESIDENT_CAP];
} zls_world;

/* Treat state as read-only after construction. Register the configured keeper
   before stepping or saving. Pass an all-zero store for a district without one. */
bool zls_init(zls_world *world, uint64_t minute, int64_t treasury, zls_store store);
bool zls_add(zls_world *world, const zls_profile *profile);
const zls_resident *zls_find(const zls_world *world, uint32_t id);
bool zls_schedule_at(const zls_profile *profile, uint16_t minute, zls_block *out);

/* Each step consumes [minute, minute + minutes), then projects the next activity.
   Advance in any partition of positive calls up to ZLS_ADVANCE_CAP each. */
bool zls_advance_minutes(zls_world *world, uint32_t minutes);
bool zls_set_needs(zls_world *world, uint32_t id, double energy, double hunger,
                   double social);

/* Explicit events reject full tables. Interaction needs a co-located resident
   or the player and updates the named resident's dialogue, affinity and memory. */
bool zls_remember(zls_world *world, uint32_t id, uint32_t other,
                  zls_memory_kind kind, uint32_t detail, uint8_t importance);
bool zls_interact(zls_world *world, uint32_t id, uint32_t other, int affinity_delta);
const zls_memory *zls_memory_at(const zls_resident *resident, size_t index);

/* Canonical portable snapshots. Input and output storage must be disjoint.
   Save returns the used byte count or zero. Load commits only after validation. */
size_t zls_save(const zls_world *world, uint8_t *out, size_t capacity);
bool zls_load(zls_world *world, const uint8_t *data, size_t length);

typedef struct {
    uint8_t image[2][ZLS_SAVE_CAP];
    zpers_slot head;
} zls_journal;

/* Start with a zeroed journal or reload the backing image. The optional writer
   persists ranges synchronously, using banks 0/1 for image and 2/3 for head.
   Reload backing storage after a failed write before retrying. */
bool zls_checkpoint(zls_journal *journal, const zls_world *world,
                    zpers_write write, void *context);
bool zls_restore(zls_world *world, const zls_journal *journal);

#endif
