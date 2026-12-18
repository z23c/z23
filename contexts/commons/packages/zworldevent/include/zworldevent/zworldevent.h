/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDEVENT_H
#define ZWORLDEVENT_H

#include "zcell/zcell.h"
#include "zcontract/zcontract.h"
#include "zpersistence/zpersistence.h"

enum {
    ZWEB_EVENTS = 64,
    ZWEB_LOG = 64,
    ZWEB_HANDLE_TAG = 0x57,
    ZWEB_BLOB_MAX = 24 + ZWEB_EVENTS * 128 + ZWEB_LOG * 32
};

typedef uint64_t zweb_time;  /* Integer milliseconds on the caller's world clock. */

typedef enum {
    ZWEB_WEATHER_SHIFT, ZWEB_BUSINESS_HOURS, ZWEB_TRANSIT_ARRIVAL,
    ZWEB_FESTIVAL, ZWEB_CONSTRUCTION_PHASE, ZWEB_EMERGENCY,
    ZWEB_EMERGENT_INTERACTION, ZWEB_ARCHETYPES
} zweb_archetype;

typedef enum { ZWEB_LOCAL, ZWEB_REGIONAL, ZWEB_GLOBAL } zweb_scope;
typedef enum {
    ZWEB_SCHEDULED, ZWEB_ACTIVE, ZWEB_COMPLETED, ZWEB_CANCELLED, ZWEB_EXPIRED
} zweb_state;

typedef struct {
    zcell_coord center;
    uint64_t radius;              /* Cell distance along each axis. Local uses zero. */
    zweb_time start, period;      /* Zero period means one occurrence. */
    double duration;             /* Positive whole milliseconds representable as zweb_time. */
    zcontract_handle prerequisite;
    uint32_t priority, exclusive_group; /* Larger priority wins. Group zero opts out. */
    uint32_t phases;
    zweb_archetype archetype;
    zweb_scope scope;
} zweb_spec;

typedef struct {
    zweb_spec spec;
    zcontract_handle handle;
    zweb_time window;             /* Nominal start of the current occurrence. */
    uint64_t recurrence, completions; /* Zero-based occurrence and total completed. */
    uint32_t phase;               /* Zero before activation, 1 through spec.phases after. */
    zweb_state state;
} zweb_event;

typedef struct {
    zweb_time at;
    zcontract_handle handle;
    uint64_t recurrence;
    uint32_t phase;
    zweb_state state;
} zweb_transition;

typedef struct {
    zweb_time now;
    zweb_event events[ZWEB_EVENTS];
    uint32_t generation[ZWEB_EVENTS];
    zweb_transition log[ZWEB_LOG];
    size_t log_next, log_count;
} zweb_scheduler;

typedef struct {
    zpers_slot manifest;
    uint8_t blob[2][ZWEB_BLOB_MAX];
} zweb_store;

/* Caller owns each object and serializes access. Read snapshots with get/query.
   Preserve state fields by using the functions below to make changes. */
enum zcontract_err zweb_init(zweb_scheduler *world, zweb_time now);
enum zcontract_err zweb_schedule(zweb_scheduler *world, const zweb_spec *spec,
                                 zcontract_handle *handle);
/* Only before the first occurrence begins. Zero clears the prerequisite. */
enum zcontract_err zweb_set_prerequisite(zweb_scheduler *world,
                                        zcontract_handle event, zcontract_handle prerequisite);
enum zcontract_err zweb_cancel(zweb_scheduler *world, zcontract_handle event);
/* Retire a final event with no dependents. Its old handle becomes stale. */
enum zcontract_err zweb_remove(zweb_scheduler *world, zcontract_handle event);
enum zcontract_err zweb_get(const zweb_scheduler *world, zcontract_handle handle, zweb_event *out);
enum zcontract_err zweb_advance_to(zweb_scheduler *world, zweb_time target);
enum zcontract_err zweb_step(zweb_scheduler *world, zweb_time dt);
enum zcontract_err zweb_fast_forward(zweb_scheduler *world, zweb_time target);

/* Active and upcoming events in slot order. Read the newest log entries in
   chronological order. Both outputs accept NULL when capacity is zero and
   report the total available even when the caller's buffer is shorter. */
enum zcontract_err zweb_query(const zweb_scheduler *world, zcell_coord center, uint64_t radius,
                              zweb_event *out, size_t capacity, size_t *count);
enum zcontract_err zweb_read_log(const zweb_scheduler *world, zweb_transition *out,
                                 size_t capacity, size_t *count);

/* Start with a zeroed store. Optional synchronous writes use banks 0 and 1 for
   the manifest and 2 and 3 for the respective blob. After a failed write,
   reread the backing store before retrying. Load replaces world on success. */
enum zcontract_err zweb_save(const zweb_scheduler *world, zweb_store *store,
                             zpers_write write, void *context);
enum zcontract_err zweb_load(zweb_scheduler *world, const zweb_store *store);
/* Hash of the canonical snapshot, including retained transitions. */
enum zcontract_err zweb_digest(const zweb_scheduler *world, uint64_t *out);

#endif
