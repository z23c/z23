/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNPCSCHEDULE_H
#define ZNPCSCHEDULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZNS_DAY_SECONDS UINT32_C(86400)
#define ZNS_WEEK_SECONDS UINT32_C(604800)
#define ZNS_INDEX_NONE UINT32_MAX
#define ZNS_LOCATION_ANY UINT32_MAX
#define ZNS_FNV_OFFSET UINT64_C(14695981039346656037)
#define ZNS_FNV_PRIME UINT64_C(1099511628211)
#define ZNS_HEADER_BYTES 32u
#define ZNS_BLOCK_BYTES 28u
#define ZNS_OVERRIDE_BYTES 32u

typedef enum {
    ZNS_SLEEP, ZNS_COMMUTE, ZNS_WORK, ZNS_MEAL, ZNS_SHOP,
    ZNS_LEISURE, ZNS_SOCIAL, ZNS_ERRAND, ZNS_SHELTER, ZNS_EVENT
} zns_activity;

typedef enum {
    ZNS_MONDAY = 1, ZNS_TUESDAY = 2, ZNS_WEDNESDAY = 4,
    ZNS_THURSDAY = 8, ZNS_FRIDAY = 16, ZNS_SATURDAY = 32,
    ZNS_SUNDAY = 64, ZNS_WEEKDAYS = 31, ZNS_WEEKEND = 96,
    ZNS_ALL_DAYS = 127
} zns_day_mask;

typedef enum {
    ZNS_WEATHER_NONE = 0,
    ZNS_WEATHER_HEAVY_RAIN = 1,
    ZNS_WEATHER_SEVERE_STORM = 2
} zns_weather;

typedef enum {
    ZNS_OK = 0,
    ZNS_INVALID_ARG,
    ZNS_OUT_OF_RANGE,
    ZNS_CAPACITY,
    ZNS_NOT_FOUND,
    ZNS_CORRUPT,
    ZNS_OVERFLOW,
    ZNS_ALIAS
} zns_err;

typedef struct {
    uint32_t start_sec;
    uint32_t end_sec;
    uint32_t location_id;
    uint32_t travel_duration_sec;
    uint32_t punctuality_jitter_sec;
    zns_activity activity_kind;
    uint8_t day_mask; /* Occurrence start day before jitter, including overnight blocks. */
    uint8_t priority;
    bool outdoor_flag;
} zns_block;

typedef struct {
    const zns_block *blocks;
    size_t block_count;
    uint32_t shelter_location_id;
} zns_schedule;

/* target_location_id limits an override to the interrupted base location. */
typedef struct {
    zns_block block;
    uint32_t target_location_id;
} zns_override;

typedef struct {
    zns_activity activity_kind;
    zns_activity scheduled_activity_kind;
    zns_activity next_activity_kind;
    uint32_t location_id;
    uint32_t origin_location_id;
    uint32_t destination_location_id;
    uint32_t next_location_id;
    uint32_t block_index;
    uint32_t override_index;
    uint64_t day_index; /* Start day since the epoch, encoded modulo 2^64. */
    double time_until_next_sec;
    double transit_progress;
    bool in_transit;
    bool weather_sheltered;
} zns_state;

typedef struct {
    uint64_t resident_id;
    const zns_schedule *schedule;
} zns_resident;

zns_err zns_schedule_validate(const zns_schedule *schedule);

/* World time is finite, nonnegative seconds since Monday at 00:00.
 * During transit, next_* and time_until_next_sec describe arrival and the
 * selected block's activity. If that activity is itself ZNS_COMMUTE,
 * they describe the next base occurrence, with weather shelter applied.
 */
zns_err zns_eval(const zns_schedule *schedule, uint64_t resident_id,
                 double world_time_sec, uint32_t weather_flags,
                 const zns_override active_overrides[], size_t override_count,
                 zns_state *out_state);

/* If any resident has no active block, return ZNS_NOT_FOUND and leave outputs intact.
 * A short cohort result is ZNS_CAPACITY and reports the prefix written.
 */
zns_err zns_step_cohort(const zns_resident residents[], size_t resident_count,
                        double world_time_sec, uint32_t weather_flags,
                        const zns_override active_overrides[], size_t override_count,
                        zns_state out_states[], size_t out_capacity,
                        size_t *returned_count);

/* If any resident has no active block, return ZNS_NOT_FOUND and leave outputs intact.
 * Transit matches both its origin and destination. Counting works with no output arrays.
 */
zns_err zns_query_location(const zns_resident residents[], size_t resident_count,
                           uint32_t location_id, double world_time_sec,
                           uint32_t weather_flags,
                           const zns_override active_overrides[], size_t override_count,
                           uint64_t out_resident_ids[], zns_state out_states[],
                           size_t out_capacity, size_t *total_matches,
                           size_t *returned_count);

uint64_t zns_fnv1a(const void *data, size_t size);
int32_t zns_jitter(uint64_t resident_id, uint64_t day_index,
                   uint32_t block_index, uint32_t jitter_sec);
uint64_t zns_state_digest(const zns_state *state, uint64_t seed);

/* The image's FNV-1a checksum detects accidental corruption and provides no
 * cryptographic tamper resistance.
 */
zns_err zns_serialized_size(const zns_schedule *schedule,
                            size_t override_count, size_t *out_size);
zns_err zns_serialize(const zns_schedule *schedule,
                      const zns_override active_overrides[], size_t override_count,
                      uint8_t out[], size_t out_capacity, size_t *out_size);

/* Decode validates the complete image before changing any destination byte. */
zns_err zns_deserialize(zns_schedule *out_schedule,
                        zns_block block_storage[], size_t block_capacity,
                        zns_override override_storage[], size_t override_capacity,
                        size_t *out_override_count,
                        const uint8_t data[], size_t size);

#endif
