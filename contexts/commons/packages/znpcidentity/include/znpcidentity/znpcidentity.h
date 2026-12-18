/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNPCIDENTITY_H
#define ZNPCIDENTITY_H

#include "zcontract/zcontract.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZNI_SNAPSHOT_VERSION 1u
#define ZNI_DISPLAY_NAME_CAP 32u
#define ZNI_GIVEN_NAME_COUNT 32u
#define ZNI_FAMILY_NAME_COUNT 32u
#define ZNI_HOUSEHOLD_COUNT 32u
#define ZNI_WORKPLACE_COUNT 12u
#define ZNI_MIN_AGE 18u
#define ZNI_MAX_AGE 85u

typedef enum {
    ZNI_OK = 0,
    ZNI_INVALID_ARG,
    ZNI_NOT_FOUND,
    ZNI_DUPLICATE_ID,
    ZNI_STALE_HANDLE,
    ZNI_CAPACITY,
    ZNI_CORRUPT,
    ZNI_VERSION,
    ZNI_CONFLICT,
    ZNI_OVERFLOW
} zni_err;

typedef enum {
    ZNI_SHOPKEEPER = 0,
    ZNI_DRIVER,
    ZNI_MECHANIC,
    ZNI_CLERK,
    ZNI_CHEF,
    ZNI_DOCTOR,
    ZNI_ENGINEER,
    ZNI_STUDENT,
    ZNI_RETIRED,
    ZNI_PILOT,
    ZNI_OCCUPATION_COUNT
} zni_occupation;

typedef enum {
    ZNI_FILTER_HOME = 1,
    ZNI_FILTER_WORKPLACE,
    ZNI_FILTER_HOUSEHOLD,
    ZNI_FILTER_OCCUPATION
} zni_filter;

typedef struct {
    double openness;
    double conscientiousness;
    double extraversion;
    double agreeableness;
    double caution;
} zni_traits;

typedef struct {
    uint64_t resident_id;
    uint32_t given_name_index;
    uint32_t family_name_index;
    char display_name[ZNI_DISPLAY_NAME_CAP];
    uint32_t age;
    zni_occupation occupation;
    zni_traits traits;
    uint64_t appearance_seed;
    uint64_t voice_seed;
    uint64_t home_building_id;
    uint64_t workplace_building_id;
    uint64_t household_id;
    double wealth;
    double reputation;
} zni_resident;

/* Caller-owned storage. Treat every field as read-only outside this API. */
typedef struct {
    zni_resident resident;
    zcontract_handle handle;
    uint8_t active;
} zni_slot;

typedef struct {
    uint64_t resident_id;
    uint32_t slot;
    uint8_t state;
} zni_index_entry;

typedef struct {
    zni_slot *slots;
    zni_index_entry *index;
    size_t capacity;
    size_t index_capacity;
    size_t count;
    uint64_t world_seed;
} zni_registry;

const char *zni_err_str(zni_err error);
bool zni_resident_valid(const zni_resident *resident);
zni_err zni_generate(uint64_t world_seed, uint64_t resident_id,
                     zni_resident *out);

/* Index storage must have a power-of-two size of at least twice capacity. */
zni_err zni_registry_init(zni_registry *registry, uint64_t world_seed,
                          zni_slot *slots, size_t capacity,
                          zni_index_entry *index, size_t index_capacity);
zni_err zni_arrive(zni_registry *registry, uint64_t resident_id,
                   zcontract_handle *out_handle);
zni_err zni_add(zni_registry *registry, const zni_resident *resident,
                zcontract_handle *out_handle);
zni_err zni_find(const zni_registry *registry, uint64_t resident_id,
                 zni_resident *out);
zni_err zni_resolve(const zni_registry *registry, zcontract_handle handle,
                    zni_resident *out);

zni_err zni_set_workplace(zni_registry *registry, zcontract_handle handle,
                          uint64_t workplace_building_id);
zni_err zni_relocate(zni_registry *registry, zcontract_handle handle,
                     uint64_t home_building_id, uint64_t household_id);
zni_err zni_relocate_household(zni_registry *registry, uint64_t household_id,
                               uint64_t home_building_id);
zni_err zni_update_baselines(zni_registry *registry, zcontract_handle handle,
                             double wealth, double reputation);
/* Retirement removes the resident and advances the slot generation. */
zni_err zni_retire(zni_registry *registry, zcontract_handle handle);

/* Results are handles in ascending resident_id order. On failure, outputs
 * and registry state remain unchanged. Occupation filters use the enum value. */
zni_err zni_query(const zni_registry *registry, zni_filter filter,
                  uint64_t value, zcontract_handle *out, size_t out_capacity,
                  size_t *out_count);

zni_err zni_snapshot_size(const zni_registry *registry, size_t *out_size);
zni_err zni_encode(const zni_registry *registry, uint8_t *out,
                   size_t out_capacity, size_t *out_size);
/* Scratch must have the same storage geometry as the target and disjoint
 * backing arrays. Failure leaves the target and all of its arrays unchanged. */
zni_err zni_decode(zni_registry *registry, const uint8_t *bytes, size_t size,
                   zni_registry *scratch);

#endif
