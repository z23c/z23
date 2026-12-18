/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zni_internal.h"

#include <math.h>
#include <string.h>

static const char *const given_names[ZNI_GIVEN_NAME_COUNT] = {
    "Avery", "Blake", "Casey", "Devon", "Ellis", "Finley", "Gray", "Harper",
    "Indigo", "Jules", "Kai", "Logan", "Morgan", "Noel", "Oakley", "Parker",
    "Quinn", "Reese", "Rowan", "Sage", "Skyler", "Tatum", "Urban", "Val",
    "Winter", "Alexis", "Brooke", "Cameron", "Dakota", "Emerson", "Flynn", "Gale"
};
static const char *const family_names[ZNI_FAMILY_NAME_COUNT] = {
    "Adams", "Bennett", "Brooks", "Carter", "Dawson", "Ellis", "Foster", "Garcia",
    "Hayes", "Ingram", "Jacobs", "Keller", "Lawson", "Mercer", "Nguyen", "Ortiz",
    "Patel", "Quintero", "Reyes", "Santos", "Turner", "Underwood", "Vargas", "Walker",
    "Xiong", "Young", "Zimmer", "Abbott", "Bishop", "Chavez", "Delgado", "Everett"
};

static uint64_t mix(uint64_t value)
{
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

static uint64_t random_word(uint64_t *state)
{
    *state += UINT64_C(0x9e3779b97f4a7c15);
    return mix(*state);
}

static double unit(uint64_t word)
{
    return (double)(word >> 11) * 0x1p-53;
}

static void format_name(uint32_t given, uint32_t family,
                        char out[ZNI_DISPLAY_NAME_CAP])
{
    const char *first = given_names[given];
    const char *last = family_names[family];
    size_t a = strlen(first), b = strlen(last);
    memcpy(out, first, a);
    out[a] = ' ';
    memcpy(out + a + 1, last, b + 1);
}

static bool valid_name(const zni_resident *resident)
{
    char expected[ZNI_DISPLAY_NAME_CAP] = {0};
    if (resident->given_name_index >= ZNI_GIVEN_NAME_COUNT ||
        resident->family_name_index >= ZNI_FAMILY_NAME_COUNT)
        return false;
    format_name(resident->given_name_index, resident->family_name_index, expected);
    return memcmp(expected, resident->display_name, sizeof expected) == 0;
}

static bool trait_valid(double value)
{
    return isfinite(value) && value >= 0.0 && value <= 1.0;
}

static bool valid_traits(const zni_traits *traits)
{
    return trait_valid(traits->openness) && trait_valid(traits->conscientiousness) &&
           trait_valid(traits->extraversion) && trait_valid(traits->agreeableness) &&
           trait_valid(traits->caution);
}

bool zni_resident_valid(const zni_resident *resident)
{
    return resident && valid_name(resident) &&
           resident->age >= ZNI_MIN_AGE && resident->age <= ZNI_MAX_AGE &&
           resident->occupation >= ZNI_SHOPKEEPER &&
           resident->occupation < ZNI_OCCUPATION_COUNT &&
           valid_traits(&resident->traits) && isfinite(resident->wealth) &&
           isfinite(resident->reputation);
}

zni_err zni_generate(uint64_t world_seed, uint64_t resident_id,
                     zni_resident *out)
{
    if (!out)
        return ZNI_INVALID_ARG;
    zni_resident next = {0};
    uint64_t state = world_seed ^ mix(resident_id + UINT64_C(0x6e6964656e746974));
    next.resident_id = resident_id;
    next.given_name_index = (uint32_t)(random_word(&state) % ZNI_GIVEN_NAME_COUNT);
    next.family_name_index = (uint32_t)(random_word(&state) % ZNI_FAMILY_NAME_COUNT);
    format_name(next.given_name_index, next.family_name_index, next.display_name);
    next.age = ZNI_MIN_AGE + (uint32_t)(random_word(&state) % (ZNI_MAX_AGE - ZNI_MIN_AGE + 1));
    next.occupation = (zni_occupation)(random_word(&state) % ZNI_OCCUPATION_COUNT);
    next.traits.openness = unit(random_word(&state));
    next.traits.conscientiousness = unit(random_word(&state));
    next.traits.extraversion = unit(random_word(&state));
    next.traits.agreeableness = unit(random_word(&state));
    next.traits.caution = unit(random_word(&state));
    next.appearance_seed = random_word(&state);
    next.voice_seed = random_word(&state);
    next.household_id = resident_id / 4 % ZNI_HOUSEHOLD_COUNT + 1;
    next.home_building_id = UINT64_C(1000) + next.household_id;
    next.workplace_building_id = resident_id % ZNI_WORKPLACE_COUNT + 1;
    next.wealth = 250.0 + (double)(random_word(&state) % 25000000) / 100.0;
    next.reputation = (double)(random_word(&state) % 10001) / 100.0;
    *out = next;
    return ZNI_OK;
}

bool zni_shape(const zni_registry *registry)
{
    return registry && registry->slots && registry->index && registry->capacity &&
           registry->capacity <= UINT32_MAX && registry->index_capacity >= 2 &&
           registry->capacity <= SIZE_MAX / sizeof *registry->slots &&
           registry->index_capacity <= SIZE_MAX / sizeof *registry->index &&
           (registry->index_capacity & (registry->index_capacity - 1)) == 0 &&
           registry->index_capacity / 2 >= registry->capacity &&
           registry->count <= registry->capacity;
}

zni_err zni_registry_init(zni_registry *registry, uint64_t world_seed,
                          zni_slot *slots, size_t capacity,
                          zni_index_entry *index, size_t index_capacity)
{
    zni_registry shape = {slots, index, capacity, index_capacity, 0, world_seed};
    if (!registry || !zni_shape(&shape))
        return ZNI_INVALID_ARG;
    memset(registry, 0, sizeof *registry);
    memset(slots, 0, capacity * sizeof *slots);
    memset(index, 0, index_capacity * sizeof *index);
    *registry = shape;
    return ZNI_OK;
}

static size_t index_position(const zni_registry *registry, uint64_t id, bool *found)
{
    size_t mask = registry->index_capacity - 1;
    size_t position = (size_t)mix(id) & mask;
    size_t reusable = SIZE_MAX;
    *found = false;
    for (size_t n = 0; n < registry->index_capacity; ++n) {
        const zni_index_entry *entry = &registry->index[position];
        if (entry->state == ZNI_INDEX_EMPTY)
            return reusable == SIZE_MAX ? position : reusable;
        if (entry->state == ZNI_INDEX_LIVE && entry->resident_id == id) {
            *found = true;
            return position;
        }
        if (entry->state == ZNI_INDEX_TOMBSTONE && reusable == SIZE_MAX)
            reusable = position;
        position = (position + 1) & mask;
    }
    return reusable;
}

static size_t resolve_slot(const zni_registry *registry, zcontract_handle handle)
{
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZNI_HANDLE_TYPE || !parts.generation ||
        parts.index >= registry->capacity)
        return SIZE_MAX;
    const zni_slot *slot = &registry->slots[parts.index];
    return slot->active && slot->handle == handle ? parts.index : SIZE_MAX;
}

zni_err zni_find(const zni_registry *registry, uint64_t resident_id,
                 zni_resident *out)
{
    if (!zni_shape(registry) || !out)
        return ZNI_INVALID_ARG;
    bool found;
    size_t position = index_position(registry, resident_id, &found);
    if (!found)
        return ZNI_NOT_FOUND;
    size_t slot = registry->index[position].slot;
    if (slot >= registry->capacity || !registry->slots[slot].active ||
        registry->slots[slot].resident.resident_id != resident_id)
        return ZNI_CORRUPT;
    *out = registry->slots[slot].resident;
    return ZNI_OK;
}

zni_err zni_resolve(const zni_registry *registry, zcontract_handle handle,
                    zni_resident *out)
{
    if (!zni_shape(registry) || !out)
        return ZNI_INVALID_ARG;
    size_t slot = resolve_slot(registry, handle);
    if (slot == SIZE_MAX)
        return ZNI_STALE_HANDLE;
    *out = registry->slots[slot].resident;
    return ZNI_OK;
}

static bool household_fits(const zni_registry *registry, uint64_t household,
                           uint64_t home, size_t except)
{
    for (size_t i = 0; i < registry->capacity; ++i)
        if (i != except && registry->slots[i].active &&
            registry->slots[i].resident.household_id == household &&
            registry->slots[i].resident.home_building_id != home)
            return false;
    return true;
}

static zcontract_handle initial_handle(size_t slot)
{
    return zcontract_handle_pack((uint32_t)slot, 1, ZNI_HANDLE_TYPE);
}

static void place(zni_registry *registry, size_t index_position_value,
                  size_t slot, const zni_resident *resident,
                  zcontract_handle handle)
{
    registry->slots[slot].resident = *resident;
    registry->slots[slot].handle = handle;
    registry->slots[slot].active = 1;
    registry->index[index_position_value] = (zni_index_entry){
        resident->resident_id, (uint32_t)slot, ZNI_INDEX_LIVE
    };
    ++registry->count;
}

zni_err zni_add(zni_registry *registry, const zni_resident *resident,
                zcontract_handle *out_handle)
{
    if (!zni_shape(registry) || !zni_resident_valid(resident) || !out_handle)
        return ZNI_INVALID_ARG;
    bool found;
    size_t position = index_position(registry, resident->resident_id, &found);
    if (found)
        return ZNI_DUPLICATE_ID;
    if (position == SIZE_MAX || registry->count == registry->capacity)
        return ZNI_CAPACITY;
    if (!household_fits(registry, resident->household_id,
                        resident->home_building_id, SIZE_MAX))
        return ZNI_CONFLICT;
    size_t slot = 0;
    while (slot < registry->capacity &&
           (registry->slots[slot].active ||
            registry->slots[slot].handle == ZNI_RETIRED_HANDLE))
        ++slot;
    if (slot == registry->capacity)
        return ZNI_CAPACITY;
    zcontract_handle handle = registry->slots[slot].handle;
    if (!handle)
        handle = initial_handle(slot);
    place(registry, position, slot, resident, handle);
    *out_handle = handle;
    return ZNI_OK;
}

zni_err zni_arrive(zni_registry *registry, uint64_t resident_id,
                   zcontract_handle *out_handle)
{
    if (!zni_shape(registry) || !out_handle)
        return ZNI_INVALID_ARG;
    zni_resident resident;
    zni_err error = zni_generate(registry->world_seed, resident_id, &resident);
    return error == ZNI_OK ? zni_add(registry, &resident, out_handle) : error;
}

zni_err zni_restore_slot(zni_registry *registry, size_t slot,
                         const zni_resident *resident,
                         zcontract_handle handle)
{
    if (!zni_shape(registry) || !zni_resident_valid(resident) ||
        slot >= registry->capacity)
        return ZNI_CORRUPT;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZNI_HANDLE_TYPE || parts.index != slot ||
        !parts.generation || registry->slots[slot].active ||
        registry->slots[slot].handle != handle)
        return ZNI_CORRUPT;
    bool found;
    size_t position = index_position(registry, resident->resident_id, &found);
    if (found)
        return ZNI_DUPLICATE_ID;
    if (position == SIZE_MAX ||
        !household_fits(registry, resident->household_id,
                        resident->home_building_id, SIZE_MAX))
        return ZNI_CORRUPT;
    place(registry, position, slot, resident, handle);
    return ZNI_OK;
}

zni_err zni_set_workplace(zni_registry *registry, zcontract_handle handle,
                          uint64_t workplace_building_id)
{
    if (!zni_shape(registry))
        return ZNI_INVALID_ARG;
    size_t slot = resolve_slot(registry, handle);
    if (slot == SIZE_MAX)
        return ZNI_STALE_HANDLE;
    registry->slots[slot].resident.workplace_building_id = workplace_building_id;
    return ZNI_OK;
}

zni_err zni_relocate(zni_registry *registry, zcontract_handle handle,
                     uint64_t home_building_id, uint64_t household_id)
{
    if (!zni_shape(registry))
        return ZNI_INVALID_ARG;
    size_t slot = resolve_slot(registry, handle);
    if (slot == SIZE_MAX)
        return ZNI_STALE_HANDLE;
    if (!household_fits(registry, household_id, home_building_id, slot))
        return ZNI_CONFLICT;
    registry->slots[slot].resident.home_building_id = home_building_id;
    registry->slots[slot].resident.household_id = household_id;
    return ZNI_OK;
}

zni_err zni_relocate_household(zni_registry *registry, uint64_t household_id,
                               uint64_t home_building_id)
{
    if (!zni_shape(registry))
        return ZNI_INVALID_ARG;
    bool found = false;
    for (size_t i = 0; i < registry->capacity; ++i)
        if (registry->slots[i].active &&
            registry->slots[i].resident.household_id == household_id)
            found = true;
    if (!found)
        return ZNI_NOT_FOUND;
    for (size_t i = 0; i < registry->capacity; ++i)
        if (registry->slots[i].active &&
            registry->slots[i].resident.household_id == household_id)
            registry->slots[i].resident.home_building_id = home_building_id;
    return ZNI_OK;
}

zni_err zni_update_baselines(zni_registry *registry, zcontract_handle handle,
                             double wealth, double reputation)
{
    if (!zni_shape(registry) || !isfinite(wealth) || !isfinite(reputation))
        return ZNI_INVALID_ARG;
    size_t slot = resolve_slot(registry, handle);
    if (slot == SIZE_MAX)
        return ZNI_STALE_HANDLE;
    registry->slots[slot].resident.wealth = wealth;
    registry->slots[slot].resident.reputation = reputation;
    return ZNI_OK;
}

zni_err zni_retire(zni_registry *registry, zcontract_handle handle)
{
    if (!zni_shape(registry))
        return ZNI_INVALID_ARG;
    size_t slot = resolve_slot(registry, handle);
    if (slot == SIZE_MAX)
        return ZNI_STALE_HANDLE;
    uint64_t id = registry->slots[slot].resident.resident_id;
    bool found;
    size_t position = index_position(registry, id, &found);
    if (!found || registry->index[position].slot != slot)
        return ZNI_CORRUPT;
    zcontract_handle next = handle;
    enum zcontract_err advance = zcontract_handle_advance(&next);
    if (advance != ZCONTRACT_OK && advance != ZCONTRACT_OVERFLOW)
        return ZNI_CORRUPT;
    registry->index[position].state = ZNI_INDEX_TOMBSTONE;
    registry->slots[slot].handle = advance == ZCONTRACT_OVERFLOW ?
                                   ZNI_RETIRED_HANDLE : next;
    registry->slots[slot].active = 0;
    memset(&registry->slots[slot].resident, 0,
           sizeof registry->slots[slot].resident);
    --registry->count;
    return ZNI_OK;
}

const char *zni_err_str(zni_err error)
{
    static const char *const names[] = {
        "OK", "INVALID_ARG", "NOT_FOUND", "DUPLICATE_ID", "STALE_HANDLE",
        "CAPACITY", "CORRUPT", "VERSION", "CONFLICT", "OVERFLOW"
    };
    return (unsigned)error < sizeof names / sizeof names[0] ? names[error] : "UNKNOWN";
}
