/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

#include <math.h>
#include <stdint.h>
#include <string.h>

static bool name_equal(const char stored[32], const char *name)
{
    for (size_t i = 0; i < 32; ++i) {
        if (stored[i] != name[i])
            return false;
        if (stored[i] == '\0')
            return true;
    }
    return false;
}

static bool registry_valid(const zmdb_registry *registry)
{
    if (!registry)
        return true;
    if (registry->count > registry->capacity)
        return false;
    return registry->storage || registry->capacity == 0;
}

bool zmdb_registry_init(zmdb_registry *registry, zmdb_material *storage,
                        size_t capacity)
{
    if (!registry)
        return false;
    *registry = (zmdb_registry){0};
    if (capacity > SIZE_MAX / sizeof *storage || (!storage && capacity > 0))
        return false;
    registry->storage = storage;
    registry->capacity = capacity;
    if (capacity > 0)
        memset(storage, 0, capacity * sizeof *storage);
    return true;
}

const zmdb_material *zmdb_lookup_by_id(const zmdb_registry *registry, int id)
{
    if (!registry_valid(registry))
        return NULL;
    if (id >= 0 && id < ZMDB_BUILTIN_COUNT)
        return &zmdb_internal_builtins[id];
    if (!registry)
        return NULL;
    for (size_t i = 0; i < registry->count; ++i) {
        if (registry->storage[i].id == id)
            return &registry->storage[i];
    }
    return NULL;
}

const zmdb_material *zmdb_lookup_by_name(const zmdb_registry *registry,
                                         const char *name)
{
    if (!registry_valid(registry) || !zmdb_internal_text_ok(name, 32))
        return NULL;
    for (size_t i = 0; i < ZMDB_BUILTIN_COUNT; ++i) {
        if (name_equal(zmdb_internal_builtins[i].name, name))
            return &zmdb_internal_builtins[i];
    }
    if (!registry)
        return NULL;
    for (size_t i = 0; i < registry->count; ++i) {
        if (name_equal(registry->storage[i].name, name))
            return &registry->storage[i];
    }
    return NULL;
}

bool zmdb_register(zmdb_registry *registry, const zmdb_material *material)
{
    if (!registry || !registry_valid(registry) || !zmdb_internal_material_valid(material)
        || material->id < ZMDB_BUILTIN_COUNT)
        return false;
    if (registry->count == registry->capacity)
        return false;
    if (zmdb_lookup_by_id(registry, material->id)
        || zmdb_lookup_by_name(registry, material->name))
        return false;
    registry->storage[registry->count] = *material;
    ++registry->count;
    return true;
}

static bool query_valid(const zmdb_query *query)
{
    return query && isfinite(query->min_yield_pa)
        && isfinite(query->max_density_kg_m3) && isfinite(query->temp_min_k)
        && isfinite(query->temp_max_k) && query->min_yield_pa >= 0.0
        && query->max_density_kg_m3 > 0.0 && query->temp_min_k >= 0.0
        && query->temp_max_k >= query->temp_min_k;
}

static bool query_matches(const zmdb_material *material,
                          const zmdb_query *query)
{
    return material->yield_strength_pa >= query->min_yield_pa
        && material->density_kg_m3 <= query->max_density_kg_m3
        && material->temp_min_k <= query->temp_min_k
        && material->temp_max_k >= query->temp_max_k;
}

static size_t query_append(const zmdb_material *material,
                           const zmdb_query *query,
                           const zmdb_material **out, size_t out_capacity,
                           size_t count)
{
    if (count < out_capacity && query_matches(material, query)) {
        out[count] = material;
        return count + 1;
    }
    return count;
}

size_t zmdb_query_filter(const zmdb_registry *registry,
                         const zmdb_query *query,
                         const zmdb_material **out, size_t out_capacity)
{
    size_t count = 0;
    if (!out || out_capacity == 0)
        return 0;
    for (size_t i = 0; i < out_capacity; ++i)
        out[i] = NULL;
    if (!query_valid(query) || !registry_valid(registry))
        return 0;
    for (size_t i = 0; i < ZMDB_BUILTIN_COUNT; ++i)
        count = query_append(&zmdb_internal_builtins[i], query, out, out_capacity, count);
    if (!registry)
        return count;
    for (size_t i = 0; i < registry->count; ++i)
        count = query_append(&registry->storage[i], query, out,
                             out_capacity, count);
    return count;
}

