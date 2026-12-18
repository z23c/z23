/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zshader/zshader.h"
#include <string.h>

static uint64_t hash_bytes(uint64_t hash, const void *bytes, size_t size)
{
    const unsigned char *p = bytes;
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ p[i]) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t hash_integer(uint64_t hash, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i) {
        unsigned char byte = (unsigned char)(value & 0xffu);
        hash = hash_bytes(hash, &byte, 1);
        value >>= 8;
    }
    return hash;
}

static uint64_t hash_field(uint64_t hash, const void *bytes, size_t size)
{
    return hash_bytes(hash_integer(hash, size, 8), bytes, size);
}

static bool sort_specs(const struct zshader_spec *specs, size_t count,
                       const struct zshader_spec **sorted)
{
    for (size_t i = 0; i < count; ++i) {
        if (!specs[i].bytes || !specs[i].size)
            return false;
        size_t j = i;
        while (j && sorted[j - 1]->id > specs[i].id) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        if (j && sorted[j - 1]->id == specs[i].id)
            return false;
        sorted[j] = &specs[i];
    }
    return true;
}

uint64_t zshader_pipeline_cache_key(const void *spirv, size_t size,
                                    const uint8_t driver_uuid[ZSHADER_UUID_SIZE],
                                    const char *entry_name,
                                    const struct zshader_spec *specs,
                                    size_t spec_count)
{
    if (!spirv || !size || !driver_uuid || !entry_name ||
        spec_count > ZSHADER_MAX_SPECS || (spec_count && !specs))
        return 0;
    const struct zshader_spec *sorted[ZSHADER_MAX_SPECS];
    if (!sort_specs(specs, spec_count, sorted))
        return 0;
    uint64_t hash = hash_field(UINT64_C(14695981039346656037), spirv, size);
    hash = hash_bytes(hash, driver_uuid, ZSHADER_UUID_SIZE);
    hash = hash_field(hash, entry_name, strlen(entry_name));
    hash = hash_integer(hash, spec_count, 8);
    for (size_t i = 0; i < spec_count; ++i)
        hash = hash_field(hash_integer(hash, sorted[i]->id, 4),
                          sorted[i]->bytes, sorted[i]->size);
    return hash ? hash : 1;
}
