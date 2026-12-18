/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "persist.h"

#include <string.h>

static bool get_u32(const zpers_record *record, uint32_t key, uint32_t *out)
{
    uint64_t value;
    if (!zpk_get_u64(record, key, &value) || value > UINT32_MAX)
        return false;
    *out = (uint32_t)value;
    return true;
}

static bool text(const zpers_record *record, uint32_t key, char *out, size_t capacity)
{
    const uint8_t *bytes;
    size_t size;
    if (!zpk_get_bytes(record, key, &bytes, &size) || size >= capacity ||
        memchr(bytes, 0, size))
        return false;
    memcpy(out, bytes, size);
    out[size] = 0;
    return true;
}

static bool split_text(const zpers_record *record, uint32_t key, char *out, size_t capacity)
{
    const uint8_t *first, *second;
    size_t first_size, second_size;
    if (!zpk_get_bytes(record, key, &first, &first_size) ||
        !zpk_get_bytes(record, key + 1, &second, &second_size) ||
        first_size > ZPERS_BYTES_MAX || (first_size < ZPERS_BYTES_MAX && second_size) ||
        first_size > SIZE_MAX - second_size || first_size + second_size >= capacity ||
        memchr(first, 0, first_size) || memchr(second, 0, second_size))
        return false;
    memcpy(out, first, first_size);
    memcpy(out + first_size, second, second_size);
    out[first_size + second_size] = 0;
    return true;
}

static bool hash(const zpers_record *record, uint32_t key, uint8_t out[ZPK_HASH_BYTES])
{
    const uint8_t *bytes;
    size_t size;
    if (!zpk_get_bytes(record, key, &bytes, &size) || size != ZPK_HASH_BYTES)
        return false;
    memcpy(out, bytes, size);
    return true;
}

bool zpk_decode_descriptor(const zpers_record *record, zpk_descriptor *out)
{
    if (record->count != 12)
        return false;
    zpk_descriptor next = {0};
    uint32_t template;
    if (!text(record, 10, next.name, sizeof next.name) ||
        !get_u32(record, 11, &template) || !get_u32(record, 12, &next.engine_abi_major) ||
        !get_u32(record, 13, &next.engine_abi_minor) ||
        !get_u32(record, 14, &next.entry_world_cell) ||
        !get_u32(record, 15, &next.target_platforms) ||
        !zpk_get_u64(record, 16, &next.ram_budget_bytes) ||
        !zpk_get_u64(record, 17, &next.vram_budget_bytes))
        return false;
    next.template = (zpk_template)template;
    *out = next;
    return true;
}

bool zpk_decode_dependency(const zpers_record *record, zpk_dependency *out)
{
    if (record->count != 8)
        return false;
    zpk_dependency next = {0};
    if (!text(record, 10, next.name, sizeof next.name) ||
        !text(record, 11, next.semver_range, sizeof next.semver_range) ||
        !hash(record, 12, next.sha3) || !zpk_get_u64(record, 13, &next.content_hash))
        return false;
    *out = next;
    return true;
}

bool zpk_decode_edge(const zpers_record *record, zpk_dependency_edge *out)
{
    if (record->count != 6)
        return false;
    zpk_dependency_edge next = {0};
    if (!text(record, 10, next.parent, sizeof next.parent) ||
        !text(record, 11, next.child, sizeof next.child))
        return false;
    *out = next;
    return true;
}

bool zpk_decode_asset(const zpers_record *record, zpk_asset *out)
{
    if (record->count != 13)
        return false;
    zpk_asset next = {0};
    uint32_t license;
    if (!split_text(record, 10, next.path, sizeof next.path) ||
        !split_text(record, 12, next.upstream_url_or_origin,
                    sizeof next.upstream_url_or_origin) ||
        !text(record, 14, next.pinned_revision, sizeof next.pinned_revision) ||
        !get_u32(record, 15, &license) || !hash(record, 16, next.declared_sha3) ||
        !hash(record, 17, next.content_sha3) || !zpk_get_u64(record, 18, &next.content_hash))
        return false;
    next.spdx_license = (zpk_license)license;
    *out = next;
    return true;
}

bool zpk_decode_module(const zpers_record *record, zpk_module *out)
{
    if (record->count != 8)
        return false;
    zpk_module next = {0};
    if (!split_text(record, 10, next.path, sizeof next.path) ||
        !hash(record, 12, next.sha3) || !zpk_get_u64(record, 13, &next.content_hash))
        return false;
    *out = next;
    return true;
}
