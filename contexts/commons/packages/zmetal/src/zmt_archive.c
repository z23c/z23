/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmt_internal.h"

static bool archive_storage(const zmt_archive *archive, const zmt_archive_entry *entries,
                            size_t capacity, const unsigned char *bytes, size_t byte_capacity)
{
    if (!capacity || !byte_capacity || !zmt_span(archive, 1, sizeof *archive) ||
        !zmt_span(entries, capacity, sizeof *entries) || !zmt_span(bytes, byte_capacity, 1))
        return false;
    size_t entry_bytes = capacity * sizeof *entries;
    return !zmt_overlap(archive, sizeof *archive, entries, entry_bytes) &&
           !zmt_overlap(archive, sizeof *archive, bytes, byte_capacity) &&
           !zmt_overlap(entries, entry_bytes, bytes, byte_capacity);
}

static bool archive_valid(const zmt_archive *archive)
{
    return zmt_span(archive, 1, sizeof *archive) && archive->version &&
           archive->count <= archive->capacity && archive->used <= archive->byte_capacity &&
           archive_storage(archive, archive->entries, archive->capacity,
                           archive->bytes, archive->byte_capacity);
}

static bool external_buffer(const zmt_archive *archive, const void *buffer, size_t bytes)
{
    return bytes && zmt_span(buffer, bytes, 1) &&
           !zmt_overlap(archive, sizeof *archive, buffer, bytes) &&
           !zmt_overlap(archive->entries, archive->capacity * sizeof *archive->entries, buffer, bytes) &&
           !zmt_overlap(archive->bytes, archive->byte_capacity, buffer, bytes);
}

zmt_status zmt_archive_init(zmt_archive *archive, uint64_t version, zmt_archive_entry *entries,
    size_t capacity, unsigned char *bytes, size_t byte_capacity)
{
    if (!version || !archive_storage(archive, entries, capacity, bytes, byte_capacity))
        return ZMT_INVALID;
    *archive = (zmt_archive){ .entries = entries, .capacity = capacity, .bytes = bytes,
                             .byte_capacity = byte_capacity, .version = version };
    return ZMT_OK;
}

zmt_status zmt_archive_reset(zmt_archive *archive, uint64_t version)
{
    if (!archive_valid(archive) || !version || version == archive->version)
        return ZMT_INVALID;
    return zmt_archive_init(archive, version, archive->entries, archive->capacity,
                            archive->bytes, archive->byte_capacity);
}

static uint64_t key_digest(bool fast_math, const void *key, size_t size)
{
    unsigned char mode = fast_math;
    return zmt_hash_bytes(zmt_hash_bytes(ZMT_FNV_OFFSET, &mode, 1), key, size);
}

static bool entry_valid(const zmt_archive *archive, zmt_archive_entry entry)
{
    if (entry.offset >= archive->used || !entry.key_size || !entry.binary_size)
        return false;
    size_t remaining = archive->used - entry.offset - 1;
    return entry.key_size <= remaining && entry.binary_size <= remaining - entry.key_size;
}

static zmt_status find(const zmt_archive *archive, uint64_t digest, bool fast_math,
                       const void *key, size_t size, zmt_binary *found)
{
    for (size_t i = 0; i < archive->count; ++i) {
        zmt_archive_entry entry = archive->entries[i];
        if (!entry_valid(archive, entry))
            return ZMT_INVALID;
        const unsigned char *stored = archive->bytes + entry.offset;
        if (entry.digest == digest && entry.key_size == size && stored[0] == fast_math &&
            memcmp(stored + 1, key, size) == 0) {
            *found = (zmt_binary){ stored + 1 + size, entry.binary_size };
            return ZMT_OK;
        }
    }
    return ZMT_MISS;
}

zmt_status zmt_archive_insert(zmt_archive *archive, uint64_t version, bool fast_math,
    const void *key, size_t key_size, const void *binary, size_t binary_size)
{
    if (!archive_valid(archive) || !external_buffer(archive, key, key_size) ||
        !external_buffer(archive, binary, binary_size) ||
        zmt_overlap(key, key_size, binary, binary_size))
        return ZMT_INVALID;
    if (version != archive->version)
        return ZMT_STALE;

    uint64_t digest = key_digest(fast_math, key, key_size);
    zmt_binary existing;
    zmt_status status = find(archive, digest, fast_math, key, key_size, &existing);
    if (status == ZMT_OK)
        return binary_size == existing.size && memcmp(binary, existing.data, binary_size) == 0
            ? ZMT_OK : ZMT_INVALID;
    if (status != ZMT_MISS)
        return status;
    size_t room = archive->byte_capacity - archive->used;
    if (archive->count == archive->capacity || key_size >= room ||
        binary_size > room - key_size - 1)
        return ZMT_FULL;

    unsigned char *dst = archive->bytes + archive->used;
    dst[0] = fast_math;
    memcpy(dst + 1, key, key_size);
    memcpy(dst + 1 + key_size, binary, binary_size);
    archive->entries[archive->count++] = (zmt_archive_entry){
        digest, archive->used, key_size, binary_size
    };
    archive->used += 1 + key_size + binary_size;
    return ZMT_OK;
}

zmt_status zmt_archive_lookup(zmt_archive *archive, uint64_t version, bool fast_math,
    const void *key, size_t key_size, zmt_binary *out)
{
    if (!archive_valid(archive) || !external_buffer(archive, key, key_size) ||
        !external_buffer(archive, out, sizeof *out) || zmt_overlap(key, key_size, out, sizeof *out))
        return ZMT_INVALID;
    if (version != archive->version)
        return ZMT_STALE;

    zmt_binary result;
    zmt_status status = find(archive, key_digest(fast_math, key, key_size), fast_math,
                             key, key_size, &result);
    if (status == ZMT_OK) {
        if (archive->hits < UINT64_MAX)
            ++archive->hits;
        *out = result;
    }
    if (status == ZMT_MISS && archive->misses < UINT64_MAX)
        ++archive->misses;
    return status;
}
