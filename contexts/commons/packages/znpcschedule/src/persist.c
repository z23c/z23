/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zns_internal.h"

#include <string.h>

typedef struct {
    size_t size;
    size_t block_count;
    size_t override_count;
    uint32_t shelter_location_id;
} image_header;

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8
        | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t get_u64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= (uint64_t)p[i] << (i * 8);
    return value;
}

static void put_u32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (uint8_t)(value >> (i * 8));
}

static void put_u64(uint8_t *p, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        p[i] = (uint8_t)(value >> (i * 8));
}

static uint64_t hash_update(uint64_t hash, const uint8_t *data, size_t size)
{
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ data[i]) * ZNS_FNV_PRIME;
    return hash;
}

static uint64_t image_checksum(const uint8_t *data, size_t size)
{
    uint64_t hash = hash_update(ZNS_FNV_OFFSET, data, 24);
    return hash_update(hash, data + ZNS_HEADER_BYTES, size - ZNS_HEADER_BYTES);
}

static zns_err encoded_size(size_t blocks, size_t overrides, size_t *size)
{
    if (blocks > UINT32_MAX || overrides > UINT32_MAX)
        return ZNS_OVERFLOW;
    if (blocks > (SIZE_MAX - ZNS_HEADER_BYTES) / ZNS_BLOCK_BYTES)
        return ZNS_OVERFLOW;
    *size = ZNS_HEADER_BYTES + blocks * ZNS_BLOCK_BYTES;
    if (overrides > (SIZE_MAX - *size) / ZNS_OVERRIDE_BYTES)
        return ZNS_OVERFLOW;
    *size += overrides * ZNS_OVERRIDE_BYTES;
    return *size > UINT32_MAX ? ZNS_OVERFLOW : ZNS_OK;
}

zns_err zns_serialized_size(const zns_schedule *schedule,
                            size_t override_count, size_t *out_size)
{
    zns_err error;
    size_t size;
    if (!out_size)
        return ZNS_INVALID_ARG;
    error = zns_schedule_validate(schedule);
    if (error != ZNS_OK)
        return error;
    if (override_count > UINT32_MAX)
        return ZNS_OVERFLOW;
    error = encoded_size(schedule->block_count, override_count, &size);
    if (error != ZNS_OK)
        return error;
    *out_size = size;
    return ZNS_OK;
}

static void encode_block(uint8_t *out, const zns_block *block)
{
    memset(out, 0, ZNS_BLOCK_BYTES);
    put_u32(out, block->start_sec);
    put_u32(out + 4, block->end_sec);
    put_u32(out + 8, block->location_id);
    put_u32(out + 12, block->travel_duration_sec);
    put_u32(out + 16, block->punctuality_jitter_sec);
    out[20] = block->day_mask;
    out[21] = (uint8_t)block->activity_kind;
    out[22] = block->priority;
    out[23] = block->outdoor_flag ? 1u : 0u;
}

static zns_err decode_block(zns_block *block, const uint8_t *data)
{
    zns_block next = {0};
    if (data[23] > 1 || data[24] || data[25] || data[26] || data[27])
        return ZNS_CORRUPT;
    next.start_sec = get_u32(data);
    next.end_sec = get_u32(data + 4);
    next.location_id = get_u32(data + 8);
    next.travel_duration_sec = get_u32(data + 12);
    next.punctuality_jitter_sec = get_u32(data + 16);
    next.day_mask = data[20];
    next.activity_kind = (zns_activity)data[21];
    next.priority = data[22];
    next.outdoor_flag = data[23] != 0;
    if (zns_block_validate(&next) != ZNS_OK)
        return ZNS_CORRUPT;
    *block = next;
    return ZNS_OK;
}

static zns_err decode_header(image_header *header, const uint8_t *data, size_t size)
{
    zns_err error;
    size_t expected;
    if (size < ZNS_HEADER_BYTES || memcmp(data, "ZNSS", 4))
        return ZNS_CORRUPT;
    if (data[4] != 1 || data[5] || data[6] || data[7])
        return ZNS_CORRUPT;
    header->size = get_u32(data + 8);
    header->block_count = get_u32(data + 12);
    header->override_count = get_u32(data + 16);
    header->shelter_location_id = get_u32(data + 20);
    error = encoded_size(header->block_count, header->override_count, &expected);
    if (error != ZNS_OK)
        return ZNS_CORRUPT;
    if (header->size != size || expected != size)
        return ZNS_CORRUPT;
    if (image_checksum(data, size) != get_u64(data + 24))
        return ZNS_CORRUPT;
    return ZNS_OK;
}

static zns_err validate_payload(const uint8_t *data, const image_header *header)
{
    const uint8_t *cursor = data + ZNS_HEADER_BYTES;
    for (size_t i = 0; i < header->block_count; ++i) {
        zns_block block;
        if (decode_block(&block, cursor) != ZNS_OK)
            return ZNS_CORRUPT;
        cursor += ZNS_BLOCK_BYTES;
    }
    for (size_t i = 0; i < header->override_count; ++i) {
        zns_block block;
        if (decode_block(&block, cursor) != ZNS_OK)
            return ZNS_CORRUPT;
        cursor += ZNS_OVERRIDE_BYTES;
    }
    return ZNS_OK;
}

static bool serialize_alias(const zns_schedule *schedule,
                            const zns_override overrides[], size_t override_count,
                            const uint8_t out[], size_t size, const size_t *out_size)
{
    if (zns_overlap(out, size, schedule, sizeof *schedule)
        || zns_overlap(out, size, out_size, sizeof *out_size))
        return true;
    if (zns_overlap(out, size, schedule->blocks,
                    schedule->block_count * sizeof *schedule->blocks))
        return true;
    return zns_overlap(out, size, overrides, override_count * sizeof *overrides);
}

zns_err zns_serialize(const zns_schedule *schedule,
                      const zns_override active_overrides[], size_t override_count,
                      uint8_t out[], size_t out_capacity, size_t *out_size)
{
    zns_err error;
    size_t size;
    uint8_t *cursor;
    if (!out || !out_size)
        return ZNS_INVALID_ARG;
    error = zns_schedule_validate(schedule);
    if (error != ZNS_OK)
        return error;
    error = zns_overrides_validate(active_overrides, override_count);
    if (error != ZNS_OK)
        return error;
    error = encoded_size(schedule->block_count, override_count, &size);
    if (error != ZNS_OK)
        return error;
    if (size > out_capacity)
        return ZNS_CAPACITY;
    if (serialize_alias(schedule, active_overrides, override_count, out, size, out_size))
        return ZNS_ALIAS;
    memset(out, 0, size);
    memcpy(out, "ZNSS", 4);
    out[4] = 1;
    put_u32(out + 8, (uint32_t)size);
    put_u32(out + 12, (uint32_t)schedule->block_count);
    put_u32(out + 16, (uint32_t)override_count);
    put_u32(out + 20, schedule->shelter_location_id);
    cursor = out + ZNS_HEADER_BYTES;
    for (size_t i = 0; i < schedule->block_count; ++i) {
        encode_block(cursor, &schedule->blocks[i]);
        cursor += ZNS_BLOCK_BYTES;
    }
    for (size_t i = 0; i < override_count; ++i) {
        encode_block(cursor, &active_overrides[i].block);
        put_u32(cursor + ZNS_BLOCK_BYTES, active_overrides[i].target_location_id);
        cursor += ZNS_OVERRIDE_BYTES;
    }
    put_u64(out + 24, image_checksum(out, size));
    *out_size = size;
    return ZNS_OK;
}

static bool deserialize_alias(const image_header *header,
                              const zns_schedule *schedule,
                              const zns_block blocks[],
                              const zns_override overrides[],
                              const size_t *override_count,
                              const uint8_t *data, size_t size)
{
    size_t blocks_size = header->block_count * sizeof *blocks;
    size_t overrides_size = header->override_count * sizeof *overrides;
    if (zns_overlap(data, size, schedule, sizeof *schedule)
        || zns_overlap(data, size, override_count, sizeof *override_count)
        || zns_overlap(data, size, blocks, blocks_size)
        || zns_overlap(data, size, overrides, overrides_size))
        return true;
    if (zns_overlap(schedule, sizeof *schedule, blocks, blocks_size)
        || zns_overlap(schedule, sizeof *schedule, overrides, overrides_size)
        || zns_overlap(schedule, sizeof *schedule, override_count, sizeof *override_count))
        return true;
    if (zns_overlap(override_count, sizeof *override_count, blocks, blocks_size)
        || zns_overlap(override_count, sizeof *override_count, overrides, overrides_size))
        return true;
    return zns_overlap(blocks, blocks_size, overrides, overrides_size);
}

zns_err zns_deserialize(zns_schedule *out_schedule,
                        zns_block block_storage[], size_t block_capacity,
                        zns_override override_storage[], size_t override_capacity,
                        size_t *out_override_count,
                        const uint8_t data[], size_t size)
{
    image_header header;
    zns_err error;
    const uint8_t *cursor;
    if (!out_schedule || !out_override_count || !data)
        return ZNS_INVALID_ARG;
    if ((block_capacity && !block_storage) || (override_capacity && !override_storage))
        return ZNS_INVALID_ARG;
    error = decode_header(&header, data, size);
    if (error != ZNS_OK)
        return error;
    error = validate_payload(data, &header);
    if (error != ZNS_OK)
        return error;
    if (header.block_count > block_capacity || header.override_count > override_capacity)
        return ZNS_CAPACITY;
    if (deserialize_alias(&header, out_schedule, block_storage, override_storage,
                          out_override_count, data, size))
        return ZNS_ALIAS;
    cursor = data + ZNS_HEADER_BYTES;
    for (size_t i = 0; i < header.block_count; ++i) {
        (void)decode_block(&block_storage[i], cursor);
        cursor += ZNS_BLOCK_BYTES;
    }
    for (size_t i = 0; i < header.override_count; ++i) {
        (void)decode_block(&override_storage[i].block, cursor);
        override_storage[i].target_location_id = get_u32(cursor + ZNS_BLOCK_BYTES);
        cursor += ZNS_OVERRIDE_BYTES;
    }
    *out_schedule = (zns_schedule){
        .blocks = block_storage,
        .block_count = header.block_count,
        .shelter_location_id = header.shelter_location_id
    };
    *out_override_count = header.override_count;
    return ZNS_OK;
}
