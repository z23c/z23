/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zni_internal.h"
#include "zpersistence/zpersistence.h"

#include <string.h>

enum {
    MAGIC = 0, VERSION = 4, COUNT = 8, SLOTS = 12, SEED = 16,
    CHECKSUM = 24, BODY = 32, RECORD_FIELDS = 16
};

static void pack(uint8_t *out, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t unpack(const uint8_t *bytes, unsigned width)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static uint64_t demographics(const zni_resident *resident)
{
    return resident->given_name_index |
           (uint64_t)resident->family_name_index << 8 |
           (uint64_t)resident->age << 16 |
           (uint64_t)resident->occupation << 24;
}

static size_t name_length(const zni_resident *resident)
{
    return strlen(resident->display_name);
}

static size_t record_size(const zni_resident *resident)
{
    return ZNI_RECORD_PREFIX + 1 + 15 * 14 + 6 + name_length(resident);
}

static bool live_valid(const zni_registry *registry, size_t index)
{
    const zni_slot *slot = &registry->slots[index];
    struct zcontract_parts parts = zcontract_handle_unpack(slot->handle);
    return zni_resident_valid(&slot->resident) &&
           parts.type_tag == ZNI_HANDLE_TYPE && parts.generation &&
           parts.index == index;
}

static bool metadata_valid(uint64_t handle, size_t index)
{
    if (!handle || handle == ZNI_RETIRED_HANDLE)
        return true;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    return parts.type_tag == ZNI_HANDLE_TYPE && parts.generation &&
           parts.index == index;
}

zni_err zni_snapshot_size(const zni_registry *registry, size_t *out_size)
{
    if (!zni_shape(registry) || !out_size)
        return ZNI_INVALID_ARG;
    if (registry->capacity > (SIZE_MAX - ZNI_SNAPSHOT_HEADER) / 8)
        return ZNI_OVERFLOW;
    size_t total = ZNI_SNAPSHOT_HEADER + registry->capacity * 8;
    size_t active = 0;
    for (size_t i = 0; i < registry->capacity; ++i) {
        if (!registry->slots[i].active) {
            if (!metadata_valid(registry->slots[i].handle, i))
                return ZNI_CORRUPT;
            continue;
        }
        if (!live_valid(registry, i))
            return ZNI_CORRUPT;
        size_t bytes = record_size(&registry->slots[i].resident);
        if (bytes > SIZE_MAX - total)
            return ZNI_OVERFLOW;
        total += bytes;
        ++active;
    }
    if (active != registry->count)
        return ZNI_CORRUPT;
    *out_size = total;
    return ZNI_OK;
}

static bool put_field(zpers_record *record, zpers_field field)
{
    return zpers_put(record, field);
}

static bool make_record(const zni_resident *resident, zcontract_handle handle,
                        zpers_record *record)
{
    const zni_traits *t = &resident->traits;
    zpers_field fields[RECORD_FIELDS] = {
        {.key = 1, .type = ZPERS_U64, .u64 = resident->resident_id},
        {.key = 2, .type = ZPERS_U64, .u64 = demographics(resident)},
        {.key = 3, .type = ZPERS_BYTES, .bytes = {.len = 0}},
        {.key = 4, .type = ZPERS_F64, .f64 = t->openness},
        {.key = 5, .type = ZPERS_F64, .f64 = t->conscientiousness},
        {.key = 6, .type = ZPERS_F64, .f64 = t->extraversion},
        {.key = 7, .type = ZPERS_F64, .f64 = t->agreeableness},
        {.key = 8, .type = ZPERS_F64, .f64 = t->caution},
        {.key = 9, .type = ZPERS_U64, .u64 = resident->appearance_seed},
        {.key = 10, .type = ZPERS_U64, .u64 = resident->voice_seed},
        {.key = 11, .type = ZPERS_U64, .u64 = resident->home_building_id},
        {.key = 12, .type = ZPERS_U64, .u64 = resident->workplace_building_id},
        {.key = 13, .type = ZPERS_U64, .u64 = resident->household_id},
        {.key = 14, .type = ZPERS_F64, .f64 = resident->wealth},
        {.key = 15, .type = ZPERS_F64, .f64 = resident->reputation},
        {.key = 16, .type = ZPERS_U64, .u64 = handle}
    };
    fields[2].bytes.len = name_length(resident);
    memcpy(fields[2].bytes.data, resident->display_name, fields[2].bytes.len);
    for (size_t i = 0; i < RECORD_FIELDS; ++i)
        if (!put_field(record, fields[i]))
            return false;
    return true;
}

static size_t encode_resident(const zni_slot *slot, uint8_t *out, size_t capacity)
{
    zpers_record record = {0};
    if (capacity < record_size(&slot->resident) ||
        !make_record(&slot->resident, slot->handle, &record))
        return 0;
    size_t size = zpers_encode(&record, out + ZNI_RECORD_PREFIX,
                               capacity - ZNI_RECORD_PREFIX);
    if (!size || size > UINT16_MAX || size + ZNI_RECORD_PREFIX > capacity)
        return 0;
    pack(out, size, 2);
    return size + ZNI_RECORD_PREFIX;
}

static size_t next_active(const zni_registry *registry, uint64_t previous,
                          bool have_previous)
{
    size_t best = SIZE_MAX;
    for (size_t i = 0; i < registry->capacity; ++i) {
        if (!registry->slots[i].active)
            continue;
        uint64_t id = registry->slots[i].resident.resident_id;
        if ((!have_previous || id > previous) &&
            (best == SIZE_MAX || id < registry->slots[best].resident.resident_id))
            best = i;
    }
    return best;
}

zni_err zni_encode(const zni_registry *registry, uint8_t *out,
                   size_t out_capacity, size_t *out_size)
{
    size_t required;
    zni_err error = zni_snapshot_size(registry, &required);
    if (error != ZNI_OK)
        return error;
    if (!out || !out_size)
        return ZNI_INVALID_ARG;
    if (out_capacity < required)
        return ZNI_CAPACITY;
    memcpy(out, "ZNI1", 4);
    pack(out + VERSION, ZNI_SNAPSHOT_VERSION, 4);
    pack(out + COUNT, registry->count, 4);
    pack(out + SLOTS, registry->capacity, 4);
    pack(out + SEED, registry->world_seed, 8);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, out, BODY - 8) != ZCONTRACT_OK)
        return ZNI_CORRUPT;
    size_t position = BODY;
    for (size_t i = 0; i < registry->capacity; ++i) {
        pack(out + position, registry->slots[i].handle, 8);
        position += 8;
    }
    uint64_t previous = 0;
    bool have_previous = false;
    for (size_t n = 0; n < registry->count; ++n) {
        size_t slot = next_active(registry, previous, have_previous);
        if (slot == SIZE_MAX)
            return ZNI_CORRUPT;
        size_t written = encode_resident(&registry->slots[slot], out + position,
                                         required - position);
        if (!written)
            return ZNI_CORRUPT;
        position += written;
        previous = registry->slots[slot].resident.resident_id;
        have_previous = true;
    }
    if (position != required ||
        zcontract_digest_update(&digest, out + BODY, required - BODY) != ZCONTRACT_OK)
        return ZNI_CORRUPT;
    pack(out + CHECKSUM, zcontract_digest_finish(&digest), 8);
    *out_size = required;
    return ZNI_OK;
}

static zpers_type expected_type(uint32_t key)
{
    if (key == 3)
        return ZPERS_BYTES;
    if ((key >= 4 && key <= 8) || key == 14 || key == 15)
        return ZPERS_F64;
    return ZPERS_U64;
}

static bool schema_valid(const zpers_record *record)
{
    if (record->count != RECORD_FIELDS)
        return false;
    for (size_t i = 0; i < RECORD_FIELDS; ++i)
        if (record->fields[i].key != i + 1 ||
            record->fields[i].type != expected_type((uint32_t)i + 1))
            return false;
    return true;
}

static bool decode_resident(const zpers_record *record, zni_resident *resident,
                            zcontract_handle *handle)
{
    if (!schema_valid(record))
        return false;
    const zpers_field *f = record->fields;
    zni_resident next = {0};
    next.resident_id = f[0].u64;
    next.given_name_index = (uint32_t)(f[1].u64 & 255);
    next.family_name_index = (uint32_t)((f[1].u64 >> 8) & 255);
    next.age = (uint32_t)((f[1].u64 >> 16) & 255);
    next.occupation = (zni_occupation)((f[1].u64 >> 24) & 255);
    if (f[1].u64 >> 32 || !f[2].bytes.len || f[2].bytes.len >= ZNI_DISPLAY_NAME_CAP)
        return false;
    memcpy(next.display_name, f[2].bytes.data, f[2].bytes.len);
    next.traits.openness = f[3].f64;
    next.traits.conscientiousness = f[4].f64;
    next.traits.extraversion = f[5].f64;
    next.traits.agreeableness = f[6].f64;
    next.traits.caution = f[7].f64;
    next.appearance_seed = f[8].u64;
    next.voice_seed = f[9].u64;
    next.home_building_id = f[10].u64;
    next.workplace_building_id = f[11].u64;
    next.household_id = f[12].u64;
    next.wealth = f[13].f64;
    next.reputation = f[14].f64;
    *handle = f[15].u64;
    if (!zni_resident_valid(&next))
        return false;
    *resident = next;
    return true;
}

static zni_err decode_header(const zni_registry *registry, const uint8_t *bytes,
                             size_t size, size_t *payload)
{
    if (size < BODY || memcmp(bytes, "ZNI1", 4))
        return ZNI_CORRUPT;
    if (unpack(bytes + VERSION, 4) != ZNI_SNAPSHOT_VERSION)
        return ZNI_VERSION;
    if (unpack(bytes + SLOTS, 4) != registry->capacity ||
        unpack(bytes + COUNT, 4) > registry->capacity)
        return ZNI_CAPACITY;
    size_t fixed = BODY + registry->capacity * 8;
    if (size < fixed)
        return ZNI_CORRUPT;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, bytes, BODY - 8) != ZCONTRACT_OK ||
        zcontract_digest_update(&digest, bytes + BODY, size - BODY) != ZCONTRACT_OK ||
        zcontract_digest_finish(&digest) != unpack(bytes + CHECKSUM, 8))
        return ZNI_CORRUPT;
    *payload = fixed;
    return ZNI_OK;
}

static zni_err decode_metadata(zni_registry *scratch, const uint8_t *bytes)
{
    for (size_t i = 0; i < scratch->capacity; ++i) {
        uint64_t handle = unpack(bytes + BODY + i * 8, 8);
        if (!metadata_valid(handle, i))
            return ZNI_CORRUPT;
        scratch->slots[i].handle = handle;
    }
    return ZNI_OK;
}

static zni_err decode_records(zni_registry *scratch, const uint8_t *bytes,
                              size_t size, size_t position)
{
    size_t count = (size_t)unpack(bytes + COUNT, 4);
    uint64_t previous = 0;
    for (size_t n = 0; n < count; ++n) {
        if (size - position < ZNI_RECORD_PREFIX)
            return ZNI_CORRUPT;
        size_t record_bytes = (size_t)unpack(bytes + position, 2);
        position += ZNI_RECORD_PREFIX;
        if (record_bytes > size - position || record_bytes > ZPERS_PAYLOAD)
            return ZNI_CORRUPT;
        zpers_record record = {0};
        if (!zpers_decode(&record, bytes + position, record_bytes))
            return ZNI_CORRUPT;
        zni_resident resident;
        zcontract_handle handle;
        if (!decode_resident(&record, &resident, &handle))
            return ZNI_CORRUPT;
        if (n && resident.resident_id <= previous)
            return resident.resident_id == previous ? ZNI_DUPLICATE_ID : ZNI_CORRUPT;
        previous = resident.resident_id;
        struct zcontract_parts parts = zcontract_handle_unpack(handle);
        zni_err error = zni_restore_slot(scratch, parts.index, &resident, handle);
        if (error != ZNI_OK)
            return error;
        position += record_bytes;
    }
    return position == size ? ZNI_OK : ZNI_CORRUPT;
}

static bool overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t first = (uintptr_t)a, second = (uintptr_t)b;
    if (!a_size || !b_size)
        return false;
    if (a_size > UINTPTR_MAX - first || b_size > UINTPTR_MAX - second)
        return true;
    return first < second + b_size && second < first + a_size;
}

static bool decode_overlaps(const zni_registry *registry, const uint8_t *bytes,
                             size_t size, const zni_registry *scratch)
{
    size_t slots_size = registry->capacity * sizeof *registry->slots;
    size_t index_size = registry->index_capacity * sizeof *registry->index;
    return overlap(registry->slots, slots_size, scratch->slots, slots_size) ||
           overlap(registry->slots, slots_size, scratch->index, index_size) ||
           overlap(registry->index, index_size, scratch->slots, slots_size) ||
           overlap(registry->index, index_size, scratch->index, index_size) ||
           overlap(bytes, size, scratch->slots, slots_size) ||
           overlap(bytes, size, scratch->index, index_size);
}

zni_err zni_decode(zni_registry *registry, const uint8_t *bytes, size_t size,
                   zni_registry *scratch)
{
    if (!zni_shape(registry) || !zni_shape(scratch) || !bytes ||
        registry == scratch || registry->capacity != scratch->capacity ||
        registry->index_capacity != scratch->index_capacity)
        return ZNI_INVALID_ARG;
    if (decode_overlaps(registry, bytes, size, scratch))
        return ZNI_INVALID_ARG;
    size_t payload;
    zni_err error = decode_header(registry, bytes, size, &payload);
    if (error != ZNI_OK)
        return error;
    error = zni_registry_init(scratch, unpack(bytes + SEED, 8), scratch->slots,
                              scratch->capacity, scratch->index,
                              scratch->index_capacity);
    if (error != ZNI_OK || (error = decode_metadata(scratch, bytes)) != ZNI_OK ||
        (error = decode_records(scratch, bytes, size, payload)) != ZNI_OK)
        return error;
    error = zni_registry_init(registry, unpack(bytes + SEED, 8), registry->slots,
                              registry->capacity, registry->index,
                              registry->index_capacity);
    if (error != ZNI_OK)
        return error;
    memcpy(registry->slots, scratch->slots,
           registry->capacity * sizeof *registry->slots);
    memcpy(registry->index, scratch->index,
           registry->index_capacity * sizeof *registry->index);
    registry->count = scratch->count;
    return ZNI_OK;
}
