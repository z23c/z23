/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

#include <string.h>

enum { SAVE_VERSION = 1, SAVE_HEADER = 4, SAVE_HASH = 8, RECORD_LENGTH = 2 };

static void write_le(uint8_t *dest, uint64_t value, size_t width)
{
    for (size_t i = 0; i < width; ++i)
        dest[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t read_le(const uint8_t *source, size_t width)
{
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i)
        value |= (uint64_t)source[i] << (8 * i);
    return value;
}

static uint64_t save_hash(const uint8_t *data, size_t length)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < length; ++i)
        hash = (hash ^ data[i]) * UINT64_C(1099511628211);
    return hash;
}

static size_t encode_record(uint8_t *out, size_t capacity,
                            const uint8_t *data, size_t length)
{
    if (capacity < RECORD_LENGTH || length > ZPERS_FIELDS * ZPERS_BYTES_MAX)
        return 0;
    zpers_record record = {0};
    while (length) {
        size_t chunk = length < ZPERS_BYTES_MAX ? length : ZPERS_BYTES_MAX;
        zpers_field *field = &record.fields[record.count++];
        field->key = (uint32_t)record.count;
        field->type = ZPERS_BYTES;
        field->bytes.len = chunk;
        memcpy(field->bytes.data, data, chunk);
        data += chunk;
        length -= chunk;
    }
    size_t encoded = zpers_encode(&record, out + RECORD_LENGTH, capacity - RECORD_LENGTH);
    if (!encoded)
        return 0;
    write_le(out, encoded, RECORD_LENGTH);
    return RECORD_LENGTH + encoded;
}

static bool copy_chunks(const zpers_record *record, uint8_t *out,
                        size_t capacity, size_t *length)
{
    *length = 0;
    for (size_t i = 0; i < record->count; ++i) {
        const zpers_field *field = &record->fields[i];
        if (field->type != ZPERS_BYTES || field->key != i + 1)
            return false;
        size_t chunk = field->bytes.len;
        if (!chunk || chunk > capacity - *length)
            return false;
        if (i + 1 < record->count && chunk != ZPERS_BYTES_MAX)
            return false;
        memcpy(out + *length, field->bytes.data, chunk);
        *length += chunk;
    }
    return true;
}

static size_t decode_record(uint8_t *out, size_t capacity, size_t *length,
                            const uint8_t *data, size_t available)
{
    if (available < RECORD_LENGTH)
        return 0;
    size_t encoded = (size_t)read_le(data, RECORD_LENGTH);
    zpers_record record;
    if (encoded > available - RECORD_LENGTH ||
        !zpers_decode(&record, data + RECORD_LENGTH, encoded) ||
        !copy_chunks(&record, out, capacity, length))
        return 0;
    return RECORD_LENGTH + encoded;
}

/* The world record and each resident record carry little-endian scalars. */
typedef struct {
    uint8_t *bytes;
    size_t length, pos;
    bool reading, failed;
} save_cursor; // hardening-ok: bounded scalar codec keeps the capsule on its pinned dependencies

static uint64_t transfer(save_cursor *cursor, uint64_t value, size_t width)
{
    if (width > cursor->length - cursor->pos) {
        cursor->failed = true;
        return 0;
    }
    uint8_t *bytes = cursor->bytes + cursor->pos;
    cursor->pos += width;
    if (cursor->reading)
        return read_le(bytes, width);
    write_le(bytes, value, width);
    return value;
}

#define SCALAR(name, type, unsigned_type)                                      \
    static void name(save_cursor *cursor, type *field)                         \
    {                                                                         \
        unsigned_type bits = (unsigned_type)transfer(cursor,                    \
            (unsigned_type)*field, sizeof(unsigned_type));                     \
        memcpy(field, &bits, sizeof bits);                                     \
    }

SCALAR(u8, uint8_t, uint8_t)
SCALAR(u16, uint16_t, uint16_t)
SCALAR(i16, int16_t, uint16_t)
SCALAR(u32, uint32_t, uint32_t)
SCALAR(u64, uint64_t, uint64_t)
SCALAR(i64, int64_t, uint64_t)

#undef SCALAR

static void profile_header(save_cursor *cursor, zls_profile *profile)
{
    u32(cursor, &profile->id);
    u32(cursor, &profile->home);
    u32(cursor, &profile->workplace);
    profile->occupation = (zls_occupation)transfer(cursor, profile->occupation, 1);
    u8(cursor, &profile->schedule_count);
    u16(cursor, &profile->energy);
    u16(cursor, &profile->hunger);
    u16(cursor, &profile->social);
    i64(cursor, &profile->wallet);
    i64(cursor, &profile->hourly_wage);
}

static bool transfer_bag(save_cursor *cursor, zinv_bag *bag)
{
    bag->capacity = (size_t)transfer(cursor, bag->capacity, 1);
    if (bag->capacity > ZINV_SLOT_LIMIT)
        return false;
    for (size_t i = 0; i < bag->capacity; ++i) {
        zinv_slot *slot = &bag->slots[i];
        u32(cursor, &slot->item_id);
        u32(cursor, &slot->qty);
        u32(cursor, &slot->max_stack);
    }
    return !cursor->failed;
}

static bool transfer_profile(save_cursor *cursor, zls_profile *profile)
{
    profile_header(cursor, profile);
    if (profile->schedule_count > ZLS_SCHEDULE_CAP)
        return false;
    for (size_t i = 0; i < profile->schedule_count; ++i) {
        zls_block *block = &profile->schedule[i];
        u16(cursor, &block->end);
        u32(cursor, &block->location);
        block->activity = (zls_activity)transfer(cursor, block->activity, 1);
    }
    return transfer_bag(cursor, &profile->bag);
}

static void resident_header(save_cursor *cursor, zls_resident *resident)
{
    u32(cursor, &resident->location);
    resident->activity = (zls_activity)transfer(cursor, resident->activity, 1);
    u8(cursor, &resident->work_minutes);
    u64(cursor, &resident->purchased_day);
    u64(cursor, &resident->dialogue_flags);
    u8(cursor, &resident->relation_count);
    u8(cursor, &resident->memory_count);
    u8(cursor, &resident->memory_head);
}

static bool transfer_resident(save_cursor *cursor, zls_resident *resident)
{
    if (!transfer_profile(cursor, &resident->profile))
        return false;
    resident_header(cursor, resident);
    if (resident->relation_count > ZLS_RELATION_CAP ||
        resident->memory_count > ZLS_MEMORY_CAP || resident->memory_head >= ZLS_MEMORY_CAP)
        return false;
    for (size_t i = 0; i < resident->relation_count; ++i) {
        u32(cursor, &resident->relations[i].other);
        i16(cursor, &resident->relations[i].affinity);
    }
    for (size_t i = 0; i < resident->memory_count; ++i) {
        size_t index = (resident->memory_head + i) % ZLS_MEMORY_CAP;
        zls_memory *memory = &resident->memories[index];
        u64(cursor, &memory->minute);
        u32(cursor, &memory->other);
        u32(cursor, &memory->detail);
        memory->kind = (zls_memory_kind)transfer(cursor, memory->kind, 1);
        u8(cursor, &memory->importance);
    }
    return !cursor->failed;
}

static bool transfer_world(save_cursor *cursor, zls_world *world)
{
    u64(cursor, &world->minute);
    i64(cursor, &world->treasury);
    u32(cursor, &world->store.keeper);
    u32(cursor, &world->store.item);
    i64(cursor, &world->store.price);
    u8(cursor, &world->count);
    return world->count <= ZLS_RESIDENT_CAP && transfer_bag(cursor, &world->store.stock);
}

enum { CHUNK_CAP = ZPERS_FIELDS * ZPERS_BYTES_MAX };

static_assert(34 + ZINV_SLOT_LIMIT * 12 <= CHUNK_CAP);
static_assert(37 + ZLS_SCHEDULE_CAP * 7 + ZINV_SLOT_LIMIT * 12 + 25 +
              ZLS_RELATION_CAP * 6 + ZLS_MEMORY_CAP * 18 <= CHUNK_CAP);
static_assert(SAVE_HEADER + SAVE_HASH + (1 + ZLS_RESIDENT_CAP) *
              (RECORD_LENGTH + ZPERS_PAYLOAD) <= ZLS_SAVE_CAP);

static size_t save_records(zls_world *world, uint8_t *out, size_t capacity)
{
    uint8_t bytes[CHUNK_CAP];
    save_cursor cursor = { .bytes = bytes, .length = sizeof bytes };
    if (!transfer_world(&cursor, world))
        return 0;
    size_t used = encode_record(out, capacity, bytes, cursor.pos);
    if (!used)
        return 0;
    for (size_t i = 0; i < world->count; ++i) {
        cursor.pos = 0;
        if (!transfer_resident(&cursor, &world->residents[i]))
            return 0;
        size_t encoded = encode_record(out + used, capacity - used, bytes, cursor.pos);
        if (!encoded)
            return 0;
        used += encoded;
    }
    return used;
}

static size_t save_image(const zls_world *world, uint8_t image[ZLS_SAVE_CAP])
{
    if (!zls_world_valid(world, true))
        return 0;
    const uint8_t magic[SAVE_HEADER] = { 'Z', 'L', 'S', SAVE_VERSION };
    memcpy(image, magic, sizeof magic);
    zls_world copy = *world;
    size_t length = save_records(&copy, image + SAVE_HEADER,
                                 ZLS_SAVE_CAP - SAVE_HEADER - SAVE_HASH);
    if (!length)
        return 0;
    length += SAVE_HEADER;
    write_le(image + length, save_hash(image, length), SAVE_HASH);
    return length + SAVE_HASH;
}

size_t zls_save(const zls_world *world, uint8_t *out, size_t capacity)
{
    if (!out)
        return 0;
    uint8_t image[ZLS_SAVE_CAP];
    size_t length = save_image(world, image);
    if (!length || length > capacity)
        return 0;
    memcpy(out, image, length);
    return length;
}

static bool load_records(zls_world *world, const uint8_t *data, size_t length)
{
    uint8_t bytes[CHUNK_CAP];
    save_cursor cursor = { .bytes = bytes, .reading = true };
    size_t used = decode_record(bytes, sizeof bytes, &cursor.length, data, length);
    if (!used || !transfer_world(&cursor, world) || cursor.pos != cursor.length)
        return false;
    for (size_t i = 0; i < world->count; ++i) {
        cursor.pos = 0;
        size_t decoded = decode_record(bytes, sizeof bytes, &cursor.length,
                                       data + used, length - used);
        if (!decoded || !transfer_resident(&cursor, &world->residents[i]) ||
            cursor.pos != cursor.length)
            return false;
        used += decoded;
    }
    return used == length;
}

bool zls_load(zls_world *world, const uint8_t *data, size_t length)
{
    const uint8_t magic[SAVE_HEADER] = { 'Z', 'L', 'S', SAVE_VERSION };
    if (!world || !data || length < SAVE_HEADER + SAVE_HASH || length > ZLS_SAVE_CAP)
        return false;
    length -= SAVE_HASH;
    if (memcmp(data, magic, sizeof magic) ||
        read_le(data + length, SAVE_HASH) != save_hash(data, length))
        return false;
    zls_world next = {0};
    if (!load_records(&next, data + SAVE_HEADER, length - SAVE_HEADER) ||
        !zls_world_valid(&next, true))
        return false;
    *world = next;
    return true;
}

static bool checkpoint_fields(const zpers_snapshot *snapshot, unsigned *bank, size_t *length)
{
    if (snapshot->schema_version != SAVE_VERSION || snapshot->record.count != 2)
        return false;
    const zpers_field *fields = snapshot->record.fields;
    if (fields[0].key != 1 || fields[0].type != ZPERS_U64 || fields[0].u64 >= 2 ||
        fields[1].key != 2 || fields[1].type != ZPERS_U64 || fields[1].u64 > ZLS_SAVE_CAP)
        return false;
    *bank = (unsigned)fields[0].u64;
    *length = (size_t)fields[1].u64;
    return *length >= SAVE_HEADER + SAVE_HASH;
}

typedef struct {
    zpers_write write;
    void *context;
} checkpoint_writer;

static bool write_head(void *context, unsigned bank, size_t offset,
                       const uint8_t *data, size_t length)
{
    checkpoint_writer *writer = context;
    return writer->write(writer->context, bank + 2, offset, data, length);
}

bool zls_checkpoint(zls_journal *journal, const zls_world *world,
                    zpers_write write, void *context)
{
    if (!journal)
        return false;
    unsigned active = 1;
    size_t previous_length;
    zpers_snapshot snapshot;
    if (zpers_load(&journal->head, &snapshot) &&
        (!checkpoint_fields(&snapshot, &active, &previous_length) ||
         snapshot.generation == UINT64_MAX))
        return false;
    unsigned target = 1 - active;
    uint8_t image[ZLS_SAVE_CAP];
    size_t length = save_image(world, image);
    if (!length)
        return false;
    zpers_record record = {
        .count = 2,
        .fields = {
            { .key = 1, .type = ZPERS_U64, .u64 = target },
            { .key = 2, .type = ZPERS_U64, .u64 = length }
        }
    };
    if (write && !write(context, target, 0, image, length))
        return false;
    zpers_slot head = journal->head;
    checkpoint_writer writer = { write, context };
    if (!zpers_commit(&head, SAVE_VERSION, &record, write ? write_head : NULL, &writer))
        return false;
    memcpy(journal->image[target], image, length);
    journal->head = head;
    return true;
}

bool zls_restore(zls_world *world, const zls_journal *journal)
{
    if (!journal)
        return false;
    zpers_snapshot snapshot;
    unsigned bank;
    size_t length;
    return zpers_load(&journal->head, &snapshot) &&
           checkpoint_fields(&snapshot, &bank, &length) &&
           zls_load(world, journal->image[bank], length);
}
