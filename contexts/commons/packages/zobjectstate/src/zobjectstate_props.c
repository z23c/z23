/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zobjectstate_internal.h"
#include <string.h>

/* Defaults of every kind at the current schema, in key order. */
static const zpers_field k_door[] = {
    { .key = ZOBJECTSTATE_DOOR_OPEN_ANGLE, .type = ZPERS_F64, .f64 = 0.0 },
    { .key = ZOBJECTSTATE_DOOR_LOCKED, .type = ZPERS_U64, .u64 = 0 },
    { .key = ZOBJECTSTATE_DOOR_LOCK_CODE, .type = ZPERS_BYTES,
      .bytes = { .len = 4, .data = { '0', '0', '0', '0' } } },
    { .key = ZOBJECTSTATE_DOOR_WEAR, .type = ZPERS_U64, .u64 = 0 },
};
static const zpers_field k_container[] = {
    { .key = ZOBJECTSTATE_CONTAINER_ITEMS, .type = ZPERS_U64, .u64 = 0 },
    { .key = ZOBJECTSTATE_CONTAINER_LID, .type = ZPERS_U64, .u64 = 0 },
};
static const zpers_field k_switch[] = {
    { .key = ZOBJECTSTATE_SWITCH_ON, .type = ZPERS_U64, .u64 = 0 },
    { .key = ZOBJECTSTATE_SWITCH_VOLTAGE, .type = ZPERS_F64, .f64 = 0.0 },
};
static const zpers_field k_light[] = {
    { .key = ZOBJECTSTATE_LIGHT_INTENSITY, .type = ZPERS_F64, .f64 = 0.0 },
};
static const zpers_field k_furniture[] = {
    { .key = ZOBJECTSTATE_FURNITURE_SEATS, .type = ZPERS_U64, .u64 = 1 },
};
static const zpers_field k_vehicle[] = {
    { .key = ZOBJECTSTATE_VEHICLE_ODOMETER, .type = ZPERS_U64, .u64 = 0 },
    { .key = ZOBJECTSTATE_VEHICLE_FUEL, .type = ZPERS_F64, .f64 = 0.0 },
    { .key = ZOBJECTSTATE_VEHICLE_HEADING, .type = ZPERS_I64, .i64 = 0 },
    { .key = ZOBJECTSTATE_VEHICLE_LOCKED, .type = ZPERS_U64, .u64 = 0 },
};

static const struct zost_schema k_schemas[ZOBJECTSTATE_KIND_COUNT] = {
    [ZOBJECTSTATE_DOOR] = { 4, k_door },
    [ZOBJECTSTATE_CONTAINER] = { 2, k_container },
    [ZOBJECTSTATE_SWITCH] = { 2, k_switch },
    [ZOBJECTSTATE_LIGHT] = { 1, k_light },
    [ZOBJECTSTATE_FURNITURE] = { 1, k_furniture },
    [ZOBJECTSTATE_VEHICLE] = { 4, k_vehicle },
};

/* The five identity keys of a durable image share the record with the props. */
static_assert(ZOST_KEY_STORE - ZOST_KEY_UID + 1 == 5 && ZPERS_FIELDS - ZOBJECTSTATE_MAX_PROPS == 5,
              "reserve five record fields for the durable identity");

const struct zost_schema *zost_schema(uint8_t kind)
{
    return kind > 0 && kind < ZOBJECTSTATE_KIND_COUNT ? &k_schemas[kind] : NULL;
}

const zpers_field *zost_default(uint8_t kind, uint32_t key)
{
    const struct zost_schema *schema = zost_schema(kind);
    for (uint32_t i = 0; schema && i < schema->count; i++) {
        if (schema->defaults[i].key == key) return &schema->defaults[i];
    }
    return NULL;
}

/* A record is valid for a kind when it holds exactly the keys of the
 * table, in order, each with the type the key fixes. */
bool zost_validate(uint8_t kind, const zpers_record *record)
{
    const struct zost_schema *schema = zost_schema(kind);
    if (!schema || record->count != schema->count) return false;
    for (uint32_t i = 0; i < schema->count; i++) {
        const zpers_field *field = &record->fields[i];
        if (field->key != schema->defaults[i].key || field->type != schema->defaults[i].type) return false;
    }
    return true;
}

bool zost_field_equal(const zpers_field *a, const zpers_field *b)
{
    if (a->type != b->type) return false;
    if (a->type != ZPERS_BYTES) return a->u64 == b->u64;
    return a->bytes.len == b->bytes.len && memcmp(a->bytes.data, b->bytes.data, a->bytes.len) == 0;
}

uint16_t zost_full_mask(uint8_t kind)
{
    return (uint16_t)((1u << zost_schema(kind)->count) - 1u);
}

/* Encoded length of a record: the count byte, then key, type, length and
 * value per field, with eight value bytes for every numeric type. */
size_t zost_record_bytes(const zpers_record *record)
{
    size_t bytes = 1;
    for (size_t i = 0; i < record->count; i++) {
        const zpers_field *field = &record->fields[i];
        bytes += 6 + (field->type == ZPERS_BYTES ? field->bytes.len : 8);
    }
    return bytes;
}

static int32_t zost_position(uint8_t kind, uint32_t key)
{
    const struct zost_schema *schema = zost_schema(kind);
    for (uint32_t i = 0; schema && i < schema->count; i++) {
        if (schema->defaults[i].key == key) return (int32_t)i;
    }
    return -1;
}

zobjectstate_err zobjectstate_set(struct zobjectstate_store *store, zcontract_handle handle,
                                 zpers_field field)
{
    if (!store) return ZCONTRACT_INVALID_ARG;
    const struct zobjectstate_object *found = zost_lookup(store, handle);
    if (!found) return ZCONTRACT_STALE_HANDLE;
    struct zobjectstate_object *object = (struct zobjectstate_object *)found;
    int32_t position = zost_position(object->kind, field.key);
    if (position < 0) return ZCONTRACT_UNSUPPORTED;
    const zpers_field *slot = &object->props.fields[position];
    if (slot->type != field.type) return ZCONTRACT_INVALID_ARG;
    if (zost_field_equal(slot, &field)) return ZCONTRACT_OK;
    if (!zpers_put(&object->props, field)) return ZCONTRACT_INVALID_ARG;
    object->dirty_mask = (uint16_t)(object->dirty_mask | (1u << position));
    object->revision++;
    store->revision++;
    return ZCONTRACT_OK;
}

zobjectstate_err zobjectstate_set_f64(struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, double value)
{
    zpers_field field = { .key = key, .type = ZPERS_F64, .f64 = value };
    return zobjectstate_set(store, handle, field);
}

zobjectstate_err zobjectstate_set_u64(struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, uint64_t value)
{
    zpers_field field = { .key = key, .type = ZPERS_U64, .u64 = value };
    return zobjectstate_set(store, handle, field);
}

zobjectstate_err zobjectstate_set_i64(struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, int64_t value)
{
    zpers_field field = { .key = key, .type = ZPERS_I64, .i64 = value };
    return zobjectstate_set(store, handle, field);
}

zobjectstate_err zobjectstate_set_bytes(struct zobjectstate_store *store, zcontract_handle handle,
                                       uint32_t key, const uint8_t *data, size_t length)
{
    if (length > ZPERS_BYTES_MAX || (!data && length != 0)) return ZCONTRACT_INVALID_ARG;
    zpers_field field = { .key = key, .type = ZPERS_BYTES };
    field.bytes.len = length;
    if (length != 0) memcpy(field.bytes.data, data, length);
    return zobjectstate_set(store, handle, field);
}

zobjectstate_err zobjectstate_get(const struct zobjectstate_store *store, zcontract_handle handle,
                                 uint32_t key, zpers_field *out)
{
    if (!store || !out) return ZCONTRACT_INVALID_ARG;
    const struct zobjectstate_object *object = zost_lookup(store, handle);
    if (!object) return ZCONTRACT_STALE_HANDLE;
    int32_t position = zost_position(object->kind, key);
    if (position < 0) return ZCONTRACT_UNSUPPORTED;
    *out = object->props.fields[position];
    return ZCONTRACT_OK;
}

static zobjectstate_err zost_get_typed(const struct zobjectstate_store *store, zcontract_handle handle,
                                      uint32_t key, zpers_type type, zpers_field *out)
{
    zobjectstate_err err = zobjectstate_get(store, handle, key, out);
    if (err != ZCONTRACT_OK) return err;
    return out->type == type ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

zobjectstate_err zobjectstate_get_f64(const struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, double *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    zpers_field field;
    zobjectstate_err err = zost_get_typed(store, handle, key, ZPERS_F64, &field);
    if (err == ZCONTRACT_OK) *out = field.f64;
    return err;
}

zobjectstate_err zobjectstate_get_u64(const struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, uint64_t *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    zpers_field field;
    zobjectstate_err err = zost_get_typed(store, handle, key, ZPERS_U64, &field);
    if (err == ZCONTRACT_OK) *out = field.u64;
    return err;
}

zobjectstate_err zobjectstate_get_i64(const struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, int64_t *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    zpers_field field;
    zobjectstate_err err = zost_get_typed(store, handle, key, ZPERS_I64, &field);
    if (err == ZCONTRACT_OK) *out = field.i64;
    return err;
}

zobjectstate_err zobjectstate_get_bytes(const struct zobjectstate_store *store, zcontract_handle handle,
                                       uint32_t key, uint8_t *out, size_t capacity, size_t *out_length)
{
    if (!out_length || (!out && capacity != 0)) return ZCONTRACT_INVALID_ARG;
    zpers_field field;
    zobjectstate_err err = zost_get_typed(store, handle, key, ZPERS_BYTES, &field);
    if (err != ZCONTRACT_OK) return err;
    if (field.bytes.len > capacity) return ZCONTRACT_CAPACITY;
    if (field.bytes.len != 0) memcpy(out, field.bytes.data, field.bytes.len);
    *out_length = field.bytes.len;
    return ZCONTRACT_OK;
}

bool zobjectstate_is_dirty(const struct zobjectstate_store *store, zcontract_handle handle)
{
    const struct zobjectstate_object *object = zost_lookup(store, handle);
    return object && object->dirty_mask != 0;
}

size_t zobjectstate_dirty_count(const struct zobjectstate_store *store)
{
    size_t count = 0;
    for (size_t i = 0; store && i < store->capacity; i++) {
        const struct zobjectstate_object *object = &store->objects[i];
        if (object->in_use && object->dirty_mask != 0) count++;
    }
    return count;
}

size_t zobjectstate_dirty_uids(const struct zobjectstate_store *store, uint64_t *out, size_t capacity)
{
    size_t count = 0;
    uint64_t last = 0;
    for (const struct zobjectstate_object *object = zost_next(store, 0, true); object;
         object = zost_next(store, last, true)) {
        if (out && count < capacity) out[count] = object->object_uid;
        last = object->object_uid;
        count++;
    }
    return count;
}

zobjectstate_err zobjectstate_mark_clean(struct zobjectstate_store *store, zcontract_handle handle)
{
    if (!store) return ZCONTRACT_INVALID_ARG;
    const struct zobjectstate_object *found = zost_lookup(store, handle);
    if (!found) return ZCONTRACT_STALE_HANDLE;
    ((struct zobjectstate_object *)found)->dirty_mask = 0;
    return ZCONTRACT_OK;
}
