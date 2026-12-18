/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zobjectstate_internal.h"

/* The live object with the smallest uid above `after`, or NULL. Asking
 * for dirty objects only yields the delta order. */
const struct zobjectstate_object *zost_next(const struct zobjectstate_store *store, uint64_t after,
                                            bool dirty_only)
{
    const struct zobjectstate_object *best = NULL;
    for (size_t i = 0; store && i < store->capacity; i++) {
        const struct zobjectstate_object *object = &store->objects[i];
        bool candidate = object->in_use && object->object_uid > after
                         && (!dirty_only || object->dirty_mask != 0);
        if (candidate && (!best || object->object_uid < best->object_uid)) best = object;
    }
    return best;
}

void zost_put32(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) out[i] = (uint8_t)(value >> (8u * i));
}

void zost_put64(uint8_t *out, uint64_t value)
{
    zost_put32(out, (uint32_t)value);
    zost_put32(out + 4, (uint32_t)(value >> 32));
}

uint32_t zost_get32(const uint8_t *in)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; i++) value |= (uint32_t)in[i] << (8u * i);
    return value;
}

uint64_t zost_get64(const uint8_t *in)
{
    return (uint64_t)zost_get32(in) | ((uint64_t)zost_get32(in + 4) << 32);
}

uint64_t zost_checksum(const uint8_t *data, size_t length)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, data, length) != ZCONTRACT_OK) return 0;
    return zcontract_digest_finish(&digest);
}

struct zost_size {
    size_t bytes;
    uint32_t count;
};

static struct zost_size zost_measure(const struct zobjectstate_store *store, bool dirty_only)
{
    struct zost_size size = { ZOBJECTSTATE_HEADER_BYTES + ZOBJECTSTATE_CHECKSUM_BYTES, 0 };
    uint64_t last = 0;
    for (const struct zobjectstate_object *object = zost_next(store, 0, dirty_only); object;
         object = zost_next(store, last, dirty_only)) {
        size.bytes += ZOBJECTSTATE_ENTRY_BYTES + zost_record_bytes(&object->props);
        size.count++;
        last = object->object_uid;
    }
    return size;
}

/* Returns the entry length, or zero when the record encoder disagrees
 * with the measured length. */
static size_t zost_write_entry(const struct zobjectstate_object *object, uint8_t *out)
{
    zost_put64(out, object->object_uid);
    zost_put64(out + 8, object->handle);
    zost_put64(out + 16, object->revision);
    zost_put32(out + 24, object->kind);
    size_t payload = zpers_encode(&object->props, out + ZOBJECTSTATE_ENTRY_BYTES, ZPERS_PAYLOAD);
    if (payload != zost_record_bytes(&object->props)) return 0;
    zost_put32(out + 28, (uint32_t)payload);
    return ZOBJECTSTATE_ENTRY_BYTES + payload;
}

static void zost_write_header(uint8_t *out, uint32_t magic, uint32_t count, uint64_t revision, size_t body)
{
    zost_put32(out, magic);
    zost_put32(out + 4, ZOBJECTSTATE_SCHEMA_VERSION);
    zost_put32(out + 8, count);
    zost_put32(out + 12, 0);
    zost_put64(out + 16, revision);
    zost_put64(out + body, zost_checksum(out, body));
}

static zobjectstate_err zost_encode(const struct zobjectstate_store *store, uint32_t magic,
                                   bool dirty_only, uint8_t *out, size_t capacity, size_t *out_length)
{
    if (!store || !out_length) return ZCONTRACT_INVALID_ARG;
    struct zost_size size = zost_measure(store, dirty_only);
    if (!out || capacity < size.bytes) return ZCONTRACT_CAPACITY;
    size_t body = ZOBJECTSTATE_HEADER_BYTES;
    uint64_t last = 0;
    for (const struct zobjectstate_object *object = zost_next(store, 0, dirty_only); object;
         object = zost_next(store, last, dirty_only)) {
        size_t written = zost_write_entry(object, out + body);
        if (written == 0) return ZCONTRACT_CORRUPT;
        body += written;
        last = object->object_uid;
    }
    zost_write_header(out, magic, size.count, store->revision, body);
    *out_length = size.bytes;
    return ZCONTRACT_OK;
}

size_t zobjectstate_snapshot_bytes(const struct zobjectstate_store *store)
{
    return store ? zost_measure(store, false).bytes : 0;
}

size_t zobjectstate_delta_bytes(const struct zobjectstate_store *store)
{
    return store ? zost_measure(store, true).bytes : 0;
}

size_t zobjectstate_object_bytes(const struct zobjectstate_store *store, zcontract_handle handle)
{
    const struct zobjectstate_object *object = zost_lookup(store, handle);
    if (!object) return 0;
    return ZOBJECTSTATE_HEADER_BYTES + ZOBJECTSTATE_ENTRY_BYTES + zost_record_bytes(&object->props)
           + ZOBJECTSTATE_CHECKSUM_BYTES;
}

zobjectstate_err zobjectstate_encode_snapshot(const struct zobjectstate_store *store, uint8_t *out,
                                             size_t capacity, size_t *out_length)
{
    return zost_encode(store, ZOBJECTSTATE_MAGIC_SNAPSHOT, false, out, capacity, out_length);
}

zobjectstate_err zobjectstate_encode_delta(const struct zobjectstate_store *store, uint8_t *out,
                                          size_t capacity, size_t *out_length)
{
    return zost_encode(store, ZOBJECTSTATE_MAGIC_DELTA, true, out, capacity, out_length);
}

zobjectstate_err zobjectstate_encode_object(const struct zobjectstate_store *store,
                                           zcontract_handle handle, uint8_t *out, size_t capacity,
                                           size_t *out_length)
{
    if (!store || !out_length) return ZCONTRACT_INVALID_ARG;
    const struct zobjectstate_object *object = zost_lookup(store, handle);
    if (!object) return ZCONTRACT_STALE_HANDLE;
    size_t need = zobjectstate_object_bytes(store, handle);
    if (!out || capacity < need) return ZCONTRACT_CAPACITY;
    size_t body = ZOBJECTSTATE_HEADER_BYTES + zost_write_entry(object, out + ZOBJECTSTATE_HEADER_BYTES);
    if (body == ZOBJECTSTATE_HEADER_BYTES) return ZCONTRACT_CORRUPT;
    zost_write_header(out, ZOBJECTSTATE_MAGIC_OBJECT, 1, object->revision, body);
    *out_length = need;
    return ZCONTRACT_OK;
}
