/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zobjectstate_internal.h"
#include <string.h>

struct zost_blob {
    uint32_t schema;
    uint32_t count;
    uint64_t revision;
    const uint8_t *entries;
    size_t entries_bytes;
};

/* Checksum first, then the fixed header. A schema newer than this build
 * is unsupported rather than corrupt: the bytes may be sound. */
static zobjectstate_err zost_parse(const uint8_t *data, size_t length, uint32_t magic,
                                  struct zost_blob *blob)
{
    if (!data) return ZCONTRACT_INVALID_ARG;
    if (length < ZOBJECTSTATE_HEADER_BYTES + ZOBJECTSTATE_CHECKSUM_BYTES) return ZCONTRACT_CORRUPT;
    size_t body = length - ZOBJECTSTATE_CHECKSUM_BYTES;
    if (zost_get32(data) != magic) return ZCONTRACT_CORRUPT;
    if (zost_get64(data + body) != zost_checksum(data, body)) return ZCONTRACT_CORRUPT;
    uint32_t schema = zost_get32(data + 4), count = zost_get32(data + 8);
    size_t entries_bytes = body - ZOBJECTSTATE_HEADER_BYTES;
    if (zost_get32(data + 12) != 0 || count > entries_bytes / ZOBJECTSTATE_ENTRY_BYTES) {
        return ZCONTRACT_CORRUPT;
    }
    if (schema == 0 || schema > ZOBJECTSTATE_SCHEMA_VERSION) return ZCONTRACT_UNSUPPORTED;
    blob->schema = schema;
    blob->count = count;
    blob->revision = zost_get64(data + 16);
    blob->entries = data + ZOBJECTSTATE_HEADER_BYTES;
    blob->entries_bytes = entries_bytes;
    return ZCONTRACT_OK;
}

/* Decode the record of one entry, migrate it to the current schema and
 * hold it against the table of its kind. */
static zobjectstate_err zost_entry_load(const struct zobjectstate_store *store, const uint8_t *entry,
                                       uint32_t payload, uint32_t schema, struct zost_entry *meta,
                                       zpers_record *record)
{
    uint32_t kind = zost_get32(entry + 24);
    meta->object_uid = zost_get64(entry);
    meta->handle = zost_get64(entry + 8);
    meta->revision = zost_get64(entry + 16);
    meta->kind = (uint8_t)kind;
    if (kind != meta->kind || !zost_schema(meta->kind)) return ZCONTRACT_UNSUPPORTED;
    if (!zcontract_handle_is_valid(meta->handle)
        || zcontract_handle_unpack(meta->handle).type_tag != meta->kind) {
        return ZCONTRACT_CORRUPT;
    }
    memset(record, 0, sizeof *record);
    if (!zpers_decode(record, entry + ZOBJECTSTATE_ENTRY_BYTES, payload)) return ZCONTRACT_CORRUPT;
    if (!zpers_migrate(&store->migrators[meta->kind], record, schema, ZOBJECTSTATE_SCHEMA_VERSION)) {
        return ZCONTRACT_UNSUPPORTED;
    }
    return zost_validate(meta->kind, record) ? ZCONTRACT_OK : ZCONTRACT_CORRUPT;
}

static size_t zost_available_slots(const struct zobjectstate_store *store)
{
    size_t available = 0;
    for (size_t i = 0; i < store->capacity; i++) {
        const struct zobjectstate_object *object = &store->objects[i];
        if (!object->in_use && !object->retired) available++;
    }
    return available;
}

/* Walk every entry without touching the store: structure, ascending
 * uids, the declared count, kinds of known uids and room for new ones. */
static zobjectstate_err zost_scan(const struct zobjectstate_store *store, const struct zost_blob *blob,
                                 uint32_t expect_count)
{
    const uint8_t *entry = blob->entries, *end = blob->entries + blob->entries_bytes;
    uint64_t last = 0;
    size_t fresh = 0;
    if (expect_count != 0 && expect_count != blob->count) return ZCONTRACT_CORRUPT;
    zpers_record record;
    for (uint32_t i = 0; i < blob->count; i++) {
        size_t room = (size_t)(end - entry);
        if (room < ZOBJECTSTATE_ENTRY_BYTES) return ZCONTRACT_CORRUPT;
        uint32_t payload = zost_get32(entry + 28);
        if (payload > ZPERS_PAYLOAD || ZOBJECTSTATE_ENTRY_BYTES + payload > room) {
            return ZCONTRACT_CORRUPT;
        }
        struct zost_entry meta;
        zobjectstate_err err = zost_entry_load(store, entry, payload, blob->schema, &meta, &record);
        if (err != ZCONTRACT_OK) return err;
        if (meta.object_uid <= last) return ZCONTRACT_CORRUPT;
        zcontract_handle known = zobjectstate_find(store, meta.object_uid);
        bool same_kind = !known
                         || zost_lookup(store, known)->kind == meta.kind;
        if (!same_kind) return ZCONTRACT_CORRUPT;
        fresh += known ? 0 : 1;
        last = meta.object_uid;
        entry += ZOBJECTSTATE_ENTRY_BYTES + payload;
    }
    if (entry != end) return ZCONTRACT_CORRUPT;
    if (fresh > zost_available_slots(store)) return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

/* Install one scanned entry. A live object takes the record only when the
 * entry is newer, which makes a repeated delta a no-op. */
static bool zost_install(struct zobjectstate_store *store, const struct zost_entry *meta,
                         const zpers_record *record, bool dirty)
{
    zcontract_handle known = zobjectstate_find(store, meta->object_uid);
    struct zobjectstate_object *object;
    if (known) {
        object = &store->objects[zcontract_handle_unpack(known).index];
        if (object->revision >= meta->revision) return false;
    } else {
        struct zcontract_parts parts = zcontract_handle_unpack(meta->handle);
        uint32_t index = zost_take_slot(store, parts.index, parts.generation, meta->kind);
        /* Unreachable after the scan; never write past the slot array. */
        if (index == store->capacity) return false;
        object = &store->objects[index];
        object->object_uid = meta->object_uid;
        store->count++;
    }
    object->revision = meta->revision;
    object->props = *record;
    object->dirty_mask = dirty ? zost_full_mask(object->kind) : 0;
    return true;
}

static size_t zost_apply(struct zobjectstate_store *store, const struct zost_blob *blob, bool dirty)
{
    const uint8_t *entry = blob->entries, *end = blob->entries + blob->entries_bytes;
    size_t changed = 0;
    zpers_record record;
    while (entry < end) {
        uint32_t payload = zost_get32(entry + 28);
        struct zost_entry meta;
        if (zost_entry_load(store, entry, payload, blob->schema, &meta, &record) == ZCONTRACT_OK) {
            changed += zost_install(store, &meta, &record, dirty) ? 1 : 0;
        }
        entry += ZOBJECTSTATE_ENTRY_BYTES + payload;
    }
    return changed;
}

static zobjectstate_err zost_decode(struct zobjectstate_store *store, const uint8_t *data, size_t length,
                                   uint32_t magic, bool dirty, uint32_t expect_count)
{
    if (!store) return ZCONTRACT_INVALID_ARG;
    struct zost_blob blob;
    zobjectstate_err err = zost_parse(data, length, magic, &blob);
    if (err != ZCONTRACT_OK) return err;
    err = zost_scan(store, &blob, expect_count);
    if (err != ZCONTRACT_OK) return err;
    bool empty = store->count == 0;
    size_t changed = zost_apply(store, &blob, dirty);
    if (store->revision < blob.revision) store->revision = blob.revision;
    if (!empty) store->revision += changed;
    return ZCONTRACT_OK;
}

zobjectstate_err zobjectstate_decode_snapshot(struct zobjectstate_store *store, const uint8_t *data,
                                             size_t length)
{
    return zost_decode(store, data, length, ZOBJECTSTATE_MAGIC_SNAPSHOT, false, 0);
}

zobjectstate_err zobjectstate_apply_delta(struct zobjectstate_store *store, const uint8_t *data,
                                         size_t length)
{
    return zost_decode(store, data, length, ZOBJECTSTATE_MAGIC_DELTA, true, 0);
}

zobjectstate_err zobjectstate_decode_object(struct zobjectstate_store *store, const uint8_t *data,
                                           size_t length, zcontract_handle *out_handle)
{
    if (!out_handle) return ZCONTRACT_INVALID_ARG;
    zobjectstate_err err = zost_decode(store, data, length, ZOBJECTSTATE_MAGIC_OBJECT, true, 1);
    if (err != ZCONTRACT_OK) return err;
    *out_handle = zobjectstate_find(store, zost_get64(data + ZOBJECTSTATE_HEADER_BYTES));
    return *out_handle ? ZCONTRACT_OK : ZCONTRACT_CORRUPT;
}
