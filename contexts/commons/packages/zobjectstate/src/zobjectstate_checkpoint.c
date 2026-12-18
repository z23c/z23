/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zobjectstate_internal.h"
#include <string.h>

/* Adapts the store writer to the slot backend by naming the object. */
struct zost_writer {
    zobjectstate_write write;
    void *context;
    uint64_t object_uid;
    uint32_t slot_index;
};

static bool zost_write_adapter(void *context, unsigned bank, size_t offset, const uint8_t *data,
                               size_t length)
{
    struct zost_writer *writer = context;
    return writer->write(writer->context, writer->object_uid, writer->slot_index, bank, offset, data,
                         length);
}

static zobjectstate_err zost_commit(struct zobjectstate_object *object, uint32_t index, uint32_t version,
                                   const zpers_record *record, zobjectstate_write write, void *context)
{
    struct zost_writer writer = { write, context, object->object_uid, index };
    bool ok = write ? zpers_commit(&object->image, version, record, zost_write_adapter, &writer)
                    : zpers_commit(&object->image, version, record, NULL, NULL);
    return ok ? ZCONTRACT_OK : ZCONTRACT_DEVICE_LOST;
}

static zobjectstate_err zost_put_identity(zpers_record *record, uint32_t key, uint64_t value)
{
    zpers_field field = { .key = key, .type = ZPERS_U64, .u64 = value };
    return zpers_put(record, field) ? ZCONTRACT_OK : ZCONTRACT_CORRUPT;
}

/* The image carries the identity and the store revision above the
 * property keys, so a durable slot re-creates its object without any
 * side table and recovery yields the revision of the persisted state. */
static zobjectstate_err zost_image_record(const struct zobjectstate_object *object, uint64_t store_revision,
                                         zpers_record *record)
{
    static const uint32_t keys[5] = { ZOST_KEY_UID, ZOST_KEY_HANDLE, ZOST_KEY_KIND, ZOST_KEY_REVISION,
                                      ZOST_KEY_STORE };
    uint64_t values[5] = { object->object_uid, object->handle, object->kind, object->revision,
                           store_revision };
    *record = object->props;
    for (uint32_t i = 0; i < 5; i++) {
        zobjectstate_err err = zost_put_identity(record, keys[i], values[i]);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

/* The advanced handle preserves the generation for the next occupant.
 * Advance clears the handle to zero when the slot must retire. */
zobjectstate_err zost_image_tombstone(struct zobjectstate_object *object, uint32_t index,
                                     uint64_t store_revision, zobjectstate_write write, void *context)
{
    zpers_record record = { 0 };
    zcontract_handle next = object->handle;
    (void)zcontract_handle_advance(&next);
    zobjectstate_err err = zost_put_identity(&record, ZOST_KEY_HANDLE, next);
    if (err != ZCONTRACT_OK) return err;
    err = zost_put_identity(&record, ZOST_KEY_STORE, store_revision);
    if (err != ZCONTRACT_OK) return err;
    return zost_commit(object, index, ZOBJECTSTATE_SCHEMA_VERSION, &record, write, context);
}

static zobjectstate_err zost_flush_object(struct zobjectstate_object *object, uint32_t index,
                                         uint64_t store_revision, zobjectstate_write write, void *context)
{
    if (object->dirty_mask == 0) return ZCONTRACT_OK;
    zpers_record record;
    zobjectstate_err err = zost_image_record(object, store_revision, &record);
    if (err != ZCONTRACT_OK) return err;
    err = zost_commit(object, index, ZOBJECTSTATE_SCHEMA_VERSION, &record, write, context);
    if (err == ZCONTRACT_OK) object->dirty_mask = 0;
    return err;
}

zobjectstate_err zobjectstate_flush(struct zobjectstate_store *store, zcontract_handle handle,
                                   zobjectstate_write write, void *context)
{
    if (!store) return ZCONTRACT_INVALID_ARG;
    const struct zobjectstate_object *found = zost_lookup(store, handle);
    if (!found) return ZCONTRACT_STALE_HANDLE;
    return zost_flush_object((struct zobjectstate_object *)found, zcontract_handle_unpack(handle).index,
                             store->revision, write, context);
}

zobjectstate_err zobjectstate_checkpoint(struct zobjectstate_store *store, zobjectstate_write write,
                                        void *context)
{
    if (!store) return ZCONTRACT_INVALID_ARG;
    uint64_t last = 0;
    for (const struct zobjectstate_object *object = zost_next(store, 0, true); object;
         object = zost_next(store, last, true)) {
        zobjectstate_err err = zost_flush_object((struct zobjectstate_object *)object,
                                                 zcontract_handle_unpack(object->handle).index,
                                                 store->revision, write, context);
        if (err != ZCONTRACT_OK) return err;
        last = object->object_uid;
    }
    return ZCONTRACT_OK;
}

/* Split a durable record into its identity and its property fields. The
 * returned mask has one bit per identity key that was present. */
static uint32_t zost_image_split(const zpers_record *record, struct zost_entry *meta,
                                 uint64_t *store_revision, zpers_record *props)
{
    uint32_t seen = 0;
    size_t count = 0;
    *store_revision = 0;
    for (size_t i = 0; i < record->count; i++) {
        const zpers_field *field = &record->fields[i];
        if (field->key < ZOST_KEY_UID || field->key > ZOST_KEY_STORE) {
            props->fields[count++] = *field;
            continue;
        }
        if (field->type != ZPERS_U64) return 0;
        uint32_t slot = field->key - ZOST_KEY_UID;
        seen |= 1u << slot;
        uint64_t value = field->u64;
        if (slot == 0) meta->object_uid = value;
        if (slot == 1) meta->handle = value;
        if (slot == 2) {
            if (value > UINT8_MAX) return 0;
            meta->kind = (uint8_t)value;
        }
        if (slot == 3) meta->revision = value;
        if (slot == 4) *store_revision = value;
    }
    props->count = count;
    return seen;
}

static bool zost_image_handle_ok(const struct zost_entry *meta, size_t index)
{
    struct zcontract_parts parts = zcontract_handle_unpack(meta->handle);
    return zcontract_handle_is_valid(meta->handle) && parts.index == index && parts.type_tag == meta->kind;
}

enum {
    ZOST_IMAGE_UID = 1u << (ZOST_KEY_UID - ZOST_KEY_UID),
    ZOST_IMAGE_HANDLE = 1u << (ZOST_KEY_HANDLE - ZOST_KEY_UID),
    ZOST_IMAGE_STORE = 1u << (ZOST_KEY_STORE - ZOST_KEY_UID),
    ZOST_IMAGE_ALL = (ZOST_IMAGE_STORE << 1) - 1u
};

static zobjectstate_err zost_tombstone_check(const struct zost_entry *meta, uint32_t seen,
                                            size_t index, const zpers_record *props)
{
    if (props->count != 0) return ZCONTRACT_CORRUPT;
    if (seen == ZOST_IMAGE_STORE) return ZCONTRACT_OK; /* Legacy tombstone. */
    if (seen != (ZOST_IMAGE_STORE | ZOST_IMAGE_HANDLE)) return ZCONTRACT_CORRUPT;
    if (meta->handle == 0) return ZCONTRACT_OK;
    struct zcontract_parts parts = zcontract_handle_unpack(meta->handle);
    return parts.generation > 1 && parts.index == index && zost_schema(parts.type_tag)
           ? ZCONTRACT_OK : ZCONTRACT_CORRUPT;
}

/* A tombstone has no uid but can carry a handle and the store revision. */
static zobjectstate_err zost_image_check(const struct zobjectstate_store *store, const zpers_slot *image,
                                        size_t index, struct zost_entry *meta, uint64_t *store_revision,
                                        zpers_record *props)
{
    zpers_snapshot snapshot = { 0 };
    meta->object_uid = 0;
    *store_revision = 0;
    if (!zpers_load(image, &snapshot) || snapshot.record.count == 0) return ZCONTRACT_OK;
    uint32_t seen = zost_image_split(&snapshot.record, meta, store_revision, props);
    if (seen == 0) return ZCONTRACT_CORRUPT;
    if (snapshot.schema_version > ZOBJECTSTATE_SCHEMA_VERSION) return ZCONTRACT_UNSUPPORTED;
    if ((seen & ZOST_IMAGE_UID) == 0) return zost_tombstone_check(meta, seen, index, props);
    if (seen != ZOST_IMAGE_ALL || meta->object_uid == 0 || !zost_image_handle_ok(meta, index)) {
        return ZCONTRACT_CORRUPT;
    }
    if (!zost_schema(meta->kind)) return ZCONTRACT_UNSUPPORTED;
    if (!zpers_migrate(&store->migrators[meta->kind], props, snapshot.schema_version,
                       ZOBJECTSTATE_SCHEMA_VERSION)) {
        return ZCONTRACT_UNSUPPORTED;
    }
    return zost_validate(meta->kind, props) ? ZCONTRACT_OK : ZCONTRACT_CORRUPT;
}

/* Earlier images have already passed validation. Reload their uids
 * without touching the destination slots or allocating a side table. */
static bool zost_uid_seen(const zpers_slot *images, size_t count, uint64_t uid)
{
    if (uid == 0) return false;
    for (size_t i = 0; i < count; i++) {
        zpers_snapshot snapshot;
        if (!zpers_load(&images[i], &snapshot)) continue;
        const zpers_field *field = zpers_get(&snapshot.record, ZOST_KEY_UID);
        if (field && field->u64 == uid) return true;
    }
    return false;
}

static void zost_tombstone_install(struct zobjectstate_object *object, const zpers_slot *image,
                                   zcontract_handle handle)
{
    zpers_snapshot snapshot;
    if (!zpers_load(image, &snapshot) || snapshot.record.count == 0) return;
    if (zpers_get(&snapshot.record, ZOST_KEY_HANDLE)) {
        object->handle = handle;
        object->retired = handle == 0;
    }
    if (&object->image != image) memcpy(&object->image, image, sizeof object->image);
}

static void zost_image_install(struct zobjectstate_store *store, const zpers_slot *image, size_t index,
                               const struct zost_entry *meta, const zpers_record *props)
{
    struct zobjectstate_object *object = &store->objects[index];
    object->handle = meta->handle;
    object->object_uid = meta->object_uid;
    object->revision = meta->revision;
    object->kind = meta->kind;
    object->props = *props;
    object->dirty_mask = 0;
    object->in_use = true;
    object->retired = false;
    if (&object->image != image) memcpy(&object->image, image, sizeof object->image);
    store->count++;
}

zobjectstate_err zobjectstate_recover(struct zobjectstate_store *store, const zpers_slot *images,
                                      size_t count)
{
    if (!store || (!images && count != 0)) return ZCONTRACT_INVALID_ARG;
    if (store->count != 0) return ZCONTRACT_DENIED;
    if (count > store->capacity) return ZCONTRACT_CAPACITY;
    for (size_t i = 0; i < count; i++) {
        struct zost_entry meta = { 0, 0, 0, 0 };
        zpers_record props = { 0 };
        uint64_t store_revision = 0;
        zobjectstate_err err = zost_image_check(store, &images[i], i, &meta, &store_revision, &props);
        if (err != ZCONTRACT_OK) return err;
        if (zost_uid_seen(images, i, meta.object_uid)) return ZCONTRACT_CORRUPT;
    }
    /* Every image passed, so the second pass only installs. */
    for (size_t i = 0; i < count; i++) {
        struct zost_entry meta = { 0, 0, 0, 0 };
        zpers_record props = { 0 };
        uint64_t store_revision = 0;
        bool live = zost_image_check(store, &images[i], i, &meta, &store_revision, &props) == ZCONTRACT_OK
                    && meta.object_uid != 0;
        if (live) zost_image_install(store, &images[i], i, &meta, &props);
        else zost_tombstone_install(&store->objects[i], &images[i], meta.handle);
        if (store->revision < store_revision) store->revision = store_revision;
    }
    return ZCONTRACT_OK;
}
