/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zobjectstate_internal.h"
#include <string.h>

static bool zost_kind_known(uint32_t kind)
{
    return kind >= ZOBJECTSTATE_DOOR && kind < ZOBJECTSTATE_KIND_COUNT;
}

static bool zost_step_keep(zpers_record *record)
{
    (void)record;
    return true;
}

/* Schema 2 gave doors a lock code and schema 3 a wear counter; the other
 * kinds kept their fields, so their steps only keep the record. */
static bool zost_step_lock_code(zpers_record *record)
{
    return zpers_put(record, *zost_default(ZOBJECTSTATE_DOOR, ZOBJECTSTATE_DOOR_LOCK_CODE));
}

static bool zost_step_wear(zpers_record *record)
{
    return zpers_put(record, *zost_default(ZOBJECTSTATE_DOOR, ZOBJECTSTATE_DOOR_WEAR));
}

/* The migrator walks its steps in registration order, so the chain is
 * registered from the oldest version upward. */
static void zost_register_chain(zpers_migrator *pipeline, zpers_upgrade first, zpers_upgrade second)
{
    zpers_step steps[2] = {
        { .from_ver = 1, .to_ver = 2, .apply = first },
        { .from_ver = 2, .to_ver = 3, .apply = second },
    };
    (void)zpers_register(pipeline, steps[0]);
    (void)zpers_register(pipeline, steps[1]);
}

static void zost_install_migrators(struct zobjectstate_store *store)
{
    for (uint32_t kind = ZOBJECTSTATE_DOOR; kind < ZOBJECTSTATE_KIND_COUNT; kind++) {
        bool door = kind == ZOBJECTSTATE_DOOR;
        zost_register_chain(&store->migrators[kind], door ? zost_step_lock_code : zost_step_keep,
                            door ? zost_step_wear : zost_step_keep);
    }
}

zobjectstate_err zobjectstate_init(struct zobjectstate_store *store,
                                  struct zobjectstate_object *objects, size_t capacity)
{
    if (!store || !objects || capacity == 0 || capacity > UINT32_MAX) return ZCONTRACT_INVALID_ARG;
    if (!zcontract_abi_compatible(ZCONTRACT_ABI_MAJOR, ZCONTRACT_ABI_MINOR)) return ZCONTRACT_UNSUPPORTED;
    memset(objects, 0, capacity * sizeof *objects);
    memset(store, 0, sizeof *store);
    store->objects = objects;
    store->capacity = capacity;
    zost_install_migrators(store);
    return ZCONTRACT_OK;
}

const struct zobjectstate_object *zost_lookup(const struct zobjectstate_store *store,
                                              zcontract_handle handle)
{
    if (!store || !zcontract_handle_is_valid(handle)) return NULL;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.index >= store->capacity) return NULL;
    const struct zobjectstate_object *object = &store->objects[parts.index];
    return object->in_use && object->handle == handle ? object : NULL;
}

/* Claim an unused slot, preferring `preferred`, and adopt the larger of the
 * slot's live generation and the offered one. Returns capacity when full. */
uint32_t zost_take_slot(struct zobjectstate_store *store, uint32_t preferred, uint32_t generation,
                        uint8_t kind)
{
    uint32_t capacity = (uint32_t)store->capacity, pick = capacity;
    for (uint32_t i = 0; i < capacity && pick == capacity; i++) {
        const struct zobjectstate_object *object = &store->objects[i];
        if (!object->in_use && !object->retired) pick = i;
    }
    if (preferred < capacity) {
        const struct zobjectstate_object *object = &store->objects[preferred];
        if (!object->in_use && !object->retired) pick = preferred;
    }
    if (pick == capacity) return pick;
    struct zobjectstate_object *object = &store->objects[pick];
    uint32_t live = zcontract_handle_unpack(object->handle).generation;
    if (generation > live) live = generation;
    if (live == 0) live = 1;
    object->handle = zcontract_handle_pack(pick, live, kind);
    object->kind = kind;
    object->in_use = true;
    object->retired = false;
    object->object_uid = 0;
    object->revision = 0;
    object->dirty_mask = 0;
    memset(&object->props, 0, sizeof object->props);
    /* Keep the bank sequence so the next commit supersedes the tombstone. */
    return pick;
}

void zost_release(struct zobjectstate_object *object)
{
    object->retired = zcontract_handle_advance(&object->handle) != ZCONTRACT_OK;
    object->in_use = false;
    object->object_uid = 0;
    object->revision = 0;
    object->dirty_mask = 0;
    memset(&object->props, 0, sizeof object->props);
}

zcontract_handle zobjectstate_find(const struct zobjectstate_store *store, uint64_t object_uid)
{
    if (!store || object_uid == 0) return 0;
    for (size_t i = 0; i < store->capacity; i++) {
        const struct zobjectstate_object *object = &store->objects[i];
        if (object->in_use && object->object_uid == object_uid) return object->handle;
    }
    return 0;
}

zobjectstate_err zobjectstate_register(struct zobjectstate_store *store, uint64_t object_uid,
                                      enum zobjectstate_kind kind, zcontract_handle *out_handle)
{
    if (!store || !out_handle) return ZCONTRACT_INVALID_ARG;
    if (object_uid == 0) return ZCONTRACT_INVALID_ARG;
    if (!zost_kind_known(kind)) return ZCONTRACT_UNSUPPORTED;
    if (zobjectstate_find(store, object_uid)) return ZCONTRACT_DENIED;
    uint32_t index = zost_take_slot(store, (uint32_t)store->capacity, 0, (uint8_t)kind);
    if (index == store->capacity) return ZCONTRACT_CAPACITY;
    struct zobjectstate_object *object = &store->objects[index];
    const struct zost_schema *schema = zost_schema((uint8_t)kind);
    for (uint32_t i = 0; i < schema->count; i++) (void)zpers_put(&object->props, schema->defaults[i]);
    object->object_uid = object_uid;
    object->dirty_mask = zost_full_mask((uint8_t)kind);
    store->count++;
    store->revision++;
    *out_handle = object->handle;
    return ZCONTRACT_OK;
}

zobjectstate_err zobjectstate_remove(struct zobjectstate_store *store, zcontract_handle handle,
                                    zobjectstate_write write, void *context)
{
    if (!store) return ZCONTRACT_INVALID_ARG;
    const struct zobjectstate_object *found = zost_lookup(store, handle);
    if (!found) return ZCONTRACT_STALE_HANDLE;
    struct zobjectstate_object *object = (struct zobjectstate_object *)found;
    uint64_t revision = store->revision + 1;
    zobjectstate_err err = zost_image_tombstone(object, zcontract_handle_unpack(handle).index, revision,
                                                write, context);
    if (err != ZCONTRACT_OK) return err;
    zost_release(object);
    store->count--;
    store->revision = revision;
    return ZCONTRACT_OK;
}

zobjectstate_err zobjectstate_info(const struct zobjectstate_store *store, zcontract_handle handle,
                                  struct zobjectstate_info *out)
{
    if (!store || !out) return ZCONTRACT_INVALID_ARG;
    const struct zobjectstate_object *object = zost_lookup(store, handle);
    if (!object) return ZCONTRACT_STALE_HANDLE;
    out->object_uid = object->object_uid;
    out->revision = object->revision;
    out->dirty_mask = object->dirty_mask;
    out->kind = object->kind;
    return ZCONTRACT_OK;
}

size_t zobjectstate_count(const struct zobjectstate_store *store)
{
    return store ? store->count : 0;
}

const zpers_migrator *zobjectstate_migrator(const struct zobjectstate_store *store,
                                            enum zobjectstate_kind kind)
{
    if (!store || !zost_kind_known(kind)) return NULL;
    return &store->migrators[kind];
}
