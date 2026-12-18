/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOBJECTSTATE_H
#define ZOBJECTSTATE_H

#include <stddef.h>
#include <stdint.h>

#include <zcontract/zcontract.h>
#include <zpersistence/zpersistence.h>

/* Record schema understood by this build. A blob written under an older
 * schema migrates forward through the steps registered for its kind. */
enum { ZOBJECTSTATE_SCHEMA_VERSION = 3u };

/* Every entry below reports one of the shared contract error codes. */
typedef enum zcontract_err zobjectstate_err;

/* Kinds double as the type tag of every handle, so a door handle cannot
 * address a container. */
enum zobjectstate_kind {
    ZOBJECTSTATE_DOOR = 1,
    ZOBJECTSTATE_CONTAINER = 2,
    ZOBJECTSTATE_SWITCH = 3,
    ZOBJECTSTATE_LIGHT = 4,
    ZOBJECTSTATE_FURNITURE = 5,
    ZOBJECTSTATE_VEHICLE = 6,
    ZOBJECTSTATE_KIND_COUNT = 7
};

/* Property keys. A kind owns its key space and the key fixes the type. */
enum zobjectstate_door_key {
    ZOBJECTSTATE_DOOR_OPEN_ANGLE = 1,  /* f64, radians */
    ZOBJECTSTATE_DOOR_LOCKED = 2,      /* u64, 0 or 1 */
    ZOBJECTSTATE_DOOR_LOCK_CODE = 3,   /* bytes, arrived in schema 2 */
    ZOBJECTSTATE_DOOR_WEAR = 4         /* u64, arrived in schema 3 */
};
enum zobjectstate_container_key {
    ZOBJECTSTATE_CONTAINER_ITEMS = 1,  /* u64 */
    ZOBJECTSTATE_CONTAINER_LID = 2     /* u64, 0 shut, 1 open */
};
enum zobjectstate_switch_key {
    ZOBJECTSTATE_SWITCH_ON = 1,        /* u64, 0 or 1 */
    ZOBJECTSTATE_SWITCH_VOLTAGE = 2    /* f64, volts */
};
enum zobjectstate_light_key {
    ZOBJECTSTATE_LIGHT_INTENSITY = 1   /* f64 */
};
enum zobjectstate_furniture_key {
    ZOBJECTSTATE_FURNITURE_SEATS = 1   /* u64 */
};
enum zobjectstate_vehicle_key {
    ZOBJECTSTATE_VEHICLE_ODOMETER = 1, /* u64 */
    ZOBJECTSTATE_VEHICLE_FUEL = 2,     /* f64 */
    ZOBJECTSTATE_VEHICLE_HEADING = 3,  /* i64, degrees east of north */
    ZOBJECTSTATE_VEHICLE_LOCKED = 4    /* u64, 0 or 1 */
};

/* Blob layout, little endian: a 24 byte header (magic, schema_version,
 * entry count, zero, store revision), entries in ascending object_uid
 * order, then the FNV-1a-64 checksum of every preceding byte. An entry
 * is object_uid, handle, revision, kind, payload length and the record. */
enum zobjectstate_magic {
    ZOBJECTSTATE_MAGIC_SNAPSHOT = 0x54534f5au, /* ZOST */
    ZOBJECTSTATE_MAGIC_DELTA = 0x44534f5au,    /* ZOSD */
    ZOBJECTSTATE_MAGIC_OBJECT = 0x4f534f5au    /* ZOSO */
};

enum {
    ZOBJECTSTATE_HEADER_BYTES = 24,
    ZOBJECTSTATE_ENTRY_BYTES = 32,
    ZOBJECTSTATE_CHECKSUM_BYTES = 8,
    /* Five keys of every durable image carry the identity of the object
     * and the store revision it was written under. */
    ZOBJECTSTATE_MAX_PROPS = ZPERS_FIELDS - 5
};

/* Caller-owned. Zero the array before init and treat the fields as private. */
struct zobjectstate_object {
    uint64_t object_uid;
    zcontract_handle handle;
    uint64_t revision;
    zpers_record props;
    zpers_slot image;
    uint16_t dirty_mask;   /* bit i: schema field i changed since the last flush */
    uint8_t kind;
    bool in_use;
    bool retired;          /* generation exhausted; the slot is never reused */
};

struct zobjectstate_store {
    struct zobjectstate_object *objects;
    size_t capacity;
    size_t count;
    uint64_t revision;     /* advances with every change; never decreases */
    zpers_migrator migrators[ZOBJECTSTATE_KIND_COUNT];
};

struct zobjectstate_info {
    uint64_t object_uid;
    uint64_t revision;
    uint16_t dirty_mask;
    uint8_t kind;
};

/* Persist one range of an object image before returning true. A false
 * return fails the flush and leaves the object dirty. */
typedef bool (*zobjectstate_write)(void *context, uint64_t object_uid, uint32_t slot_index,
                                   unsigned bank, size_t offset, const uint8_t *data,
                                   size_t length);

/* Bind the caller's zeroed slots, install the built-in migration steps and
 * check the linked contract provider. Nothing is allocated. */
zobjectstate_err zobjectstate_init(struct zobjectstate_store *store,
                                  struct zobjectstate_object *objects, size_t capacity);

/* Add an object holding the defaults of its kind. It starts dirty because
 * nothing of it is durable yet. A known uid is denied, a zero uid invalid. */
zobjectstate_err zobjectstate_register(struct zobjectstate_store *store, uint64_t object_uid,
                                      enum zobjectstate_kind kind, zcontract_handle *out_handle);
/* Release the slot and advance its generation so the handle goes stale. The
 * image becomes a tombstone; pass a writer to persist that tombstone. */
zobjectstate_err zobjectstate_remove(struct zobjectstate_store *store, zcontract_handle handle,
                                    zobjectstate_write write, void *context);
/* The live handle of a uid, or zero when the store does not hold it. */
zcontract_handle zobjectstate_find(const struct zobjectstate_store *store, uint64_t object_uid);
zobjectstate_err zobjectstate_info(const struct zobjectstate_store *store, zcontract_handle handle,
                                  struct zobjectstate_info *out);
size_t zobjectstate_count(const struct zobjectstate_store *store);

/* The key must belong to the kind of the handle and carry its type. A
 * value equal to the stored one changes nothing; otherwise the property
 * bit of dirty_mask is set and both revisions advance. */
zobjectstate_err zobjectstate_set(struct zobjectstate_store *store, zcontract_handle handle,
                                 zpers_field field);
zobjectstate_err zobjectstate_set_f64(struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, double value);
zobjectstate_err zobjectstate_set_u64(struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, uint64_t value);
zobjectstate_err zobjectstate_set_i64(struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, int64_t value);
zobjectstate_err zobjectstate_set_bytes(struct zobjectstate_store *store, zcontract_handle handle,
                                       uint32_t key, const uint8_t *data, size_t length);
zobjectstate_err zobjectstate_get(const struct zobjectstate_store *store, zcontract_handle handle,
                                 uint32_t key, zpers_field *out);
zobjectstate_err zobjectstate_get_f64(const struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, double *out);
zobjectstate_err zobjectstate_get_u64(const struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, uint64_t *out);
zobjectstate_err zobjectstate_get_i64(const struct zobjectstate_store *store, zcontract_handle handle,
                                           uint32_t key, int64_t *out);
/* Copies at most capacity bytes; a short buffer reports ZCONTRACT_CAPACITY. */
zobjectstate_err zobjectstate_get_bytes(const struct zobjectstate_store *store, zcontract_handle handle,
                                       uint32_t key, uint8_t *out, size_t capacity, size_t *out_length);

bool zobjectstate_is_dirty(const struct zobjectstate_store *store, zcontract_handle handle);
size_t zobjectstate_dirty_count(const struct zobjectstate_store *store);
/* Ascending uids of the dirty objects. Returns the dirty count and stores
 * at most capacity of them when out is not NULL. */
size_t zobjectstate_dirty_uids(const struct zobjectstate_store *store, uint64_t *out, size_t capacity);
zobjectstate_err zobjectstate_mark_clean(struct zobjectstate_store *store, zcontract_handle handle);

/* Exact encoded length of each blob. */
size_t zobjectstate_snapshot_bytes(const struct zobjectstate_store *store);
size_t zobjectstate_delta_bytes(const struct zobjectstate_store *store);
size_t zobjectstate_object_bytes(const struct zobjectstate_store *store, zcontract_handle handle);
/* A snapshot holds every object; a delta holds only the dirty ones. A
 * short buffer reports ZCONTRACT_CAPACITY and leaves out_length alone. */
zobjectstate_err zobjectstate_encode_snapshot(const struct zobjectstate_store *store, uint8_t *out,
                                             size_t capacity, size_t *out_length);
zobjectstate_err zobjectstate_encode_delta(const struct zobjectstate_store *store, uint8_t *out,
                                          size_t capacity, size_t *out_length);
zobjectstate_err zobjectstate_encode_object(const struct zobjectstate_store *store, zcontract_handle handle,
                                           uint8_t *out, size_t capacity, size_t *out_length);

/* Every decoder validates the whole blob before it touches the store: a
 * torn or tampered blob, a bad handle, an unknown kind, a schema with no
 * migration path or a store without room leaves the store exactly as it
 * was. Entries older than or equal to the live revision are skipped, so
 * applying a delta twice changes nothing the second time. */
zobjectstate_err zobjectstate_decode_snapshot(struct zobjectstate_store *store, const uint8_t *data,
                                             size_t length);
/* Remote state the local image lacks: installed objects become dirty. An
 * empty store adopts the revision of the blob; otherwise the store
 * revision advances by the number of changed objects. */
zobjectstate_err zobjectstate_apply_delta(struct zobjectstate_store *store, const uint8_t *data,
                                         size_t length);
/* One object at any known schema. out_handle addresses the object, which
 * exists already when the uid was known. */
zobjectstate_err zobjectstate_decode_object(struct zobjectstate_store *store, const uint8_t *data,
                                           size_t length, zcontract_handle *out_handle);

/* The registered v1 to v3 steps of a kind, or NULL for an unknown kind. */
const zpers_migrator *zobjectstate_migrator(const struct zobjectstate_store *store,
                                            enum zobjectstate_kind kind);

/* Commit the image of one object through the dual-bank slot; the object
 * is clean only when the commit succeeded. A NULL writer keeps the image
 * in memory. */
zobjectstate_err zobjectstate_flush(struct zobjectstate_store *store, zcontract_handle handle,
                                   zobjectstate_write write, void *context);
/* Flush every dirty object in ascending uid order, stopping at the first
 * failure. Objects committed before it stay clean; the rest stay dirty. */
zobjectstate_err zobjectstate_checkpoint(struct zobjectstate_store *store, zobjectstate_write write,
                                        void *context);
/* Rebuild an empty store from index-aligned durable images. A slot with
 * no intact bank or a tombstone stays empty; every image is validated
 * before any is installed. The store revision becomes the revision the
 * persisted state was written under. */
zobjectstate_err zobjectstate_recover(struct zobjectstate_store *store, const zpers_slot *images,
                                     size_t count);

#endif
