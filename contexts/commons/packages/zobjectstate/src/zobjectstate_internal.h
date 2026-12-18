/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOBJECTSTATE_INTERNAL_H
#define ZOBJECTSTATE_INTERNAL_H

#include "zobjectstate/zobjectstate.h"

/* Identity keys of a durable image sort above every property key. */
enum {
    ZOST_KEY_UID = 0xffffff01u,
    ZOST_KEY_HANDLE = 0xffffff02u,
    ZOST_KEY_KIND = 0xffffff03u,
    ZOST_KEY_REVISION = 0xffffff04u,
    ZOST_KEY_STORE = 0xffffff05u
};

struct zost_schema {
    uint32_t count;
    const zpers_field *defaults;
};

struct zost_entry {
    uint64_t object_uid;
    zcontract_handle handle;
    uint64_t revision;
    uint8_t kind;
};

/* zobjectstate.c */
const struct zobjectstate_object *zost_lookup(const struct zobjectstate_store *store,
                                              zcontract_handle handle);
uint32_t zost_take_slot(struct zobjectstate_store *store, uint32_t preferred, uint32_t generation,
                        uint8_t kind);
void zost_release(struct zobjectstate_object *object);

/* zobjectstate_props.c */
const struct zost_schema *zost_schema(uint8_t kind);
const zpers_field *zost_default(uint8_t kind, uint32_t key);
bool zost_validate(uint8_t kind, const zpers_record *record);
bool zost_field_equal(const zpers_field *a, const zpers_field *b);
uint16_t zost_full_mask(uint8_t kind);
size_t zost_record_bytes(const zpers_record *record);

/* zobjectstate_codec.c */
const struct zobjectstate_object *zost_next(const struct zobjectstate_store *store, uint64_t after,
                                            bool dirty_only);
void zost_put32(uint8_t *out, uint32_t value);
void zost_put64(uint8_t *out, uint64_t value);
uint32_t zost_get32(const uint8_t *in);
uint64_t zost_get64(const uint8_t *in);
uint64_t zost_checksum(const uint8_t *data, size_t length);

/* zobjectstate_checkpoint.c */
zobjectstate_err zost_image_tombstone(struct zobjectstate_object *object, uint32_t index,
                                     uint64_t store_revision, zobjectstate_write write, void *context);
#endif
