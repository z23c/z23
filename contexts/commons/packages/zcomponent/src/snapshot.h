/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOMPONENT_SNAPSHOT_H
#define ZCOMPONENT_SNAPSHOT_H

#include "internal.h"

#include <string.h>

#define ZC_SNAPSHOT_HEADER 32u
#define ZC_SNAPSHOT_ENTRY 12u

static inline void zc_put32(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

static inline void zc_put64(uint8_t *out, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

static inline uint32_t zc_get32(const uint8_t *bytes)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)bytes[i] << (8 * i);
    return value;
}

static inline uint64_t zc_get64(const uint8_t *bytes)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static inline void zc_snapshot_header(uint8_t header[ZC_SNAPSHOT_HEADER],
                                      const struct zcomponent_schema *schema,
                                      uint32_t count)
{
    memcpy(header, "ZCP1", 4);
    zc_put32(header + 4, schema->type_id);
    zc_put32(header + 8, schema->schema_version);
    zc_put32(header + 12, (uint32_t)schema->elem_size);
    zc_put32(header + 16, (uint32_t)schema->elem_align);
    zc_put32(header + 20, count);
    zc_put64(header + 24, 0);
}

static inline void zc_digest_update(struct zcontract_digest *digest,
                                    const void *bytes, size_t size)
{
    (void)zcontract_digest_update(digest, bytes, size);
}

static inline bool zc_snapshot_slot(const struct zcomponent_store *store,
                                    const struct zcomponent_type *type,
                                    uint32_t type_id, uint32_t entity_index)
{
    const struct zcomponent_slot *slot = &store->slots[entity_index];
    if (!slot->live || !(store->masks[entity_index] & (UINT64_C(1) << type_id)))
        return false;
    uint32_t dense = type->sparse[entity_index];
    return dense < type->count &&
           type->dense[dense] == store->entities[slot->dense_index];
}

#endif
