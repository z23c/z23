/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "snapshot.h"

static enum zcontract_err encode_one(const struct zcomponent_type *type,
                                     uint32_t entity_index,
                                     uint8_t encoded[ZPERS_PAYLOAD],
                                     size_t *encoded_bytes)
{
    const struct zcomponent_schema *schema = &type->schema;
    uint32_t dense = type->sparse[entity_index];
    const void *element = zc_const_element(type, dense);
    if (schema->validate && !schema->validate(schema->context, element))
        return ZCONTRACT_CORRUPT;
    zpers_record record = {0};
    if (!schema->serialize(schema->context, element, &record))
        return ZCONTRACT_CORRUPT;
    *encoded_bytes = zpers_encode(&record, encoded, ZPERS_PAYLOAD);
    return *encoded_bytes ? ZCONTRACT_OK : ZCONTRACT_CORRUPT;
}

static zcomponent_entity slot_entity(const struct zcomponent_store *store,
                                     uint32_t entity_index)
{
    return store->entities[store->slots[entity_index].dense_index];
}

static enum zcontract_err encode_pass(const struct zcomponent_store *store,
                                      const struct zcomponent_type *type,
                                      uint32_t type_id, uint8_t *out,
                                      struct zcontract_digest *digest,
                                      size_t *total)
{
    uint8_t encoded[ZPERS_PAYLOAD];
    *total = ZC_SNAPSHOT_HEADER;
    for (uint32_t slot = 0; slot < store->capacity; ++slot) {
        if (!zc_snapshot_slot(store, type, type_id, slot))
            continue;
        size_t encoded_bytes;
        enum zcontract_err error = encode_one(type, slot, encoded, &encoded_bytes);
        if (error != ZCONTRACT_OK)
            return error;
        uint8_t prefix[ZC_SNAPSHOT_ENTRY];
        zc_put64(prefix, (uint64_t)slot_entity(store, slot));
        zc_put32(prefix + 8, (uint32_t)encoded_bytes);
        if (encoded_bytes > SIZE_MAX - ZC_SNAPSHOT_ENTRY ||
            *total > SIZE_MAX - ZC_SNAPSHOT_ENTRY - encoded_bytes)
            return ZCONTRACT_OVERFLOW;
        if (digest) {
            zc_digest_update(digest, prefix, sizeof prefix);
            zc_digest_update(digest, encoded, encoded_bytes);
        }
        if (out) {
            memcpy(out + *total, prefix, sizeof prefix);
            memcpy(out + *total + sizeof prefix, encoded, encoded_bytes);
        }
        *total += sizeof prefix + encoded_bytes;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zcomponent_snapshot_encode(const struct zcomponent_store *store,
                                              uint32_t type_id, uint8_t *out,
                                              size_t capacity, size_t *written_out)
{
    if (written_out)
        *written_out = 0;
    if (!zc_valid_store(store) || !out || !written_out)
        return ZCONTRACT_INVALID_ARG;
    if (type_id >= ZCOMPONENT_MAX_TYPES)
        return ZCONTRACT_OUT_OF_RANGE;
    const struct zcomponent_type *type = &store->types[type_id];
    if (!type->registered)
        return ZCONTRACT_NOT_FOUND;
    if (!type->schema.serialize)
        return ZCONTRACT_UNSUPPORTED;

    uint8_t header[ZC_SNAPSHOT_HEADER] = {0};
    zc_snapshot_header(header, &type->schema, type->count);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zc_digest_update(&digest, header, 24);
    size_t total;
    enum zcontract_err error = encode_pass(store, type, type_id, NULL,
                                           &digest, &total);
    if (error != ZCONTRACT_OK)
        return error;
    if (total > capacity)
        return ZCONTRACT_CAPACITY;

    zc_put64(header + 24, zcontract_digest_finish(&digest));
    memcpy(out, header, sizeof header);
    size_t second_total;
    error = encode_pass(store, type, type_id, out, NULL, &second_total);
    if (error != ZCONTRACT_OK || second_total != total)
        return ZCONTRACT_CORRUPT;
    *written_out = total;
    return ZCONTRACT_OK;
}
