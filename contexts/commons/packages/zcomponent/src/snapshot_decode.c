/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "snapshot.h"

struct decode_header {
    struct zcomponent_type *type;
    uint32_t source_version;
    uint32_t count;
};

static bool checksum_matches(const uint8_t *bytes, size_t size)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zc_digest_update(&digest, bytes, 24);
    zc_digest_update(&digest, bytes + ZC_SNAPSHOT_HEADER,
                     size - ZC_SNAPSHOT_HEADER);
    return zcontract_digest_finish(&digest) == zc_get64(bytes + 24);
}

static enum zcontract_err decode_header(struct zcomponent_store *store,
                                        const uint8_t *bytes, size_t size,
                                        struct decode_header *header)
{
    if (size < ZC_SNAPSHOT_HEADER || memcmp(bytes, "ZCP1", 4))
        return ZCONTRACT_CORRUPT;
    uint32_t type_id = zc_get32(bytes + 4);
    if (type_id >= ZCOMPONENT_MAX_TYPES)
        return ZCONTRACT_OUT_OF_RANGE;
    struct zcomponent_type *type = &store->types[type_id];
    if (!type->registered)
        return ZCONTRACT_NOT_FOUND;
    const struct zcomponent_schema *schema = &type->schema;
    if (!schema->deserialize)
        return ZCONTRACT_UNSUPPORTED;
    if (zc_get32(bytes + 12) != schema->elem_size ||
        zc_get32(bytes + 16) != schema->elem_align)
        return ZCONTRACT_OUT_OF_RANGE;

    header->source_version = zc_get32(bytes + 8);
    header->count = zc_get32(bytes + 20);
    header->type = type;
    if (!header->source_version || header->source_version > schema->schema_version)
        return ZCONTRACT_UNSUPPORTED;
    if (header->source_version < schema->schema_version && !schema->migrator)
        return ZCONTRACT_UNSUPPORTED;
    if (header->count > store->count)
        return ZCONTRACT_CORRUPT;
    return ZCONTRACT_OK;
}

size_t zcomponent_snapshot_scratch_bytes(uint32_t count, size_t elem_size,
                                         size_t elem_align)
{
    size_t elements = zcomponent_elements_bytes(count, elem_size, elem_align);
    if (!elements || count > (SIZE_MAX - elements) / sizeof(uint32_t))
        return 0;
    return elements + (size_t)count * sizeof(uint32_t);
}

static enum zcontract_err check_scratch(const struct decode_header *header,
                                        const void *scratch, size_t scratch_bytes)
{
    const struct zcomponent_schema *schema = &header->type->schema;
    if ((uintptr_t)scratch % schema->elem_align)
        return ZCONTRACT_INVALID_ARG;
    size_t needed = zcomponent_snapshot_scratch_bytes(
        header->count, schema->elem_size, schema->elem_align);
    if (header->count && !needed)
        return ZCONTRACT_OVERFLOW;
    if (scratch_bytes < needed)
        return ZCONTRACT_CAPACITY;

    return ZCONTRACT_OK;
}

static enum zcontract_err stage_one(struct zcomponent_store *store,
                                    const struct decode_header *header,
                                    const uint8_t *bytes, size_t size,
                                    size_t *position, unsigned char *staged,
                                    uint32_t *previous, bool *is_new)
{
    if (*position > size || size - *position < ZC_SNAPSHOT_ENTRY)
        return ZCONTRACT_CORRUPT;
    zcomponent_entity entity = (zcomponent_entity)zc_get64(bytes + *position);
    size_t record_bytes = zc_get32(bytes + *position + 8);
    *position += ZC_SNAPSHOT_ENTRY;
    uint32_t entity_index;
    if (!zc_entity_index(store, entity, &entity_index))
        return ZCONTRACT_STALE_HANDLE;
    if (*previous != ZCOMPONENT_NONE && entity_index <= *previous)
        return ZCONTRACT_CORRUPT;
    *previous = entity_index;
    if (record_bytes > ZPERS_PAYLOAD || record_bytes > size - *position)
        return ZCONTRACT_CORRUPT;

    zpers_record record = {0};
    if (!zpers_decode(&record, bytes + *position, record_bytes))
        return ZCONTRACT_CORRUPT;
    const struct zcomponent_schema *schema = &header->type->schema;
    if (header->source_version < schema->schema_version &&
        !zpers_migrate(schema->migrator, &record, header->source_version,
                       schema->schema_version))
        return ZCONTRACT_UNSUPPORTED;
    memset(staged, 0, header->type->stride);
    if (!schema->deserialize(schema->context, &record, staged))
        return ZCONTRACT_CORRUPT;
    if (schema->validate && !schema->validate(schema->context, staged))
        return ZCONTRACT_CORRUPT;
    *position += record_bytes;
    *is_new = !(store->masks[entity_index] &
                (UINT64_C(1) << schema->type_id));
    return ZCONTRACT_OK;
}

static enum zcontract_err stage_all(struct zcomponent_store *store,
                                    const struct decode_header *header,
                                    const uint8_t *bytes, size_t size,
                                    unsigned char *staged, unsigned char *indices)
{
    const struct zcomponent_type *type = header->type;
    if (type->count > store->capacity)
        return ZCONTRACT_CORRUPT;
    size_t position = ZC_SNAPSHOT_HEADER;
    uint32_t previous = ZCOMPONENT_NONE;
    uint32_t new_components = 0;
    for (uint32_t i = 0; i < header->count; ++i) {
        bool is_new;
        enum zcontract_err error = stage_one(
            store, header, bytes, size, &position,
            staged + (size_t)i * type->stride, &previous, &is_new);
        if (error != ZCONTRACT_OK)
            return error;
        if (is_new && ++new_components > store->capacity - type->count)
            return ZCONTRACT_CAPACITY;
        if (!is_new && !zc_snapshot_slot(store, type, type->schema.type_id, previous))
            return ZCONTRACT_CORRUPT;
        memcpy(indices + (size_t)i * sizeof previous, &previous, sizeof previous);
    }
    if (position != size)
        return ZCONTRACT_CORRUPT;
    if (header->count > UINT64_MAX - store->epoch)
        return ZCONTRACT_OVERFLOW;
    return ZCONTRACT_OK;
}

static void commit_one(struct zcomponent_store *store, struct zcomponent_type *type,
                       uint32_t entity_index, const unsigned char *staged)
{
    uint32_t type_id = type->schema.type_id;
    uint64_t bit = UINT64_C(1) << type_id;
    if (store->masks[entity_index] & bit) {
        uint32_t dense = type->sparse[entity_index];
        unsigned char *destination = zc_element(type, dense);
        if (!memcmp(destination, staged, type->schema.elem_size))
            return;
        ++store->epoch;
        memcpy(destination, staged, type->schema.elem_size);
        type->dirty_epochs[dense] = store->epoch;
        return;
    }

    uint32_t dense = type->count++;
    unsigned char *destination = zc_element(type, dense);
    ++store->epoch;
    memset(destination, 0, type->stride);
    memcpy(destination, staged, type->schema.elem_size);
    type->dense[dense] = store->entities[store->slots[entity_index].dense_index];
    type->dirty_epochs[dense] = store->epoch;
    type->sparse[entity_index] = dense;
    store->masks[entity_index] |= bit;
}

enum zcontract_err zcomponent_snapshot_decode(struct zcomponent_store *store,
                                              const uint8_t *bytes, size_t size,
                                              void *scratch, size_t scratch_bytes)
{
    if (!zc_valid_store(store) || !bytes || !scratch)
        return ZCONTRACT_INVALID_ARG;
    if (zc_overlaps(scratch, scratch_bytes, bytes, size) ||
        zc_overlaps_store(store, scratch, scratch_bytes))
        return ZCONTRACT_INVALID_ARG;
    struct decode_header header;
    enum zcontract_err error = decode_header(store, bytes, size, &header);
    if (error != ZCONTRACT_OK)
        return error;
    error = check_scratch(&header, scratch, scratch_bytes);
    if (error != ZCONTRACT_OK)
        return error;
    if (!checksum_matches(bytes, size))
        return ZCONTRACT_CORRUPT;

    unsigned char *staged = scratch;
    size_t stride = header.type->stride;
    unsigned char *indices = staged + (size_t)header.count * stride;
    error = stage_all(store, &header, bytes, size, staged, indices);
    if (error != ZCONTRACT_OK)
        return error;

    for (uint32_t i = 0; i < header.count; ++i) {
        uint32_t entity_index;
        memcpy(&entity_index, indices + (size_t)i * sizeof entity_index,
               sizeof entity_index);
        commit_one(store, header.type, entity_index, staged + (size_t)i * stride);
    }
    return ZCONTRACT_OK;
}
