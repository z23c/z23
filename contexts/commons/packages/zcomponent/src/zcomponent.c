/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

struct zc_layout {
    size_t first;
    size_t second;
    size_t third;
    size_t total;
};

static bool multiply(size_t count, size_t size, size_t *out)
{
    if (size && count > SIZE_MAX / size)
        return false;
    *out = count * size;
    return true;
}

static bool store_layout(uint32_t capacity, struct zc_layout *layout)
{
    size_t bytes;
    size_t offset = 0;
    if (!capacity || !multiply(capacity, sizeof(struct zcomponent_slot), &bytes) ||
        !zc_reserve(&offset, bytes, ZCOMPONENT_STORE_ALIGNMENT, &layout->first) ||
        !multiply(capacity, sizeof(zcomponent_entity), &bytes) ||
        !zc_reserve(&offset, bytes, ZCOMPONENT_STORE_ALIGNMENT, &layout->second) ||
        !multiply(capacity, sizeof(uint64_t), &bytes) ||
        !zc_reserve(&offset, bytes, ZCOMPONENT_STORE_ALIGNMENT, &layout->third))
        return false;
    layout->total = offset;
    return true;
}

size_t zcomponent_element_stride(size_t elem_size, size_t elem_align)
{
    size_t stride;
    if (!elem_size || elem_size > UINT32_MAX || elem_align > UINT32_MAX ||
        !zc_align_up(elem_size, elem_align, &stride) || stride > UINT32_MAX)
        return 0;
    return stride;
}

size_t zcomponent_elements_bytes(uint32_t count, size_t elem_size,
                                 size_t elem_align)
{
    size_t stride = zcomponent_element_stride(elem_size, elem_align);
    size_t bytes;
    if (!count || !stride || !multiply(count, stride, &bytes))
        return 0;
    return bytes;
}

size_t zcomponent_store_bytes(uint32_t entity_capacity)
{
    struct zc_layout layout;
    return store_layout(entity_capacity, &layout) ? layout.total : 0;
}

static bool component_layout(uint32_t capacity, size_t elem_size,
                             size_t elem_align, size_t offsets[4], size_t *total)
{
    size_t offset = 0;
    size_t bytes = zcomponent_elements_bytes(capacity, elem_size, elem_align);
    if (!bytes || !zc_reserve(&offset, bytes, elem_align, &offsets[0]) ||
        !multiply(capacity, sizeof(zcomponent_entity), &bytes) ||
        !zc_reserve(&offset, bytes, alignof(zcomponent_entity), &offsets[1]) ||
        !multiply(capacity, sizeof(uint32_t), &bytes) ||
        !zc_reserve(&offset, bytes, alignof(uint32_t), &offsets[2]) ||
        !multiply(capacity, sizeof(uint64_t), &bytes) ||
        !zc_reserve(&offset, bytes, alignof(uint64_t), &offsets[3]))
        return false;
    *total = offset;
    return true;
}

size_t zcomponent_component_bytes(uint32_t entity_capacity, size_t elem_size,
                                  size_t elem_align)
{
    size_t offsets[4];
    size_t total;
    return component_layout(entity_capacity, elem_size, elem_align, offsets, &total)
               ? total
               : 0;
}

bool zc_overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t first = (uintptr_t)a;
    uintptr_t second = (uintptr_t)b;
    if (!a_bytes || !b_bytes)
        return false;
    if (a_bytes > UINTPTR_MAX - first || b_bytes > UINTPTR_MAX - second)
        return true;
    return first < second + b_bytes && second < first + a_bytes;
}

bool zc_overlaps_store(const struct zcomponent_store *store, const void *bytes,
                       size_t size)
{
    if (zc_overlaps(bytes, size, store, sizeof *store) ||
        zc_overlaps(bytes, size, store->slots, zcomponent_store_bytes(store->capacity)))
        return true;
    for (uint32_t i = 0; i < ZCOMPONENT_MAX_TYPES; ++i) {
        const struct zcomponent_type *type = &store->types[i];
        if (!type->registered)
            continue;
        size_t used = zcomponent_component_bytes(
            store->capacity, type->schema.elem_size, type->schema.elem_align);
        if (zc_overlaps(bytes, size, type->elements, used))
            return true;
    }
    return false;
}

enum zcontract_err zcomponent_init(struct zcomponent_store *store, void *backing,
                                   size_t backing_bytes, uint32_t entity_capacity)
{
    struct zc_layout layout;
    if (!store || !backing)
        return ZCONTRACT_INVALID_ARG;
    if (!store_layout(entity_capacity, &layout))
        return ZCONTRACT_OUT_OF_RANGE;
    if ((uintptr_t)backing % ZCOMPONENT_STORE_ALIGNMENT)
        return ZCONTRACT_INVALID_ARG;
    if (backing_bytes < layout.total)
        return ZCONTRACT_CAPACITY;
    if (zc_overlaps(store, sizeof *store, backing, layout.total))
        return ZCONTRACT_INVALID_ARG;

    memset(backing, 0, layout.total);
    *store = (struct zcomponent_store){
        .slots = (struct zcomponent_slot *)((unsigned char *)backing + layout.first),
        .entities = (zcomponent_entity *)((unsigned char *)backing + layout.second),
        .masks = (uint64_t *)((unsigned char *)backing + layout.third),
        .capacity = entity_capacity,
        .free_head = 0,
        .available = entity_capacity,
        .magic = ZCOMPONENT_MAGIC
    };
    for (uint32_t i = 0; i < entity_capacity; ++i) {
        store->slots[i].generation = 1;
        store->slots[i].dense_index = ZCOMPONENT_NONE;
        store->slots[i].next_free = i + 1 < entity_capacity ? i + 1 : ZCOMPONENT_NONE;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err register_checks(const struct zcomponent_store *store,
                                          const struct zcomponent_schema *schema,
                                          const void *backing, size_t needed,
                                          size_t backing_bytes)
{
    if (!zc_valid_store(store) || !schema || !backing)
        return ZCONTRACT_INVALID_ARG;
    if (schema->type_id >= ZCOMPONENT_MAX_TYPES || !schema->schema_version ||
        !needed)
        return ZCONTRACT_OUT_OF_RANGE;
    if (store->types[schema->type_id].registered ||
        !!schema->serialize != !!schema->deserialize)
        return ZCONTRACT_DENIED;
    size_t alignment = schema->elem_align < ZCOMPONENT_STORE_ALIGNMENT
                           ? ZCOMPONENT_STORE_ALIGNMENT
                           : schema->elem_align;
    if ((uintptr_t)backing % alignment)
        return ZCONTRACT_INVALID_ARG;
    if (backing_bytes < needed)
        return ZCONTRACT_CAPACITY;
    if (zc_overlaps_store(store, backing, needed))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zcomponent_register(struct zcomponent_store *store,
                                       const struct zcomponent_schema *schema,
                                       void *backing, size_t backing_bytes)
{
    size_t offsets[4];
    size_t needed = 0;
    if (schema)
        component_layout(store ? store->capacity : 0, schema->elem_size,
                         schema->elem_align, offsets, &needed);
    enum zcontract_err error = register_checks(store, schema, backing, needed,
                                               backing_bytes);
    if (error != ZCONTRACT_OK)
        return error;

    struct zcomponent_schema registered_schema = *schema;
    unsigned char *bytes = backing;
    memset(backing, 0, needed);
    struct zcomponent_type *type = &store->types[registered_schema.type_id];
    *type = (struct zcomponent_type){
        .schema = registered_schema,
        .elements = bytes + offsets[0],
        .dense = (zcomponent_entity *)(bytes + offsets[1]),
        .sparse = (uint32_t *)(bytes + offsets[2]),
        .dirty_epochs = (uint64_t *)(bytes + offsets[3]),
        .stride = zcomponent_element_stride(registered_schema.elem_size,
                                           registered_schema.elem_align),
        .registered = true
    };
    for (uint32_t i = 0; i < store->capacity; ++i)
        type->sparse[i] = ZCOMPONENT_NONE;
    store->registered_mask |= UINT64_C(1) << registered_schema.type_id;
    return ZCONTRACT_OK;
}
