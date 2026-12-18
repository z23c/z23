/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "state.h"

#include <stdbit.h>

static bool capacity_fits(size_t capacity, size_t slot_size)
{
    return capacity <= UINT32_MAX && capacity <= SIZE_MAX / slot_size;
}

static uint32_t first_slot(size_t capacity)
{
    return capacity ? 0 : ZMI_NONE;
}

enum zcontract_err zmi_pool_init(zmi_pool *pool,
    zmi_template *templates, size_t template_capacity,
    zmi_instance *instances, size_t instance_capacity,
    zmi_override_slot *overrides, size_t override_capacity)
{
    if (!pool || !templates || !instances || !overrides) return ZCONTRACT_INVALID_ARG;
    if (!capacity_fits(template_capacity, sizeof *templates) ||
        !capacity_fits(instance_capacity, sizeof *instances) ||
        !capacity_fits(override_capacity, sizeof *overrides))
        return ZCONTRACT_CAPACITY;

    for (uint32_t i = 0; i < template_capacity; ++i)
        templates[i] = (zmi_template){
            .handle = zcontract_handle_pack(i, 1, ZMI_TMP_TAG),
            .next_free = i + 1 < template_capacity ? i + 1 : ZMI_NONE
        };
    for (uint32_t i = 0; i < instance_capacity; ++i)
        instances[i] = (zmi_instance){
            .handle = zcontract_handle_pack(i, 1, ZMI_INST_TAG),
            .next_sibling = i + 1 < instance_capacity ? i + 1 : ZMI_NONE
        };
    for (uint32_t i = 0; i < override_capacity; ++i)
        overrides[i] = (zmi_override_slot){
            .next = i + 1 < override_capacity ? i + 1 : ZMI_NONE
        };
    *pool = (zmi_pool){
        .templates = templates, .instances = instances, .overrides = overrides,
        .template_capacity = (uint32_t)template_capacity,
        .instance_capacity = (uint32_t)instance_capacity,
        .template_free = first_slot(template_capacity),
        .instance_free = first_slot(instance_capacity),
        .override_free = first_slot(override_capacity),
        .overrides_available = (uint32_t)override_capacity
    };
    return ZCONTRACT_OK;
}

static zmi_template *template_slot(const zmi_pool *pool, zcontract_handle handle)
{
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZMI_TMP_TAG || parts.index >= pool->template_capacity) return NULL;
    zmi_template *slot = &pool->templates[parts.index];
    return slot->live && slot->handle == handle ? slot : NULL;
}

static zmi_instance *instance_slot(const zmi_pool *pool, zcontract_handle handle)
{
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZMI_INST_TAG || parts.index >= pool->instance_capacity) return NULL;
    zmi_instance *slot = &pool->instances[parts.index];
    return slot->parent && slot->handle == handle ? slot : NULL;
}

/* Each level suppresses changes to fields it supplies itself. */
static void mark_children(zmi_pool *pool, uint32_t child, uint16_t changed)
{
    if (!changed) return;
    for (; child != ZMI_NONE; child = pool->instances[child].next_sibling) {
        zmi_instance *instance = &pool->instances[child];
        uint16_t inherited = changed & (uint16_t)~instance->mask;
        if (!inherited) continue;
        instance->dirty = true;
        mark_children(pool, instance->first_child, inherited);
    }
}

enum zcontract_err zmi_template_create(zmi_pool *pool, const zmi_resolved *state,
                                       zcontract_handle *out)
{
    if (!pool || !state || !out) return ZCONTRACT_INVALID_ARG;
    if (!zmat_pbr_validate(&state->pbr)) return ZCONTRACT_OUT_OF_RANGE;
    if (pool->template_free == ZMI_NONE) return ZCONTRACT_CAPACITY;
    zmi_template *slot = &pool->templates[pool->template_free];
    pool->template_free = slot->next_free;
    slot->state = *state;
    slot->first_child = ZMI_NONE;
    slot->live = true;
    *out = slot->handle;
    return ZCONTRACT_OK;
}

enum zcontract_err zmi_template_update(zmi_pool *pool, zcontract_handle handle,
                                       const zmi_resolved *state)
{
    if (!pool || !state) return ZCONTRACT_INVALID_ARG;
    zmi_template *slot = template_slot(pool, handle);
    if (!slot) return ZCONTRACT_STALE_HANDLE;
    if (!zmat_pbr_validate(&state->pbr)) return ZCONTRACT_OUT_OF_RANGE;
    if (pool->template_epoch == UINT64_MAX) return ZCONTRACT_OVERFLOW;
    uint16_t changed = zmi_changed_fields(&slot->state, state, ZMI_ALL);
    slot->state = *state;
    ++pool->template_epoch;
    mark_children(pool, slot->first_child, changed);
    return ZCONTRACT_OK;
}

enum zcontract_err zmi_template_destroy(zmi_pool *pool, zcontract_handle handle)
{
    if (!pool) return ZCONTRACT_INVALID_ARG;
    zmi_template *slot = template_slot(pool, handle);
    if (!slot) return ZCONTRACT_STALE_HANDLE;
    if (slot->first_child != ZMI_NONE) return ZCONTRACT_DENIED;
    const uint32_t index = zcontract_handle_unpack(handle).index;
    enum zcontract_err advanced = zcontract_handle_advance(&handle);
    *slot = (zmi_template){.handle = handle, .next_free = pool->template_free};
    if (advanced == ZCONTRACT_OK) pool->template_free = index;
    return ZCONTRACT_OK;
}

struct ancestry {
    const zmi_template *root;
    const zmi_instance *instances[ZMI_MAX_DEPTH];
    size_t depth;
};

static enum zcontract_err find_ancestry(const zmi_pool *pool, zcontract_handle handle,
                                       struct ancestry *path)
{
    path->depth = 0;
    while (zcontract_handle_unpack(handle).type_tag == ZMI_INST_TAG) {
        const zmi_instance *slot = instance_slot(pool, handle);
        if (!slot) return ZCONTRACT_STALE_HANDLE;
        if (path->depth == ZMI_MAX_DEPTH) return ZCONTRACT_DENIED;
        path->instances[path->depth++] = slot;
        handle = slot->parent;
    }
    path->root = template_slot(pool, handle);
    return path->root ? ZCONTRACT_OK : ZCONTRACT_STALE_HANDLE;
}

static uint32_t *child_head(zmi_pool *pool, zcontract_handle parent)
{
    struct zcontract_parts parts = zcontract_handle_unpack(parent);
    if (parts.type_tag == ZMI_TMP_TAG) return &pool->templates[parts.index].first_child;
    return &pool->instances[parts.index].first_child;
}

enum zcontract_err zmi_instance_create(zmi_pool *pool, zcontract_handle parent,
                                       zcontract_handle *out)
{
    if (!pool || !out) return ZCONTRACT_INVALID_ARG;
    const uint32_t index = pool->instance_free;
    struct ancestry path;
    enum zcontract_err err = find_ancestry(pool, parent, &path);
    if (err != ZCONTRACT_OK) return err;
    if (path.depth == ZMI_MAX_DEPTH) return ZCONTRACT_DENIED;
    if (index == ZMI_NONE) return ZCONTRACT_CAPACITY;
    zmi_instance *slot = &pool->instances[index];
    uint32_t *head = child_head(pool, parent);
    pool->instance_free = slot->next_sibling;
    *slot = (zmi_instance){
        .handle = slot->handle, .parent = parent, .first_child = ZMI_NONE,
        .next_sibling = *head, .first_override = ZMI_NONE, .dirty = true
    };
    *head = index;
    *out = slot->handle;
    return ZCONTRACT_OK;
}

static void release_override(zmi_pool *pool, uint32_t index)
{
    pool->overrides[index] = (zmi_override_slot){.next = pool->override_free};
    pool->override_free = index;
    ++pool->overrides_available;
}

enum zcontract_err zmi_instance_destroy(zmi_pool *pool, zcontract_handle handle)
{
    if (!pool) return ZCONTRACT_INVALID_ARG;
    zmi_instance *slot = instance_slot(pool, handle);
    if (!slot) return ZCONTRACT_STALE_HANDLE;
    if (slot->first_child != ZMI_NONE) return ZCONTRACT_DENIED;

    const uint32_t index = zcontract_handle_unpack(handle).index;
    uint32_t *link = child_head(pool, slot->parent);
    while (*link != index)
        link = &pool->instances[*link].next_sibling;
    *link = slot->next_sibling;
    for (uint32_t entry = slot->first_override; entry != ZMI_NONE;) {
        uint32_t next = pool->overrides[entry].next;
        release_override(pool, entry);
        entry = next;
    }
    enum zcontract_err advanced = zcontract_handle_advance(&handle);
    *slot = (zmi_instance){.handle = handle, .next_sibling = pool->instance_free};
    if (advanced == ZCONTRACT_OK) pool->instance_free = index;
    return ZCONTRACT_OK;
}

static enum zcontract_err resolve_parent(const zmi_pool *pool, zcontract_handle handle,
                                         zmi_resolved *out)
{
    struct ancestry path;
    enum zcontract_err err = find_ancestry(pool, handle, &path);
    if (err != ZCONTRACT_OK) return err;

    zmi_resolved resolved = path.root->state;
    while (path.depth) {
        const zmi_instance *instance = path.instances[--path.depth];
        for (uint32_t i = instance->first_override; i != ZMI_NONE; i = pool->overrides[i].next) {
            const zmi_override_slot *entry = &pool->overrides[i];
            zmi_copy_field(zmi_field(&resolved, entry->property), &entry->value, entry->property);
        }
    }
    if (!zmat_pbr_validate(&resolved.pbr)) return ZCONTRACT_CORRUPT;
    *out = resolved;
    return ZCONTRACT_OK;
}

enum zcontract_err zmi_resolve(const zmi_pool *pool, zcontract_handle handle,
                               zmi_resolved *out)
{
    if (!pool || !out) return ZCONTRACT_INVALID_ARG;
    if (zcontract_handle_unpack(handle).type_tag != ZMI_INST_TAG) return ZCONTRACT_STALE_HANDLE;
    return resolve_parent(pool, handle, out);
}

static uint32_t *override_link(zmi_pool *pool, zmi_instance *slot, uint16_t property)
{
    uint32_t *link = &slot->first_override;
    while (*link != ZMI_NONE && pool->overrides[*link].property != property)
        link = &pool->overrides[*link].next;
    return link;
}

static void set_field(zmi_pool *pool, zmi_instance *slot, uint16_t property, const void *value)
{
    uint32_t *link = override_link(pool, slot, property);
    if (*link == ZMI_NONE) {
        *link = pool->override_free;
        pool->override_free = pool->overrides[*link].next;
        pool->overrides[*link].next = ZMI_NONE;
        pool->overrides[*link].property = property;
        --pool->overrides_available;
    }
    zmi_copy_field(&pool->overrides[*link].value, value, property);
    slot->mask |= property;
}

static void mark_changed(zmi_pool *pool, zmi_instance *slot, uint16_t changed)
{
    if (!changed) return;
    slot->dirty = true;
    mark_children(pool, slot->first_child, changed);
}

enum zcontract_err zmi_set_overrides(zmi_pool *pool, zcontract_handle handle,
                                     uint16_t mask, const zmi_resolved *values)
{
    if (!pool || !values || !mask || (mask & ~ZMI_ALL)) return ZCONTRACT_INVALID_ARG;
    zmi_instance *slot = instance_slot(pool, handle);
    if (!slot) return ZCONTRACT_STALE_HANDLE;
    zmi_resolved current;
    enum zcontract_err err = zmi_resolve(pool, handle, &current);
    if (err != ZCONTRACT_OK) return err;

    zmi_resolved proposed = current;
    for (uint16_t property = 1; property <= ZMI_ORM_TEX; property <<= 1)
        if (mask & property)
            zmi_copy_field(zmi_field(&proposed, property), zmi_read_field(values, property), property);
    if (!zmat_pbr_validate(&proposed.pbr)) return ZCONTRACT_OUT_OF_RANGE;
    if (stdc_count_ones((uint16_t)(mask & ~slot->mask)) > pool->overrides_available)
        return ZCONTRACT_CAPACITY;

    uint16_t changed = zmi_changed_fields(&current, &proposed, mask);
    for (uint16_t property = 1; property <= ZMI_ORM_TEX; property <<= 1)
        if (mask & property)
            set_field(pool, slot, property, zmi_read_field(&proposed, property));
    mark_changed(pool, slot, changed);
    return ZCONTRACT_OK;
}

enum zcontract_err zmi_clear_override(zmi_pool *pool, zcontract_handle handle,
                                      uint16_t property)
{
    if (!pool || (property & ~ZMI_ALL) || !stdc_has_single_bit(property))
        return ZCONTRACT_INVALID_ARG;
    zmi_instance *slot = instance_slot(pool, handle);
    if (!slot) return ZCONTRACT_STALE_HANDLE;
    if (!(slot->mask & property)) return ZCONTRACT_OK;
    zmi_resolved inherited;
    enum zcontract_err err = resolve_parent(pool, slot->parent, &inherited);
    if (err != ZCONTRACT_OK) return err;

    uint32_t *link = override_link(pool, slot, property);
    uint32_t entry = *link;
    zmi_resolved previous = inherited;
    zmi_copy_field(zmi_field(&previous, property), &pool->overrides[entry].value, property);
    *link = pool->overrides[entry].next;
    release_override(pool, entry);
    slot->mask &= (uint16_t)~property;
    mark_changed(pool, slot, zmi_changed_fields(&previous, &inherited, property));
    return ZCONTRACT_OK;
}
