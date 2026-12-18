/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static void clear_tx(zhotload *m)
{
    memset(m->staged, 0, m->staged_capacity * sizeof(*m->staged));
    if (m->dependency_capacity)
        memset(m->dependencies, 0,
               m->dependency_capacity * sizeof(*m->dependencies));
    m->staged_count = 0;
    m->dependency_count = 0;
    m->tx_active = false;
    m->tx_validated = false;
}

zhotload_status zhotload_tx_begin(zhotload *m)
{
    if (!m) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (m->tx_active) return ZHOTLOAD_ERR_STATE;
    clear_tx(m);
    m->tx_active = true;
    return ZHOTLOAD_OK;
}

zhotload_status zhotload_tx_abort(zhotload *m)
{
    if (!m) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (!m->tx_active) return ZHOTLOAD_ERR_STATE;
    clear_tx(m);
    return ZHOTLOAD_OK;
}

static zhotload_status check_dependencies(const zhotload *m,
                                          const zhotload_candidate *candidate,
                                          size_t *bytes)
{
    if (candidate->dependency_count > SIZE_MAX / sizeof(zhotload_dependency))
        return ZHOTLOAD_ERR_OVERFLOW;
    *bytes = candidate->dependency_count * sizeof(zhotload_dependency);
    if (candidate->dependency_count && !candidate->dependencies)
        return ZHOTLOAD_ERR_NULL;
    if (zhl_aliased(m, candidate->dependencies, *bytes)) return ZHOTLOAD_ERR_ALIAS;
    if (candidate->dependency_count > m->dependency_capacity - m->dependency_count)
        return ZHOTLOAD_ERR_CAPACITY;
    for (size_t i = 0; i < candidate->dependency_count; ++i) {
        const zhotload_dependency *d = &candidate->dependencies[i];
        if (!d->revision_id) return ZHOTLOAD_ERR_INVALID;
        if (d->asset_id == candidate->asset_id) return ZHOTLOAD_ERR_DEPENDENCY;
        for (size_t j = 0; j < i; ++j)
            if (candidate->dependencies[j].asset_id == d->asset_id)
                return ZHOTLOAD_ERR_DUPLICATE;
    }
    return ZHOTLOAD_OK;
}

static bool is_duplicate(const zhotload *m, const zhotload_candidate *candidate)
{
    if (zhl_find_staged(m, candidate->asset_id) != ZHOTLOAD_NONE) return true;
    for (size_t i = 0; i < m->revision_capacity; ++i) {
        const zhotload_revision *r = &m->revisions[i];
        if (r->state != ZHOTLOAD_REV_EMPTY && r->asset_id == candidate->asset_id &&
            r->revision_id == candidate->revision_id) return true;
    }
    return false;
}

zhotload_status zhotload_stage(zhotload *m, const zhotload_candidate *candidate)
{
    if (!m || !candidate) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (!m->tx_active || m->tx_validated) return ZHOTLOAD_ERR_STATE;
    if (!candidate->revision_id) return ZHOTLOAD_ERR_INVALID;
    if (zhl_aliased(m, candidate, sizeof(*candidate))) return ZHOTLOAD_ERR_ALIAS;
    if (m->staged_count == m->staged_capacity) return ZHOTLOAD_ERR_CAPACITY;
    if (is_duplicate(m, candidate)) return ZHOTLOAD_ERR_DUPLICATE;
    size_t dependency_bytes = 0;
    zhotload_status status = check_dependencies(m, candidate, &dependency_bytes);
    if (status != ZHOTLOAD_OK) return status;
    size_t offset = m->dependency_count;
    if (candidate->dependency_count)
        memcpy(m->dependencies + offset, candidate->dependencies, dependency_bytes);
    size_t at = 0;
    while (at < m->staged_count && m->staged[at].asset_id < candidate->asset_id)
        ++at;
    memmove(m->staged + at + 1, m->staged + at,
            (m->staged_count - at) * sizeof(*m->staged));
    m->staged[at] = *candidate;
    m->staged[at].dependencies = candidate->dependency_count
        ? m->dependencies + offset : NULL;
    ++m->staged_count;
    m->dependency_count += candidate->dependency_count;
    return ZHOTLOAD_OK;
}

static bool dependency_matches(const zhotload *m, const zhotload_dependency *d)
{
    size_t staged = zhl_find_staged(m, d->asset_id);
    if (staged != ZHOTLOAD_NONE) {
        const zhotload_candidate *c = &m->staged[staged];
        return c->revision_id == d->revision_id &&
               memcmp(c->content_digest, d->content_digest,
                      ZHOTLOAD_DIGEST_BYTES) == 0;
    }
    size_t slot_index = zhl_find_slot(m, d->asset_id);
    if (slot_index == ZHOTLOAD_NONE) return false;
    size_t active = m->slots[slot_index].active_revision;
    const zhotload_revision *r = &m->revisions[active];
    return r->revision_id == d->revision_id &&
           memcmp(r->content_digest, d->content_digest,
                  ZHOTLOAD_DIGEST_BYTES) == 0;
}

static bool dependencies_match(const zhotload *m)
{
    for (size_t i = 0; i < m->staged_count; ++i)
        for (size_t j = 0; j < m->staged[i].dependency_count; ++j)
            if (!dependency_matches(m, &m->staged[i].dependencies[j])) return false;
    return true;
}

/* Track nested callbacks on distinct managers without reading uninitialized
 * manager storage in zhotload_init. Calls are externally synchronized. */
typedef struct validation {
    const zhotload *manager;
    const struct validation *parent;
} validation;

static thread_local const validation *validating;

bool zhl_validating(const zhotload *m)
{
    for (const validation *v = validating; v; v = v->parent)
        if (v->manager == m) return true;
    return false;
}

zhotload_status zhotload_tx_validate(zhotload *m, zhotload_validator validator,
                                     void *context)
{
    if (!m || !validator) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (!m->tx_active || m->tx_validated || !m->staged_count)
        return ZHOTLOAD_ERR_STATE;
    if (!dependencies_match(m)) {
        clear_tx(m);
        return ZHOTLOAD_ERR_DEPENDENCY;
    }
    const validation guard = {m, validating};
    for (size_t i = 0; i < m->staged_count; ++i) {
        validating = &guard;
        bool accepted = validator(&m->staged[i], context);
        validating = guard.parent;
        if (!m->tx_active) return ZHOTLOAD_ERR_STATE;
        if (!accepted) {
            clear_tx(m);
            return ZHOTLOAD_ERR_VALIDATION;
        }
    }
    m->tx_validated = true;
    return ZHOTLOAD_OK;
}

static zhotload_status commit_precheck(const zhotload *m)
{
    if (m->staged_count > m->revision_capacity - m->revision_count)
        return ZHOTLOAD_ERR_CAPACITY;
    size_t new_slots = 0;
    for (size_t i = 0; i < m->staged_count; ++i) {
        size_t slot = zhl_find_slot(m, m->staged[i].asset_id);
        if (slot == ZHOTLOAD_NONE) {
            ++new_slots;
        } else if (m->slots[slot].generation == UINT32_MAX) {
            return ZHOTLOAD_ERR_OVERFLOW;
        }
    }
    if (new_slots > m->slot_capacity - m->slot_count) return ZHOTLOAD_ERR_CAPACITY;
    return ZHOTLOAD_OK;
}

static size_t empty_revision(const zhotload *m)
{
    for (size_t i = 0; i < m->revision_capacity; ++i)
        if (m->revisions[i].state == ZHOTLOAD_REV_EMPTY) return i;
    return ZHOTLOAD_NONE;
}

static void activate(zhotload *m, const zhotload_candidate *candidate,
                     uint64_t frame, uint64_t fence)
{
    size_t index = empty_revision(m);
    zhotload_revision next = {
        .asset_id = candidate->asset_id, .revision_id = candidate->revision_id,
        .byte_size = candidate->byte_size, .state = ZHOTLOAD_REV_ACTIVE
    };
    memcpy(next.content_digest, candidate->content_digest, ZHOTLOAD_DIGEST_BYTES);
    size_t slot_index = zhl_find_slot(m, candidate->asset_id);
    if (slot_index == ZHOTLOAD_NONE) {
        slot_index = m->slot_count++;
        m->slots[slot_index] = (zhotload_slot){
            .asset_id = candidate->asset_id, .generation = 1,
            .active_revision = index, .previous_revision = ZHOTLOAD_NONE
        };
    } else {
        zhotload_slot *slot = &m->slots[slot_index];
        zhotload_revision *old = &m->revisions[slot->active_revision];
        old->state = ZHOTLOAD_REV_RETIRING;
        old->retired_at_frame = frame;
        old->retire_fence = fence;
        slot->previous_revision = slot->active_revision;
        slot->active_revision = index;
        ++slot->generation;
    }
    m->revisions[index] = next;
    ++m->revision_count;
}

zhotload_status zhotload_tx_commit(zhotload *m, uint64_t frame, uint64_t fence)
{
    if (!m) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (!m->tx_active || !m->tx_validated || !m->staged_count)
        return ZHOTLOAD_ERR_STATE;
    if (frame <= m->current_frame) return ZHOTLOAD_ERR_INVALID;
    if (fence <= m->issued_fence) return ZHOTLOAD_ERR_FENCE;
    if (!dependencies_match(m)) {
        clear_tx(m);
        return ZHOTLOAD_ERR_DEPENDENCY;
    }
    zhotload_status status = commit_precheck(m);
    if (status != ZHOTLOAD_OK) return status;
    for (size_t i = 0; i < m->staged_count; ++i)
        activate(m, &m->staged[i], frame, fence);
    m->current_frame = frame;
    m->issued_fence = fence;
    clear_tx(m);
    return ZHOTLOAD_OK;
}
