/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

typedef struct zhl_range {
    uintptr_t start;
    size_t bytes;
} zhl_range;

static bool overlaps(uintptr_t a, size_t an, uintptr_t b, size_t bn)
{
    if (!an || !bn) return false;
    if (a <= b) return an > (size_t)(b - a);
    return bn > (size_t)(a - b);
}

static bool array_overlap(const void *a, size_t count, size_t stride,
                          const void *b, size_t bytes)
{
    if (!count || !bytes) return false;
    if (count > SIZE_MAX / stride) return true;
    return overlaps((uintptr_t)a, count * stride, (uintptr_t)b, bytes);
}

bool zhl_aliased(const zhotload *m, const void *memory, size_t bytes)
{
    if (!memory || !bytes) return false;
    if (overlaps((uintptr_t)m, sizeof(*m), (uintptr_t)memory, bytes)) return true;
    if (array_overlap(m->slots, m->slot_capacity, sizeof(*m->slots), memory, bytes))
        return true;
    if (array_overlap(m->revisions, m->revision_capacity,
                      sizeof(*m->revisions), memory, bytes)) return true;
    if (array_overlap(m->staged, m->staged_capacity,
                      sizeof(*m->staged), memory, bytes)) return true;
    return array_overlap(m->dependencies, m->dependency_capacity,
                         sizeof(*m->dependencies), memory, bytes);
}

static bool storage_ready(const zhotload *m)
{
    if (!m->slots || !m->revisions || !m->staged) return false;
    if (!m->slot_capacity || !m->revision_capacity || !m->staged_capacity)
        return false;
    if (m->dependency_capacity && !m->dependencies) return false;
    if (m->slot_count > m->slot_capacity ||
        m->revision_count > m->revision_capacity) return false;
    if (m->staged_count > m->staged_capacity ||
        m->dependency_count > m->dependency_capacity) return false;
    return true;
}

bool zhl_ready(const zhotload *m)
{
    if (!m || m->magic != ZHOTLOAD_MAGIC) return false;
    if (!storage_ready(m)) return false;
    if (m->tx_validated && !m->tx_active) return false;
    return m->completed_fence <= m->issued_fence;
}

zhotload_status zhl_mutable(const zhotload *m)
{
    if (zhl_validating(m)) return ZHOTLOAD_ERR_STATE;
    return zhl_ready(m) ? ZHOTLOAD_OK : ZHOTLOAD_ERR_INVALID;
}

static bool ranges_overlap(const zhl_range *ranges, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (size_t j = i + 1; j < count; ++j)
            if (overlaps(ranges[i].start, ranges[i].bytes,
                         ranges[j].start, ranges[j].bytes)) return true;
    return false;
}

zhotload_status zhotload_init(zhotload *m,
                              zhotload_slot *slots, size_t slot_capacity,
                              zhotload_revision *revisions, size_t revision_capacity,
                              zhotload_candidate *staged, size_t staged_capacity,
                              zhotload_dependency *dependencies,
                              size_t dependency_capacity)
{
    zhl_range ranges[5];
    const size_t counts[4] = {
        slot_capacity, revision_capacity, staged_capacity, dependency_capacity
    };
    const size_t strides[4] = {
        sizeof(*slots), sizeof(*revisions), sizeof(*staged), sizeof(*dependencies)
    };
    if (!m || !slots || !revisions || !staged) return ZHOTLOAD_ERR_NULL;
    if (zhl_validating(m)) return ZHOTLOAD_ERR_STATE;
    if (dependency_capacity && !dependencies) return ZHOTLOAD_ERR_NULL;
    if (!slot_capacity || !revision_capacity || !staged_capacity)
        return ZHOTLOAD_ERR_CAPACITY;
    for (size_t i = 0; i < 4; ++i)
        if (counts[i] > SIZE_MAX / strides[i]) return ZHOTLOAD_ERR_OVERFLOW;
    ranges[0] = (zhl_range){(uintptr_t)m, sizeof(*m)};
    ranges[1] = (zhl_range){(uintptr_t)slots, counts[0] * strides[0]};
    ranges[2] = (zhl_range){(uintptr_t)revisions, counts[1] * strides[1]};
    ranges[3] = (zhl_range){(uintptr_t)staged, counts[2] * strides[2]};
    ranges[4] = (zhl_range){(uintptr_t)dependencies, counts[3] * strides[3]};
    if (ranges_overlap(ranges, sizeof(ranges) / sizeof(ranges[0])))
        return ZHOTLOAD_ERR_ALIAS;
    memset(slots, 0, counts[0] * strides[0]);
    memset(revisions, 0, counts[1] * strides[1]);
    memset(staged, 0, counts[2] * strides[2]);
    if (dependency_capacity) memset(dependencies, 0, counts[3] * strides[3]);
    memset(m, 0, sizeof(*m));
    m->slots = slots;
    m->revisions = revisions;
    m->staged = staged;
    m->dependencies = dependencies;
    m->slot_capacity = slot_capacity;
    m->revision_capacity = revision_capacity;
    m->staged_capacity = staged_capacity;
    m->dependency_capacity = dependency_capacity;
    m->magic = ZHOTLOAD_MAGIC;
    return ZHOTLOAD_OK;
}

size_t zhl_find_slot(const zhotload *m, uint64_t asset_id)
{
    for (size_t i = 0; i < m->slot_count; ++i)
        if (m->slots[i].asset_id == asset_id) return i;
    return ZHOTLOAD_NONE;
}

size_t zhl_find_staged(const zhotload *m, uint64_t asset_id)
{
    for (size_t i = 0; i < m->staged_count; ++i)
        if (m->staged[i].asset_id == asset_id) return i;
    return ZHOTLOAD_NONE;
}

zhotload_status zhotload_lookup(const zhotload *m, uint64_t asset_id,
                                zhotload_view *out)
{
    if (!m || !out) return ZHOTLOAD_ERR_NULL;
    if (!zhl_ready(m)) return ZHOTLOAD_ERR_INVALID;
    if (zhl_aliased(m, out, sizeof(*out))) return ZHOTLOAD_ERR_ALIAS;
    size_t slot_index = zhl_find_slot(m, asset_id);
    if (slot_index == ZHOTLOAD_NONE) return ZHOTLOAD_ERR_NOT_FOUND;
    const zhotload_slot *slot = &m->slots[slot_index];
    const zhotload_revision *revision = &m->revisions[slot->active_revision];
    *out = (zhotload_view){
        .asset_id = asset_id, .revision_id = revision->revision_id,
        .byte_size = revision->byte_size, .generation = slot->generation,
        .pin_count = revision->pin_count, .reader_count = revision->reader_count
    };
    memcpy(out->content_digest, revision->content_digest,
           ZHOTLOAD_DIGEST_BYTES);
    return ZHOTLOAD_OK;
}

static uint64_t hash_bytes(uint64_t hash, const uint8_t *bytes, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t hash_u64(uint64_t hash, uint64_t value)
{
    uint8_t encoded[8];
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        encoded[i] = (uint8_t)value;
        value >>= 8;
    }
    return hash_bytes(hash, encoded, sizeof(encoded));
}

uint64_t zhotload_table_digest(const zhotload *m)
{
    if (!zhl_ready(m)) return 0;
    uint64_t hash = hash_u64(UINT64_C(14695981039346656037), m->slot_count);
    uint64_t last_id = 0;
    bool have_last = false;
    for (size_t emitted = 0; emitted < m->slot_count; ++emitted) {
        size_t best = ZHOTLOAD_NONE;
        for (size_t i = 0; i < m->slot_count; ++i) {
            uint64_t id = m->slots[i].asset_id;
            if (have_last && id <= last_id) continue;
            if (best == ZHOTLOAD_NONE || id < m->slots[best].asset_id) best = i;
        }
        if (best == ZHOTLOAD_NONE) return 0;
        const zhotload_slot *slot = &m->slots[best];
        const zhotload_revision *r = &m->revisions[slot->active_revision];
        hash = hash_u64(hash, r->asset_id);
        hash = hash_u64(hash, r->revision_id);
        hash = hash_bytes(hash, r->content_digest, ZHOTLOAD_DIGEST_BYTES);
        hash = hash_u64(hash, r->byte_size);
        last_id = r->asset_id;
        have_last = true;
    }
    return hash;
}

size_t zhotload_retiring_count(const zhotload *m)
{
    if (!zhl_ready(m)) return 0;
    size_t count = 0;
    for (size_t i = 0; i < m->revision_capacity; ++i)
        if (m->revisions[i].state == ZHOTLOAD_REV_RETIRING) ++count;
    return count;
}
