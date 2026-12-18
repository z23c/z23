/* SPDX-License-Identifier: Apache-2.0 */
#include "ztexstream_internal.h"
#include <string.h>

static bool span_bounds(zts_span span, uintptr_t *start, uintptr_t *end)
{
    if (!span.count) return true;
    if (!span.data || !span.width || span.count > SIZE_MAX / span.width)
        return false;
    *start = (uintptr_t)span.data;
    size_t bytes = span.count * span.width;
    if ((size_t)(UINTPTR_MAX - *start) < bytes) return false;
    *end = *start + bytes;
    return true;
}

bool zts_spans_disjoint(const zts_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t a0 = 0, a1 = 0;
        if (!span_bounds(spans[i], &a0, &a1)) return false;
        if (!spans[i].count) continue;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b0 = 0, b1 = 0;
            if (!span_bounds(spans[j], &b0, &b1)) return false;
            if (spans[j].count && a0 < b1 && b0 < a1) return false;
        }
    }
    return true;
}

bool zts_external_disjoint(const zts_manager *m, zts_span a, zts_span b)
{
    zts_span spans[] = {
        {m, 1, sizeof *m},
        {m->textures, m->texture_capacity, sizeof *m->textures},
        {m->mips, m->mip_capacity, sizeof *m->mips},
        {m->tickets, m->ticket_capacity, sizeof *m->tickets}, a, b
    };
    return zts_spans_disjoint(spans, 6);
}

static bool valid_storage(const zts_manager *m)
{
    if (!m || !m->textures || !m->mips || !m->tickets) return false;
    return m->texture_capacity && m->mip_capacity && m->ticket_capacity;
}

static bool valid_counters(const zts_manager *m)
{
    if (m->texture_count > m->texture_capacity || m->mip_count > m->mip_capacity)
        return false;
    if (m->ticket_head >= m->ticket_capacity || m->ticket_count > m->ticket_capacity)
        return false;
    if (m->staging_used_bytes > m->config.staging_ring_bytes) return false;
    if (m->staging_head_offset >= m->config.staging_ring_bytes ||
        m->staging_tail_offset >= m->config.staging_ring_bytes) return false;
    return m->active_vram_bytes <= m->config.vram_budget_bytes;
}

bool zts_manager_valid(const zts_manager *m)
{
    if (!valid_storage(m) || !valid_counters(m)) return false;
    if (m->resident_vram_bytes > m->active_vram_bytes) return false;
    if (m->inflight_vram_bytes != m->active_vram_bytes - m->resident_vram_bytes)
        return false;
    return m->next_fence != 0;
}

size_t zts_lower_bound(const zts_manager *m, uint32_t id)
{
    size_t low = 0, high = m->texture_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (m->textures[middle].texture_id < id) low = middle + 1;
        else high = middle;
    }
    return low;
}

size_t zts_texture_index(const zts_manager *m, uint32_t id)
{
    size_t index = zts_lower_bound(m, id);
    if (index == m->texture_count || m->textures[index].texture_id != id)
        return SIZE_MAX;
    return index;
}

zts_mip *zts_mip_at(zts_manager *m, size_t index, uint32_t mip)
{
    return m->mips + m->textures[index].mip_offset + mip;
}

const zts_mip *zts_mip_at_const(const zts_manager *m, size_t index, uint32_t mip)
{
    return m->mips + m->textures[index].mip_offset + mip;
}

zts_status ztexstream_init(zts_manager *m, zts_config config,
                           zts_texture *textures, size_t texture_capacity,
                           zts_mip *mips, size_t mip_capacity,
                           zts_ticket *tickets, size_t ticket_capacity)
{
    if (!m) return ZTS_INVALID;
    zts_span spans[] = {
        {m, 1, sizeof *m}, {textures, texture_capacity, sizeof *textures},
        {mips, mip_capacity, sizeof *mips}, {tickets, ticket_capacity, sizeof *tickets}
    };
    if (!zts_spans_disjoint(spans, 4)) return ZTS_INVALID;
    if (!config.vram_budget_bytes || !config.staging_ring_bytes)
        return ZTS_INVALID;
    if (!texture_capacity || !mip_capacity || !ticket_capacity) return ZTS_CAPACITY;
    *m = (zts_manager){.config = config, .textures = textures, .mips = mips,
        .tickets = tickets, .texture_capacity = texture_capacity,
        .mip_capacity = mip_capacity, .ticket_capacity = ticket_capacity,
        .next_fence = 1};
    memset(textures, 0, texture_capacity * sizeof *textures);
    memset(mips, 0, mip_capacity * sizeof *mips);
    memset(tickets, 0, ticket_capacity * sizeof *tickets);
    return ZTS_OK;
}

static bool valid_shape(const zts_texture_desc *desc)
{
    if (!desc->width || !desc->height || !desc->mip_count) return false;
    if (!desc->pinned_tail_mips || desc->pinned_tail_mips > desc->mip_count)
        return false;
    uint32_t largest = desc->width > desc->height ? desc->width : desc->height;
    uint32_t levels = 1;
    while (largest > 1) {
        largest >>= 1;
        ++levels;
    }
    return desc->mip_count <= levels;
}

static bool fits_pinned_budget(const zts_manager *m, uint64_t new_tail,
                               uint64_t largest_mip)
{
    uint64_t new_pinned_total = new_tail;
    for (size_t i = 0; i < m->mip_count; ++i) {
        const zts_mip *mip = &m->mips[i];
        if (mip->pinned) {
            if (mip->bytes > m->config.vram_budget_bytes - new_pinned_total)
                return false;
            new_pinned_total += mip->bytes;
        } else if (mip->bytes > largest_mip) {
            largest_mip = mip->bytes;
        }
    }
    return largest_mip <= m->config.vram_budget_bytes - new_pinned_total;
}

static zts_status check_bytes(const zts_manager *m, const zts_texture_desc *desc,
                              uint64_t *tail_bytes)
{
    uint32_t tail = desc->mip_count - desc->pinned_tail_mips;
    uint64_t largest_mip = 0;
    *tail_bytes = 0;
    for (uint32_t i = 0; i < desc->mip_count; ++i) {
        uint64_t bytes = desc->mip_bytes[i];
        if (!bytes) return ZTS_INVALID;
        if (i < tail) {
            if (bytes > m->config.staging_ring_bytes ||
                bytes > m->config.max_upload_bytes_per_frame) return ZTS_BUDGET;
            if (bytes > largest_mip) largest_mip = bytes;
            continue;
        }
        if (UINT64_MAX - *tail_bytes < bytes) return ZTS_OVERFLOW;
        *tail_bytes += bytes;
    }
    if (*tail_bytes > m->config.vram_budget_bytes - m->active_vram_bytes)
        return ZTS_BUDGET;
    return fits_pinned_budget(m, *tail_bytes, largest_mip) ? ZTS_OK : ZTS_BUDGET;
}

zts_status ztexstream_register(zts_manager *m, const zts_texture_desc *input)
{
    if (!zts_manager_valid(m) || !input) return ZTS_INVALID;
    zts_texture_desc desc = *input;
    zts_span a = {input, 1, sizeof *input};
    zts_span b = {desc.mip_bytes, desc.mip_count, sizeof *desc.mip_bytes};
    if (!zts_external_disjoint(m, a, b) || !valid_shape(&desc)) return ZTS_INVALID;
    if ((size_t)desc.mip_count != desc.mip_count) return ZTS_OVERFLOW;
    size_t at = zts_lower_bound(m, desc.texture_id);
    if (at < m->texture_count && m->textures[at].texture_id == desc.texture_id)
        return ZTS_STATE;
    if (m->texture_count == m->texture_capacity ||
        desc.mip_count > m->mip_capacity - m->mip_count) return ZTS_CAPACITY;
    uint64_t tail_bytes;
    zts_status status = check_bytes(m, &desc, &tail_bytes);
    if (status != ZTS_OK) return status;
    size_t offset = m->mip_count;
    for (uint32_t i = 0; i < desc.mip_count; ++i) {
        bool pinned = i >= desc.mip_count - desc.pinned_tail_mips;
        m->mips[offset + i] = (zts_mip){desc.mip_bytes[i], 0, pinned, false, pinned};
    }
    memmove(m->textures + at + 1, m->textures + at,
            (m->texture_count - at) * sizeof *m->textures);
    m->textures[at] = (zts_texture){.texture_id = desc.texture_id,
        .width = desc.width, .height = desc.height, .mip_count = desc.mip_count,
        .pinned_tail_mips = desc.pinned_tail_mips, .mip_offset = offset,
        .target_mip = desc.mip_count - 1, .requested_mip = desc.mip_count - 1,
        .candidate_mip = desc.mip_count - 1};
    ++m->texture_count;
    m->mip_count += desc.mip_count;
    m->active_vram_bytes += tail_bytes;
    m->resident_vram_bytes += tail_bytes;
    return ZTS_OK;
}

const zts_texture *ztexstream_texture(const zts_manager *m, uint32_t id)
{
    if (!zts_manager_valid(m)) return NULL;
    size_t index = zts_texture_index(m, id);
    return index == SIZE_MAX ? NULL : m->textures + index;
}

const zts_mip *ztexstream_mip(const zts_manager *m, uint32_t id, uint32_t mip)
{
    if (!zts_manager_valid(m)) return NULL;
    size_t index = zts_texture_index(m, id);
    if (index == SIZE_MAX || mip >= m->textures[index].mip_count) return NULL;
    return zts_mip_at_const(m, index, mip);
}
