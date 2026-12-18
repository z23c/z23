/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgm_internal.h"

#if __has_include(<stdbit.h>)
#include <stdbit.h>

static unsigned highest_bit(uint64_t bits)
{
    return bits ? stdc_bit_width(bits) - 1u : 0;
}

static unsigned first_bit(uint64_t bits)
{
    return stdc_trailing_zeros(bits);
}
#else
static unsigned highest_bit(uint64_t bits)
{
    unsigned index = 0;
    for (unsigned step = 32; step; step >>= 1) {
        if (bits >> step) {
            bits >>= step;
            index += step;
        }
    }
    return index;
}

static unsigned first_bit(uint64_t bits)
{
    return highest_bit(bits & (UINT64_C(0) - bits));
}
#endif

static unsigned bin_shift(unsigned row)
{
    return row > 3 ? row - 3 : 0;
}

zgm_bin zgm_bin_of(uint64_t size)
{
    unsigned row = highest_bit(size);
    uint64_t row_base = UINT64_C(1) << row;
    return (zgm_bin){ row, (unsigned)((size - row_base) >> bin_shift(row)) };
}

static uint32_t first_hole(const zgm_block *block, zgm_bin bin)
{
    if (bin.row >= ZGM_TLSF_ROWS)
        return 0;
    unsigned cols = block->cols[bin.row] & (0xffu << bin.col);
    if (cols)
        return block->bins[bin.row][first_bit(cols)];
    uint64_t rows = (block->rows >> bin.row) & ~UINT64_C(1);
    if (!rows)
        return 0;
    unsigned row = bin.row + first_bit(rows);
    return block->bins[row][first_bit(block->cols[row])];
}

uint32_t zgm_take_node(zgm_pool *pool)
{
    uint32_t slot = pool->spare;
    pool->spare = zgm_at(pool, slot)->link_next;
    *zgm_at(pool, slot) = (zgm_node){0};
    return slot;
}

void zgm_put_node(zgm_pool *pool, uint32_t slot)
{
    *zgm_at(pool, slot) = (zgm_node){ .link_next = pool->spare };
    pool->spare = slot;
}

void zgm_insert_hole(zgm_pool *pool, uint32_t slot)
{
    zgm_node *node = zgm_at(pool, slot);
    zgm_block *block = zgm_slab(pool, node->block);
    zgm_bin bin = zgm_bin_of(node->size);
    uint32_t *head = &block->bins[bin.row][bin.col];
    node->state = ZGM_HOLE;
    node->link_prev = 0;
    node->link_next = *head;
    if (*head)
        zgm_at(pool, *head)->link_prev = slot;
    *head = slot;
    block->cols[bin.row] |= (uint8_t)(1u << bin.col);
    block->rows |= UINT64_C(1) << bin.row;
}

void zgm_unlink_hole(zgm_pool *pool, uint32_t slot)
{
    zgm_node *node = zgm_at(pool, slot);
    zgm_block *block = zgm_slab(pool, node->block);
    zgm_bin bin = zgm_bin_of(node->size);
    uint32_t *head = &block->bins[bin.row][bin.col];
    if (node->link_prev)
        zgm_at(pool, node->link_prev)->link_next = node->link_next;
    else
        *head = node->link_next;
    if (node->link_next)
        zgm_at(pool, node->link_next)->link_prev = node->link_prev;
    if (!*head)
        block->cols[bin.row] &= (uint8_t)~(1u << bin.col);
    if (!block->cols[bin.row])
        block->rows &= ~(UINT64_C(1) << bin.row);
    node->link_prev = 0;
    node->link_next = 0;
}

void zgm_relink(zgm_pool *pool, uint32_t slot)
{
    zgm_node *node = zgm_at(pool, slot);
    if (node->prev)
        zgm_at(pool, node->prev)->next = slot;
    else
        zgm_slab(pool, node->block)->first = slot;
    if (node->next)
        zgm_at(pool, node->next)->prev = slot;
}

static void merge(zgm_pool *pool, uint32_t left, uint32_t right)
{
    zgm_node *first = zgm_at(pool, left);
    zgm_node *last = zgm_at(pool, right);
    first->next = last->next;
    first->size += last->size;
    zgm_relink(pool, left);
    zgm_put_node(pool, right);
}

void zgm_release_span(zgm_pool *pool, uint32_t slot)
{
    zgm_node *node = zgm_at(pool, slot);
    if (node->prev && zgm_at(pool, node->prev)->state == ZGM_HOLE) {
        uint32_t prev = node->prev;
        zgm_unlink_hole(pool, prev);
        merge(pool, prev, slot);
        slot = prev;
        node = zgm_at(pool, slot);
    }
    if (node->next && zgm_at(pool, node->next)->state == ZGM_HOLE) {
        zgm_unlink_hole(pool, node->next);
        merge(pool, slot, node->next);
    }
    *node = (zgm_node){
        .block = node->block, .prev = node->prev, .next = node->next,
        .offset = node->offset, .size = node->size
    };
    zgm_insert_hole(pool, slot);
}

static uint64_t align_pad(uint64_t offset, uint64_t alignment)
{
    uint64_t remainder = offset % alignment;
    return remainder ? alignment - remainder : 0;
}

static bool split_capacity(const zgm_pool *pool, const zgm_node *hole,
                           uint64_t offset, uint64_t size)
{
    bool lead = offset != hole->offset;
    bool trail = offset + size != zgm_end(hole);
    if (!lead && !trail)
        return true;
    return pool->spare && (!(lead && trail) || zgm_at(pool, pool->spare)->link_next);
}

static zgm_fit fit_hole(const zgm_pool *pool, uint32_t slot, const zgm_request *request,
                       uint64_t before)
{
    const zgm_node *hole = zgm_at(pool, slot);
    uint64_t low = hole->offset;
    uint64_t high = zgm_end(hole);
    uint64_t page = pool->granularity;
    if (hole->prev && zgm_at(pool, hole->prev)->layout != request->layout) {
        uint64_t pad = align_pad(low, page);
        if (pad > high - low)
            return (zgm_fit){0};
        low += pad;
    }
    if (hole->next && zgm_at(pool, hole->next)->layout != request->layout)
        high -= high % page;
    if (high < low || request->size > high - low)
        return (zgm_fit){0};
    uint64_t pad = align_pad(low, request->alignment);
    if (pad > high - low - request->size)
        return (zgm_fit){0};
    uint64_t offset = low + pad;
    if (offset < before && split_capacity(pool, hole, offset, request->size))
        return (zgm_fit){ slot, offset };

    /* With one spare node, an aligned right edge can avoid a second split. */
    uint64_t right = high - request->size;
    if (high == zgm_end(hole) && right < before && right % request->alignment == 0 &&
        split_capacity(pool, hole, right, request->size))
        return (zgm_fit){ slot, right };
    return (zgm_fit){0};
}

static zgm_bin next_bin(zgm_bin bin)
{
    return bin.col + 1 == ZGM_TLSF_COLS ? (zgm_bin){ bin.row + 1, 0 }
                                        : (zgm_bin){ bin.row, bin.col + 1 };
}

static zgm_bin ceiling_bin(uint64_t size)
{
    zgm_bin bin = zgm_bin_of(size);
    unsigned shift = bin_shift(bin.row);
    uint64_t mask = (UINT64_C(1) << shift) - 1;
    return size & mask ? next_bin(bin) : bin;
}

static uint64_t padded_size(const zgm_pool *pool, const zgm_request *request)
{
    uint64_t pad = pool->granularity - 1;
    uint64_t alignment = request->alignment - 1;
    if (pad > (UINT64_MAX - request->size) / 2)
        return 0;
    uint64_t size = request->size + 2 * pad;
    return alignment <= UINT64_MAX - size ? size + alignment : 0;
}

static zgm_fit probe_bin(const zgm_pool *pool, uint32_t slot, const zgm_request *request,
                         uint64_t before)
{
    for (unsigned probe = 0; slot && probe < 4; ++probe) {
        zgm_fit fit = fit_hole(pool, slot, request, before);
        if (fit.hole)
            return fit;
        slot = zgm_at(pool, slot)->link_next;
    }
    return (zgm_fit){0};
}

zgm_fit zgm_find_span(const zgm_pool *pool, uint32_t block, const zgm_request *request,
                     uint64_t before)
{
    const zgm_block *slab = zgm_slab(pool, block);
    zgm_bin bin = zgm_bin_of(request->size);
    for (unsigned probe = 0; probe < 4; ++probe) {
        uint32_t head = first_hole(slab, bin);
        if (!head)
            return (zgm_fit){0};
        zgm_fit fit = probe_bin(pool, head, request, before);
        if (fit.hole)
            return fit;
        bin = next_bin(zgm_bin_of(zgm_at(pool, head)->size));
    }
    uint64_t padded = padded_size(pool, request);
    if (!padded)
        return (zgm_fit){0};
    uint32_t head = first_hole(slab, ceiling_bin(padded));
    return probe_bin(pool, head, request, before);
}

static void split(zgm_pool *pool, uint32_t slot, uint64_t offset, uint64_t size)
{
    zgm_node *node = zgm_at(pool, slot);
    uint32_t part = zgm_take_node(pool);
    zgm_node *hole = zgm_at(pool, part);
    *hole = (zgm_node){ .block = node->block, .offset = offset, .size = size };
    if (offset < node->offset) {
        hole->prev = node->prev;
        hole->next = slot;
    } else {
        hole->prev = slot;
        hole->next = node->next;
    }
    zgm_relink(pool, part);
    zgm_insert_hole(pool, part);
}

uint32_t zgm_take_span(zgm_pool *pool, zgm_fit fit, const zgm_request *request, unsigned state)
{
    zgm_node *node = zgm_at(pool, fit.hole);
    uint64_t start = node->offset;
    uint64_t end = zgm_end(node);
    uint64_t used_end = fit.offset + request->size;
    zgm_unlink_hole(pool, fit.hole);
    node->offset = fit.offset;
    node->size = request->size;
    node->state = state;
    node->alignment = request->alignment;
    node->layout = request->layout;
    node->movable = request->movable;
    if (start < fit.offset)
        split(pool, fit.hole, start, fit.offset - start);
    if (end > used_end)
        split(pool, fit.hole, used_end, end - used_end);
    return fit.hole;
}
