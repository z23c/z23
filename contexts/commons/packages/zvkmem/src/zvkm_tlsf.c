/* SPDX-License-Identifier: Apache-2.0 */
#include "zvkm_internal.h"

#include <stdbit.h>
#include <string.h>

struct bin { unsigned first, second; };

static struct bin size_bin(uint64_t size)
{
    unsigned first = stdc_bit_width(size) - 1;
    if (first < 4)
        return (struct bin){first, (unsigned)(size - (UINT64_C(1) << first))};
    return (struct bin){first, (unsigned)(size >> (first - 4)) - ZVKM_SLI};
}

static void insert_bin(struct zvkm_block *block, uint32_t index)
{
    struct zvkm_node *node = &block->nodes[index];
    struct bin bin = size_bin(node->size);
    uint32_t *head = &block->heads[bin.first][bin.second];
    node->list_prev = ZVKM_NONE;
    node->list_next = *head;
    if (*head != ZVKM_NONE)
        block->nodes[*head].list_prev = index;
    *head = index;
    block->sl_bitmap[bin.first] |= UINT32_C(1) << bin.second;
    block->fl_bitmap |= UINT64_C(1) << bin.first;
}

static void remove_bin(struct zvkm_block *block, uint32_t index)
{
    struct zvkm_node *node = &block->nodes[index];
    struct bin bin = size_bin(node->size);
    uint32_t *head = &block->heads[bin.first][bin.second];
    if (node->list_prev == ZVKM_NONE)
        *head = node->list_next;
    else
        block->nodes[node->list_prev].list_next = node->list_next;
    if (node->list_next != ZVKM_NONE)
        block->nodes[node->list_next].list_prev = node->list_prev;
    if (*head != ZVKM_NONE)
        return;
    block->sl_bitmap[bin.first] &= ~(UINT32_C(1) << bin.second);
    if (!block->sl_bitmap[bin.first])
        block->fl_bitmap &= ~(UINT64_C(1) << bin.first);
}

static uint32_t take_spare(struct zvkm_block *block)
{
    uint32_t index = block->available;
    block->available = block->nodes[index].list_next;
    --block->spare_count;
    return index;
}

static void return_spare(struct zvkm_block *block, uint32_t index)
{
    struct zvkm_node *node = &block->nodes[index];
    if (node->generation == ZCONTRACT_GENERATION_MAX)
        return;
    node->list_next = block->available;
    block->available = index;
    ++block->spare_count;
}

static void link_range(struct zvkm_block *block, uint32_t index,
                       uint32_t prev, uint32_t next)
{
    block->nodes[index].prev = prev;
    block->nodes[index].next = next;
    if (prev == ZVKM_NONE)
        block->first = index;
    else
        block->nodes[prev].next = index;
    if (next != ZVKM_NONE)
        block->nodes[next].prev = index;
}

bool zvkm_block_init(struct zvkm_block *block, struct zvkm_node *nodes,
                     uint32_t node_cap, uint64_t block_size,
                     uint64_t buffer_image_granularity)
{
    size_t bytes;
    if (!node_cap || !block_size || !zvkm_power2(buffer_image_granularity) ||
        !zvkm_node_bytes(node_cap, &bytes))
        return false;
    const struct zvkm_span spans[] = {{block, sizeof *block}, {nodes, bytes}};
    if (!zvkm_disjoint(spans, 2))
        return false;
    *block = (struct zvkm_block){
        .nodes = nodes, .block_size = block_size,
        .buffer_image_granularity = buffer_image_granularity, .node_cap = node_cap,
        .available = node_cap == 1 ? ZVKM_NONE : 1, .spare_count = node_cap - 1
    };
    memset(block->heads, 0xff, sizeof block->heads);
    memset(nodes, 0, bytes);
    for (uint32_t i = 1; i < node_cap; ++i)
        nodes[i].list_next = (i + 1 == node_cap) ? ZVKM_NONE : i + 1;
    nodes[0].size = block_size;
    link_range(block, 0, ZVKM_NONE, ZVKM_NONE);
    insert_bin(block, 0);
    return true;
}

struct request {
    uint64_t size, alignment;
    enum zvkm_resource_kind kind;
};

static bool different(const struct zvkm_block *block, uint32_t index,
                      enum zvkm_resource_kind kind)
{
    return index != ZVKM_NONE && block->nodes[index].kind != kind;
}

static bool fit(const struct zvkm_block *block, uint32_t index,
                struct request req, uint64_t *offset)
{
    const struct zvkm_node *node = &block->nodes[index];
    uint64_t end = node->offset + node->size;
    uint64_t granularity = block->buffer_image_granularity;
    uint64_t start;
    if (!zvkm_after(node->offset, req.alignment, granularity,
                    different(block, node->prev, req.kind), &start))
        return false;

    uint64_t limit = end;
    if (different(block, node->next, req.kind))
        limit &= ~(granularity - 1);
    if (start > limit || req.size > limit - start)
        return false;

    unsigned slots = (unsigned)(node->generation == ZCONTRACT_GENERATION_MAX);
    unsigned needed = slots + (unsigned)(start != node->offset) +
                      (unsigned)(start + req.size != end);
    if (needed > block->spare_count) {
        uint64_t last = end - req.size;
        if (limit != end || (last & (req.alignment - 1)) ||
            slots + 1 > block->spare_count)
            return false;
        start = last;
    }
    *offset = start;
    return true;
}

static uint32_t search_bin(const struct zvkm_block *block, uint32_t index,
                           struct request req, uint64_t *offset)
{
    for (unsigned probe = 0; probe < ZVKM_SLI && index != ZVKM_NONE; ++probe) {
        if (fit(block, index, req, offset))
            return index;
        index = block->nodes[index].list_next;
    }
    return ZVKM_NONE;
}

static uint32_t search_row(const struct zvkm_block *block, unsigned first,
                           uint32_t mask, struct request req, uint64_t *offset)
{
    while (mask) {
        unsigned second = stdc_trailing_zeros(mask);
        uint32_t index = search_bin(block, block->heads[first][second], req, offset);
        if (index != ZVKM_NONE)
            return index;
        mask &= mask - 1;
    }
    return ZVKM_NONE;
}

/* A fixed probe budget per size class keeps lookup independent of pool size. */
static uint32_t find_fit(const struct zvkm_block *block, struct request req,
                         uint64_t *offset)
{
    struct bin low = size_bin(req.size);
    uint32_t mask = block->sl_bitmap[low.first] & (UINT32_MAX << low.second);
    uint32_t index = search_row(block, low.first, mask, req, offset);
    uint64_t rows = block->fl_bitmap & ((UINT64_MAX << low.first) << 1);
    while (index == ZVKM_NONE && rows) {
        unsigned first = stdc_trailing_zeros(rows);
        index = search_row(block, first, block->sl_bitmap[first], req, offset);
        rows &= rows - 1;
    }
    return index;
}

static void split_range(struct zvkm_block *block, uint32_t prev, uint32_t next,
                        uint64_t offset, uint64_t size)
{
    uint32_t index = take_spare(block);
    struct zvkm_node *node = &block->nodes[index];
    node->offset = offset;
    node->size = size;
    node->live = false;
    link_range(block, index, prev, next);
    insert_bin(block, index);
}

static uint32_t claim_range(struct zvkm_block *block, uint32_t index,
                            struct request req, uint64_t offset)
{
    const struct zvkm_node old = block->nodes[index];
    uint64_t end = old.offset + old.size;
    remove_bin(block, index);
    if (old.generation == ZCONTRACT_GENERATION_MAX)
        index = take_spare(block);
    struct zvkm_node *node = &block->nodes[index];
    node->offset = offset;
    node->size = req.size;
    node->alignment = req.alignment;
    node->kind = req.kind;
    node->live = true;
    ++node->generation;
    link_range(block, index, old.prev, old.next);
    if (offset != old.offset)
        split_range(block, old.prev, index, old.offset, offset - old.offset);
    if (offset + req.size != end)
        split_range(block, index, old.next, offset + req.size, end - offset - req.size);
    block->used_bytes += req.size;
    ++block->live_allocations;
    return index;
}

bool zvkm_alloc(struct zvkm_block *block, uint64_t size, uint64_t alignment,
                enum zvkm_resource_kind kind, struct zvkm_allocation *out)
{
    const struct zvkm_span output = {out, sizeof *out};
    if (!size || !zvkm_power2(alignment) || !zvkm_kind_valid(kind) ||
        !zvkm_block_outputs(block, &output, 1))
        return false;
    struct request req = {size, alignment, kind};
    uint64_t offset;
    uint32_t index = find_fit(block, req, &offset);
    if (index == ZVKM_NONE)
        return false;
    index = claim_range(block, index, req, offset);
    *out = (struct zvkm_allocation){offset, size, zvkm_handle(block, index)};
    return true;
}

static bool vacant(const struct zvkm_block *block, uint32_t index)
{
    return index != ZVKM_NONE && !block->nodes[index].live;
}

static uint32_t coalesce(struct zvkm_block *block, uint32_t index)
{
    struct zvkm_node *node = &block->nodes[index];
    uint32_t prev = node->prev, next = node->next;
    if (vacant(block, prev)) {
        remove_bin(block, prev);
        node->offset = block->nodes[prev].offset;
        node->size += block->nodes[prev].size;
        prev = block->nodes[prev].prev;
        return_spare(block, node->prev);
    }
    if (vacant(block, next)) {
        remove_bin(block, next);
        node->size += block->nodes[next].size;
        next = block->nodes[next].next;
        return_spare(block, node->next);
    }
    link_range(block, index, prev, next);
    return index;
}

bool zvkm_free(struct zvkm_block *block, zcontract_handle handle)
{
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (!zvkm_block_outputs(block, nullptr, 0) ||
        parts.type_tag != ZVKM_HANDLE_TAG || parts.index >= block->node_cap)
        return false;
    struct zvkm_node *node = &block->nodes[parts.index];
    if (!node->live || !parts.generation || parts.generation != node->generation)
        return false;
    block->used_bytes -= node->size;
    --block->live_allocations;
    node->live = false;
    insert_bin(block, coalesce(block, parts.index));
    return true;
}
