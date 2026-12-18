/* SPDX-License-Identifier: Apache-2.0 */
#include "zvkm_internal.h"

#include <stdbit.h>

bool zvkm_disjoint(const struct zvkm_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t start = (uintptr_t)spans[i].data;
        size_t bytes = spans[i].bytes;
        if (!bytes)
            continue;
        if (!spans[i].data || bytes > UINTPTR_MAX - start)
            return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t other = (uintptr_t)spans[j].data;
            size_t other_bytes = spans[j].bytes;
            if (other_bytes && start < other + other_bytes && other < start + bytes)
                return false;
        }
    }
    return true;
}

bool zvkm_node_bytes(uint32_t cap, size_t *out)
{
    if (cap && SIZE_MAX / cap < sizeof(struct zvkm_node))
        return false;
    *out = (size_t)cap * sizeof(struct zvkm_node);
    return true;
}

bool zvkm_block_outputs(const struct zvkm_block *block,
                        const struct zvkm_span *outputs, size_t count)
{
    const struct zvkm_span header = {block, sizeof *block};
    if (!zvkm_disjoint(&header, 1) || !block->nodes || !block->node_cap ||
        !block->block_size || !zvkm_power2(block->buffer_image_granularity))
        return false;
    size_t bytes;
    if (!zvkm_node_bytes(block->node_cap, &bytes))
        return false;
    struct zvkm_span spans[5] = {header, {block->nodes, bytes}};
    for (size_t i = 0; i < count; ++i)
        spans[2 + i] = outputs[i];
    return zvkm_disjoint(spans, 2 + count);
}

static uint64_t largest_range(const struct zvkm_block *block)
{
    if (!block->fl_bitmap)
        return 0;
    unsigned first = stdc_bit_width(block->fl_bitmap) - 1;
    unsigned second = stdc_bit_width(block->sl_bitmap[first]) - 1;
    uint64_t largest = 0;
    for (uint32_t i = block->heads[first][second]; i != ZVKM_NONE;
         i = block->nodes[i].list_next)
        largest = zvkm_max(largest, block->nodes[i].size);
    return largest;
}

bool zvkm_block_stats(const struct zvkm_block *block, struct zvkm_stats *out)
{
    const struct zvkm_span output = {out, sizeof *out};
    if (!zvkm_block_outputs(block, &output, 1))
        return false;
    uint64_t free_bytes = block->block_size - block->used_bytes;
    uint64_t largest = largest_range(block);
    *out = (struct zvkm_stats){
        .used_bytes = block->used_bytes, .free_bytes = free_bytes,
        .largest_free_block = largest, .live_allocations = block->live_allocations,
        .fragmentation_ratio = free_bytes ? (double)(free_bytes - largest) / (double)free_bytes : 0
    };
    return true;
}

static size_t plan_moves(const struct zvkm_block *block, struct zvkm_move *moves)
{
    size_t count = 0;
    uint64_t end = 0;
    enum zvkm_resource_kind previous = ZVKM_LINEAR;
    for (uint32_t i = block->first; i != ZVKM_NONE; i = block->nodes[i].next) {
        const struct zvkm_node *node = &block->nodes[i];
        if (!node->live)
            continue;
        uint64_t dst;
        bool fits = zvkm_after(end, node->alignment, block->buffer_image_granularity,
                               previous != node->kind, &dst);
        if (fits && dst <= node->offset && node->size <= node->offset - dst) {
            if (moves)
                moves[count] = (struct zvkm_move){node->offset, dst, node->size, zvkm_handle(block, i)};
            ++count;
        } else {
            dst = node->offset;
        }
        end = dst + node->size;
        previous = node->kind;
    }
    return count;
}

bool zvkm_plan_defrag(const struct zvkm_block *block, struct zvkm_move *moves,
                      size_t capacity, size_t *out_count)
{
    if (capacity > SIZE_MAX / sizeof *moves)
        return false;
    const struct zvkm_span outputs[] = {
        {moves, capacity * sizeof *moves}, {out_count, sizeof *out_count}
    };
    if (!zvkm_block_outputs(block, outputs, 2))
        return false;
    size_t count = plan_moves(block, nullptr);
    if (count > capacity)
        return false;
    if (count)
        plan_moves(block, moves);
    *out_count = count;
    return true;
}

static void hash_u64(struct zcontract_digest *hash, uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i) {
        bytes[i] = (unsigned char)(value & 0xffu);
        value >>= 8;
    }
    zcontract_digest_update(hash, bytes, sizeof bytes);
}

static void hash_block(struct zcontract_digest *hash, const struct zvkm_block *block)
{
    hash_u64(hash, block->block_size);
    hash_u64(hash, block->buffer_image_granularity);
    hash_u64(hash, block->node_cap);
    hash_u64(hash, block->available);
    for (uint32_t i = 0; i < block->node_cap; ++i)
        hash_u64(hash, block->nodes[i].generation);
    for (uint32_t i = block->available; i != ZVKM_NONE; i = block->nodes[i].list_next)
        hash_u64(hash, i);
    for (uint32_t i = block->first; i != ZVKM_NONE; i = block->nodes[i].next) {
        const struct zvkm_node *node = &block->nodes[i];
        hash_u64(hash, i);
        hash_u64(hash, node->offset);
        hash_u64(hash, node->size);
        hash_u64(hash, node->live ? node->alignment : 0);
        hash_u64(hash, node->live ? (uint64_t)node->kind + 1 : 0);
        hash_u64(hash, node->live ? 0 : node->list_next);
    }
}

bool zvkm_block_digest(const struct zvkm_block *block,
                       const struct zvkm_alias_plan *plan,
                       const struct zvkm_placement *placements, size_t count,
                       uint64_t *out)
{
    if ((!plan && (placements || count)) || count > SIZE_MAX / sizeof *placements)
        return false;
    const struct zvkm_span spans[] = {
        {plan, plan ? sizeof *plan : 0}, {placements, count * sizeof *placements},
        {out, sizeof *out}
    };
    if (!zvkm_block_outputs(block, spans, 3))
        return false;
    struct zcontract_digest hash;
    zcontract_digest_init(&hash);
    hash_block(&hash, block);
    hash_u64(&hash, plan != nullptr);
    if (plan) {
        hash_u64(&hash, plan->total_heap_bytes);
        hash_u64(&hash, count);
        for (size_t i = 0; i < count; ++i) {
            hash_u64(&hash, placements[i].id);
            hash_u64(&hash, placements[i].offset);
        }
    }
    *out = zcontract_digest_finish(&hash);
    return true;
}
