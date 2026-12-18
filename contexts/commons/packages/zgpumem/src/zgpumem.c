/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgm_internal.h"

static zgm_fit find_destination(const zgm_pool *pool, const zgm_node *source,
                                const zgm_request *request)
{
    uint32_t type = zgm_slab(pool, source->block)->type;
    for (uint32_t i = 0; i < source->block; ++i) {
        if (!pool->blocks[i].size || pool->blocks[i].type != type)
            continue;
        uint64_t before = i + 1 == source->block ? source->offset : UINT64_MAX;
        zgm_fit fit = zgm_find_span(pool, i + 1, request, before);
        if (fit.hole)
            return fit;
    }
    return (zgm_fit){0};
}

static zgm_move_cmd describe_move(const zgm_pool *pool, uint32_t slot)
{
    const zgm_node *from = zgm_at(pool, slot);
    const zgm_node *to = zgm_at(pool, from->peer);
    return (zgm_move_cmd){
        .alloc_id = { slot, from->serial }, .src_block = from->block, .dst_block = to->block,
        .src_offset = from->offset, .dst_offset = to->offset, .size = from->size,
        .ticket = from->ticket
    };
}

static bool reserve_move(zgm_pool *pool, uint32_t slot, uint64_t budget, zgm_move_cmd *move)
{
    zgm_node *from = zgm_at(pool, slot);
    if (from->state != ZGM_LIVE || !from->movable || from->size > budget)
        return false;
    zgm_request request = {
        .size = from->size, .alignment = from->alignment, .layout = from->layout,
        .movable = true
    };
    zgm_fit fit = find_destination(pool, from, &request);
    if (!fit.hole)
        return false;
    uint32_t dest = zgm_take_span(pool, fit, &request, ZGM_RESERVED);
    from->state = ZGM_MOVING;
    from->peer = dest;
    from->ticket = ++pool->serial;
    zgm_at(pool, dest)->peer = slot;
    zgm_at(pool, dest)->ticket = from->ticket;
    *move = describe_move(pool, slot);
    return true;
}

size_t zgm_plan_moves(zgm_pool *pool, uint64_t byte_budget, uint32_t scan_limit,
                      zgm_move_cmd *moves, size_t capacity)
{
    if (!moves)
        return 0;
    if (scan_limit > pool->node_count)
        scan_limit = pool->node_count;
    size_t count = 0;
    for (uint32_t scanned = 0; scanned < scan_limit && count < capacity &&
         byte_budget && pool->serial < UINT64_MAX; ++scanned) {
        uint32_t slot = pool->cursor ? pool->cursor : pool->node_count;
        pool->cursor = slot - 1;
        if (reserve_move(pool, slot, byte_budget, &moves[count])) {
            byte_budget -= moves[count].size;
            ++count;
        }
    }
    return count;
}

static void fix_adjacent(zgm_node *node, uint32_t from, uint32_t to)
{
    if (node->prev == from)
        node->prev = to;
    if (node->next == from)
        node->next = to;
}

static void commit_move(zgm_pool *pool, uint32_t source, uint32_t dest)
{
    zgm_node *from = zgm_at(pool, source);
    zgm_node *to = zgm_at(pool, dest);
    zgm_node old = *from;
    *from = *to;
    *to = old;
    fix_adjacent(from, source, dest);
    fix_adjacent(to, dest, source);
    zgm_relink(pool, source);
    zgm_relink(pool, dest);
    from->serial = old.serial;
    to->serial = 0;
}

static bool matches_move(const zgm_move_cmd *expected, const zgm_move_cmd *move)
{
    return move->ticket == expected->ticket && move->size == expected->size &&
           move->src_block == expected->src_block && move->src_offset == expected->src_offset &&
           move->dst_block == expected->dst_block && move->dst_offset == expected->dst_offset;
}

bool zgm_finish_move(zgm_pool *pool, const zgm_move_cmd *move, bool commit)
{
    if (!move)
        return false;
    uint32_t slot = zgm_handle_slot(pool, move->alloc_id);
    if (!slot || zgm_at(pool, slot)->state != ZGM_MOVING)
        return false;
    zgm_move_cmd expected = describe_move(pool, slot);
    if (!matches_move(&expected, move))
        return false;
    zgm_node *from = zgm_at(pool, slot);
    uint32_t dest = from->peer;
    if (commit)
        commit_move(pool, slot, dest);
    from->state = ZGM_LIVE;
    from->peer = 0;
    from->ticket = 0;
    zgm_release_span(pool, dest);
    return true;
}

static void measure_block(const zgm_pool *pool, const zgm_block *block, zgm_stats *stats)
{
    stats->block_bytes += block->size;
    for (uint32_t slot = block->first; slot; slot = zgm_at(pool, slot)->next) {
        const zgm_node *node = zgm_at(pool, slot);
        switch (node->state) {
        case ZGM_HOLE:
            stats->free_bytes += node->size;
            if (node->size > stats->largest_free)
                stats->largest_free = node->size;
            break;
        case ZGM_RESERVED:
            stats->reserved_bytes += node->size;
            break;
        default:
            ++stats->outstanding;
            stats->moves += node->state == ZGM_MOVING;
            stats->deferred += node->state == ZGM_DEFERRED;
            break;
        }
    }
}

bool zgm_measure(const zgm_pool *pool, uint32_t block, zgm_stats *stats)
{
    if (!stats || (block && !zgm_active_block(pool, block)))
        return false;
    *stats = (zgm_stats){0};
    if (block)
        measure_block(pool, zgm_slab(pool, block), stats);
    else {
        for (uint32_t i = 0; i < pool->block_count; ++i)
            measure_block(pool, &pool->blocks[i], stats);
    }
    if (stats->free_bytes)
        stats->fragmentation = (double)(stats->free_bytes - stats->largest_free) /
                               (double)stats->free_bytes;
    return true;
}

static bool audit_pair(const zgm_pool *pool, uint32_t slot, const zgm_node *node)
{
    if (!node->peer || node->peer > pool->node_count || !node->ticket ||
        node->ticket > pool->serial || !node->movable)
        return false;
    const zgm_node *peer = zgm_at(pool, node->peer);
    unsigned opposite = node->state == ZGM_MOVING ? ZGM_RESERVED : ZGM_MOVING;
    if (peer->state != opposite || peer->peer != slot || peer->ticket != node->ticket ||
        peer->alignment != node->alignment || peer->size != node->size ||
        peer->layout != node->layout || !zgm_active_block(pool, peer->block))
        return false;
    return zgm_slab(pool, node->block)->type == zgm_slab(pool, peer->block)->type;
}

static bool audit_occupied(const zgm_pool *pool, uint32_t slot, const zgm_node *node)
{
    if (node->state < ZGM_LIVE || node->state > ZGM_RESERVED || !node->alignment ||
        node->offset % node->alignment ||
        (node->layout != ZGM_LINEAR && node->layout != ZGM_NONLINEAR))
        return false;
    if (node->state == ZGM_RESERVED ? node->serial != 0 :
        (!node->serial || node->serial > pool->serial))
        return false;
    if (node->state == ZGM_RESERVED || node->state == ZGM_MOVING)
        return audit_pair(pool, slot, node);
    return !node->peer && !node->ticket;
}

typedef struct {
    uint64_t spans, holes, deferred;
} span_counts;

static bool valid_span(const zgm_node *node, uint32_t block, uint32_t prev,
                       uint64_t end, uint64_t size)
{
    return node->block == block && node->prev == prev && node->offset == end &&
           node->size && node->size <= size - end;
}

static bool audit_spans(const zgm_pool *pool, uint32_t block, span_counts *counts)
{
    const zgm_block *slab = zgm_slab(pool, block);
    const zgm_node *last_resource = NULL;
    uint64_t end = 0;
    uint32_t prev = 0;
    bool last_hole = false;
    for (uint32_t slot = slab->first; slot; slot = zgm_at(pool, slot)->next) {
        if (slot > pool->node_count || ++counts->spans > pool->node_count)
            return false;
        const zgm_node *node = zgm_at(pool, slot);
        if (!valid_span(node, block, prev, end, slab->size))
            return false;
        if (node->state == ZGM_HOLE) {
            if (last_hole || node->serial || node->peer || node->ticket)
                return false;
            ++counts->holes;
        } else {
            if (!audit_occupied(pool, slot, node) ||
                (last_resource && zgm_conflict(last_resource, node, pool->granularity)))
                return false;
            last_resource = node;
            counts->deferred += node->state == ZGM_DEFERRED;
        }
        last_hole = node->state == ZGM_HOLE;
        prev = slot;
        end = zgm_end(node);
    }
    return end == slab->size;
}

static bool audit_bin(const zgm_pool *pool, uint32_t block, zgm_bin bin, uint64_t *remaining)
{
    const zgm_block *slab = zgm_slab(pool, block);
    uint32_t prev = 0;
    for (uint32_t slot = slab->bins[bin.row][bin.col]; slot; slot = zgm_at(pool, slot)->link_next) {
        if (slot > pool->node_count || !*remaining)
            return false;
        const zgm_node *node = zgm_at(pool, slot);
        if (node->state != ZGM_HOLE || node->block != block || node->link_prev != prev)
            return false;
        zgm_bin mapped = zgm_bin_of(node->size);
        if (mapped.row != bin.row || mapped.col != bin.col)
            return false;
        --*remaining;
        prev = slot;
    }
    return true;
}

static bool audit_bins(const zgm_pool *pool, uint32_t block, uint64_t remaining)
{
    const zgm_block *slab = zgm_slab(pool, block);
    uint64_t rows = 0;
    for (unsigned row = 0; row < ZGM_TLSF_ROWS; ++row) {
        unsigned cols = 0;
        for (unsigned col = 0; col < ZGM_TLSF_COLS; ++col) {
            if (slab->bins[row][col]) {
                cols |= 1u << col;
                if (!audit_bin(pool, block, (zgm_bin){ row, col }, &remaining))
                    return false;
            }
        }
        if (cols != slab->cols[row])
            return false;
        if (cols)
            rows |= UINT64_C(1) << row;
    }
    return rows == slab->rows && !remaining;
}

static bool audit_chain(const zgm_pool *pool, uint32_t head, unsigned state, uint64_t remaining)
{
    uint64_t fence = pool->completed;
    for (uint32_t slot = head; slot; slot = zgm_at(pool, slot)->link_next) {
        if (slot > pool->node_count || !remaining)
            return false;
        const zgm_node *node = zgm_at(pool, slot);
        if (node->state != state || (state == ZGM_SPARE && node->serial))
            return false;
        if (state == ZGM_DEFERRED) {
            if (node->fence < fence || node->fence <= pool->completed)
                return false;
            fence = node->fence;
        }
        --remaining;
    }
    return !remaining;
}

static bool audit_heaps(const zgm_pool *pool, const uint64_t by_type[ZGM_MAX_TYPES])
{
    for (uint32_t type = 0; type < pool->type_count; ++type) {
        if (pool->types[type].heap >= pool->heap_count)
            return false;
    }
    for (uint32_t heap = 0; heap < pool->heap_count; ++heap) {
        uint64_t sum = 0;
        for (uint32_t type = 0; type < pool->type_count; ++type) {
            if (pool->types[type].heap == heap)
                sum += by_type[type];
        }
        if (sum != pool->heaps[heap].committed || sum > pool->heaps[heap].budget)
            return false;
    }
    return true;
}

static bool audit_pool(const zgm_pool *pool)
{
    return pool && pool->nodes && pool->node_count && pool->blocks && pool->block_count &&
           pool->heaps && pool->heap_count && pool->types && pool->type_count &&
           pool->type_count <= ZGM_MAX_TYPES && pool->granularity && pool->cursor < pool->node_count;
}

bool zgm_verify_integrity(const zgm_pool *pool)
{
    if (!audit_pool(pool))
        return false;
    span_counts counts = {0};
    uint64_t by_type[ZGM_MAX_TYPES] = {0};
    uint64_t bytes = 0;
    for (uint32_t i = 0; i < pool->block_count; ++i) {
        const zgm_block *slab = &pool->blocks[i];
        if (slab->type >= pool->type_count || slab->size > UINT64_MAX - bytes)
            return false;
        uint64_t prior_holes = counts.holes;
        if (!audit_spans(pool, i + 1, &counts) ||
            !audit_bins(pool, i + 1, counts.holes - prior_holes))
            return false;
        bytes += slab->size;
        by_type[slab->type] += slab->size;
    }
    return bytes == pool->committed && audit_heaps(pool, by_type) &&
           audit_chain(pool, pool->spare, ZGM_SPARE, pool->node_count - counts.spans) &&
           audit_chain(pool, pool->deferred, ZGM_DEFERRED, counts.deferred);
}
