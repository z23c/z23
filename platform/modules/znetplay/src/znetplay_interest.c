/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Bounded, deterministic entity selection for replication. */

#include "znetplay/znetplay.h"

struct znetplay_u128 {
    uint64_t hi;
    uint64_t lo;
};

static struct znetplay_u128 u128_add_u64(struct znetplay_u128 a, uint64_t b)
{
    uint64_t lo = a.lo + b;
    uint64_t carry = (lo < a.lo) ? 1u : 0u;
    struct znetplay_u128 out = {.hi = a.hi + carry, .lo = lo};
    return out;
}

static struct znetplay_u128 dist_sq_mm2(const int32_t viewer[3],
                                        const int32_t pos[3])
{
    struct znetplay_u128 sum = {0u, 0u};
    for (size_t k = 0; k < 3u; ++k) {
        int64_t d = (int64_t)pos[k] - (int64_t)viewer[k];
        uint64_t mag = (uint64_t)(d < 0 ? -d : d);
        sum = u128_add_u64(sum, mag * mag);
    }
    return sum;
}

struct interest_rank {
    size_t idx;
    uint64_t dist_lo;
    uint32_t priority_dist_hi;
    uint32_t entity_id;
};

static bool interest_better(const struct interest_rank *a,
                            const struct interest_rank *b, bool by_id)
{
    if (by_id && a->entity_id != b->entity_id)
        return a->entity_id < b->entity_id;
    if (a->priority_dist_hi != b->priority_dist_hi)
        return a->priority_dist_hi < b->priority_dist_hi;
    if (a->dist_lo != b->dist_lo) return a->dist_lo < b->dist_lo;
    if (a->entity_id != b->entity_id) return a->entity_id < b->entity_id;
    /* Stable rank ties favor the earlier input. ID ordering keeps the
     * complete rank order within each group of equal IDs. */
    return a->idx < b->idx;
}

static void sift_down(struct interest_rank *heap, size_t count, size_t pos,
                      struct interest_rank rank, bool by_id)
{
    while (pos < count / 2u) {
        size_t child = 2u * pos + 1u;
        if (child + 1u < count &&
            interest_better(&heap[child], &heap[child + 1u], by_id))
            child++;
        if (!interest_better(&rank, &heap[child], by_id)) break;
        heap[pos] = heap[child];
        pos = child;
    }
    heap[pos] = rank;
}

static void heapify(struct interest_rank *heap, size_t count, bool by_id)
{
    for (size_t i = count / 2u; i > 0u; --i)
        sift_down(heap, count, i - 1u, heap[i - 1u], by_id);
}

static size_t select_interest(const struct znetplay_interest_item *items,
                              size_t item_count,
                              const struct znetplay_interest_config *cfg,
                              struct interest_rank *heap, size_t limit)
{
    size_t kept = 0u;
    bool ranked = false;
    for (size_t i = 0u; i < item_count; ++i) {
        struct znetplay_u128 d2 =
            dist_sq_mm2(cfg->viewer_pos_mm, items[i].state.pos_mm);
        if (cfg->max_dist_sq_mm2 > 0u &&
            (d2.hi > 0u || d2.lo > cfg->max_dist_sq_mm2))
            continue;
        /* Three squared uint32 magnitudes give a high word of at most 2. */
        struct interest_rank cand = {
            .idx = i,
            .dist_lo = d2.lo,
            .priority_dist_hi = 4u * (UINT16_MAX - items[i].priority) +
                                (uint32_t)d2.hi,
            .entity_id = items[i].state.entity_id,
        };
        if (kept < limit) {
            heap[kept++] = cand;
            continue;
        }
        if (!ranked) {
            heapify(heap, kept, false);
            ranked = true;
        }
        if (interest_better(&cand, &heap[0], false))
            sift_down(heap, kept, 0u, cand, false);
    }
    if (cfg->sort_by_entity_id || !ranked)
        heapify(heap, kept, cfg->sort_by_entity_id);
    return kept;
}

static void write_interest(struct interest_rank *heap, size_t kept, bool by_id,
                           const struct znetplay_interest_item *items,
                           struct znetplay_entity_state *out)
{
    /* Heapsort emits the worst remaining element into the last free slot. */
    while (kept > 0u) {
        --kept;
        out[kept] = items[heap[0].idx].state;
        out[kept].pad = 0u;
        if (kept > 0u) sift_down(heap, kept, 0u, heap[kept], by_id);
    }
}

static enum znetplay_status resolve_interest_limit(
    const struct znetplay_interest_config *cfg, size_t out_cap, size_t *out_k)
{
    bool has_limit = (cfg->max_entities > 0u);
    size_t limit = cfg->max_entities;
    if (cfg->mtu_budget_bytes > 0u) {
        if (cfg->mtu_budget_bytes < ZNETPLAY_HEADER_BYTES)
            return ZNETPLAY_ERR_MTU;
        size_t budget_k =
            (cfg->mtu_budget_bytes - ZNETPLAY_HEADER_BYTES) /
            ZNETPLAY_MAX_RECORD_BYTES;
        if (!has_limit || budget_k < limit) {
            limit = budget_k;
            has_limit = true;
        }
    }
    if (!has_limit || limit > out_cap) limit = out_cap;
    if (limit > ZNETPLAY_INTEREST_MAX_KEEP) return ZNETPLAY_ERR_CAPACITY;
    *out_k = limit;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_filter_interest(
    const struct znetplay_interest_item *items, size_t item_count,
    const struct znetplay_interest_config *cfg,
    struct znetplay_entity_state *out_entities, size_t out_cap,
    size_t *out_count)
{
    if (!cfg || !out_count) return ZNETPLAY_ERR_ARG;
    if ((item_count > 0u && !items) || (out_cap > 0u && !out_entities))
        return ZNETPLAY_ERR_ARG;

    size_t limit = 0u;
    enum znetplay_status rc = resolve_interest_limit(cfg, out_cap, &limit);
    if (rc != ZNETPLAY_OK) return rc;

    size_t kept = 0u;
    if (limit > 0u && item_count > 0u) {
        struct interest_rank heap[ZNETPLAY_INTEREST_MAX_KEEP];
        kept = select_interest(items, item_count, cfg, heap, limit);
        write_interest(heap, kept, cfg->sort_by_entity_id, items, out_entities);
    }
    *out_count = kept;
    return ZNETPLAY_OK;
}
