/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "validation/txmempool.h"
#include "validation/contextual_check_tx.h"
#include "core/serialize.h"
#include "util/log_macros.h"
#include <stdlib.h>
#include <string.h>
#include "util/safe_alloc.h"

/* Post-add hook (registered by engine/services/mempool_limits).
 * Simple scalar — no lock needed, adds race at most with
 * unregister which happens only at shutdown. */
static tx_mempool_post_add_hook_fn g_post_add_hook = NULL;

void tx_mempool_set_post_add_hook(tx_mempool_post_add_hook_fn fn)
{
    g_post_add_hook = fn;
}

/* --- mempool_entry --- */

void mempool_entry_init(struct mempool_entry *e, const struct transaction *tx,
                        int64_t fee, int64_t time, double priority,
                        unsigned int height, bool pool_has_no_inputs_of,
                        bool spends_coinbase, uint32_t branch_id)
{
    transaction_copy(&e->tx, tx);
    e->fee = fee;
    e->time = time;
    e->priority = priority;
    e->height = height;
    e->had_no_deps = pool_has_no_inputs_of;
    e->spends_coinbase = spends_coinbase;
    e->ancestor_depth = 0;
    e->branch_id = branch_id;

    struct byte_stream s;
    stream_init(&s, 512);
    transaction_serialize_wire(&e->tx, &s);
    e->tx_size = s.size;
    stream_free(&s);

    e->mod_size = e->tx_size;
    for (size_t i = 0; i < tx->num_vin; i++) {
        size_t offset = 41 + (tx->vin[i].script_sig.size < 110 ? 0 :
                               tx->vin[i].script_sig.size - 110);
        if (e->mod_size > offset)
            e->mod_size -= offset;
    }
}

void mempool_entry_free(struct mempool_entry *e)
{
    transaction_free(&e->tx);
}

double mempool_entry_get_priority(const struct mempool_entry *e,
                                   unsigned int current_height)
{
    int64_t value_in = transaction_get_value_out(&e->tx) + e->fee;
    double delta = ((double)(current_height - e->height) * (double)value_in) /
                   (double)e->mod_size;
    return e->priority + delta;
}

/* --- outpoint hash map --- */

static uint32_t outpoint_hash(const struct outpoint *op, size_t cap)
{
    uint32_t h;
    memcpy(&h, op->hash.data, 4);
    h ^= op->n * 2654435761u;
    return h % (uint32_t)cap;
}

static struct outpoint_map_entry *outpoint_find(struct outpoint_map_entry *map,
                                                 size_t cap,
                                                 const struct outpoint *key)
{
    uint32_t idx = outpoint_hash(key, cap);
    for (size_t i = 0; i < cap; i++) {
        size_t pos = (idx + i) % cap;
        if (!map[pos].used)
            return NULL;
        if (uint256_eq(&map[pos].key.hash, &key->hash) &&
            map[pos].key.n == key->n)
            return &map[pos];
    }
    return NULL;
}

/* Insert (or update) one outpoint→inpoint mapping. On a successful
 * insert into a previously-empty slot, *added (if non-NULL) is set to
 * true so the caller can maintain a live-occupancy counter; on an
 * update of an existing key it is set to false. Returns false only if
 * the table is genuinely full (no empty slot found on the probe
 * chain) — callers MUST check the return so saturation surfaces
 * loudly instead of silently dropping the double-spend tracking
 * entry. With grow-before-insert maintaining load < 0.7, the full
 * case is unreachable in normal operation. */
static bool outpoint_insert(struct outpoint_map_entry *map, size_t cap,
                              const struct outpoint *key,
                              const struct inpoint *value,
                              bool *added)
{
    uint32_t idx = outpoint_hash(key, cap);
    for (size_t i = 0; i < cap; i++) {
        size_t pos = (idx + i) % cap;
        if (!map[pos].used) {
            map[pos].key = *key;
            map[pos].value = *value;
            map[pos].used = true;
            if (added) *added = true;
            return true;
        }
        if (uint256_eq(&map[pos].key.hash, &key->hash) &&
            map[pos].key.n == key->n) {
            map[pos].value = *value;
            if (added) *added = false;
            return true;
        }
    }
    if (added) *added = false;
    LOG_FAIL("mempool", "outpoint_insert: hash table full (cap=%zu)", cap);
}

/* Grow the outpoint map to `newcap` slots and rehash every live entry.
 * Allocated empty (calloc) so the open-addressing probe chains are
 * rebuilt cleanly from scratch. Returns false (leaving the pool's map
 * untouched) on allocation failure — the caller treats that as a hard
 * insert failure rather than silently continuing with a saturated map. */
static bool outpoint_map_grow(struct tx_mempool *pool, size_t newcap)
{
    struct outpoint_map_entry *newmap =
        zcl_calloc(newcap, sizeof(*newmap), "mempool_next_tx_grow");
    if (!newmap)
        LOG_FAIL("mempool", "outpoint_map_grow: calloc failed for %zu slots", newcap);

    for (size_t i = 0; i < pool->next_tx_cap; i++) {
        if (!pool->next_tx[i].used)
            continue;
        if (!outpoint_insert(newmap, newcap, &pool->next_tx[i].key,
                             &pool->next_tx[i].value, NULL)) {
            /* Should be impossible: newcap > live count. Bail loudly
             * without corrupting the existing map. */
            free(newmap);
            LOG_FAIL("mempool", "outpoint_map_grow: rehash overflow (newcap=%zu)", newcap);
        }
    }

    free(pool->next_tx);
    pool->next_tx = newmap;
    pool->next_tx_cap = newcap;
    return true;
}

/* Remove one outpoint mapping (no-op if absent). Returns true iff a
 * live entry was actually removed, so the caller can decrement its
 * live-occupancy counter. The reinserts that repair the linear-probe
 * chain relocate already-live entries within the same map, so they do
 * not change occupancy and the map can never be full during this
 * fixup (we just freed a slot) — the insert return is therefore safe
 * to assert rather than propagate. */
static bool outpoint_remove(struct outpoint_map_entry *map, size_t cap,
                              const struct outpoint *key)
{
    uint32_t idx = outpoint_hash(key, cap);
    for (size_t i = 0; i < cap; i++) {
        size_t pos = (idx + i) % cap;
        if (!map[pos].used)
            return false;
        if (uint256_eq(&map[pos].key.hash, &key->hash) &&
            map[pos].key.n == key->n) {
            map[pos].used = false;
            /* rehash subsequent entries to fix linear probing chain */
            size_t next = (pos + 1) % cap;
            while (map[next].used) {
                struct outpoint_map_entry tmp = map[next];
                map[next].used = false;
                if (!outpoint_insert(map, cap, &tmp.key, &tmp.value, NULL))
                    LOG_RETURN(true, "mempool",
                               "outpoint_remove: probe-chain reinsert overflow (cap=%zu)", cap);
                next = (next + 1) % cap;
            }
            return true;
        }
    }
    return false;
}

/* --- tx_mempool --- */

void tx_mempool_init(struct tx_mempool *pool, int64_t min_relay_fee)
{
    memset(pool, 0, sizeof(*pool));
    zcl_mutex_init(&pool->cs);
    pool->min_relay_fee = min_relay_fee;

    pool->entries_cap = MEMPOOL_INITIAL_CAP;
    pool->entries = zcl_calloc(pool->entries_cap, sizeof(*pool->entries), "mempool_entries");

    pool->next_tx_cap = OUTPOINT_MAP_CAP;
    pool->next_tx_used = 0;
    pool->next_tx_meta_used = 0;
    pool->next_tx = zcl_calloc(pool->next_tx_cap, sizeof(*pool->next_tx), "mempool_next_tx");

    pool->deltas_cap = PRIORITY_MAP_CAP;
    pool->deltas = zcl_calloc(pool->deltas_cap, sizeof(*pool->deltas), "mempool_deltas");
}

void tx_mempool_free(struct tx_mempool *pool)
{
    for (size_t i = 0; i < pool->num_entries; i++)
        mempool_entry_free(&pool->entries[i]);
    free(pool->entries);
    free(pool->next_tx);
    free(pool->deltas);
    zcl_mutex_destroy(&pool->cs);
}

void tx_mempool_clear(struct tx_mempool *pool)
{
    zcl_mutex_lock(&pool->cs);
    pool->cleared_total += pool->num_entries;
    for (size_t i = 0; i < pool->num_entries; i++)
        mempool_entry_free(&pool->entries[i]);
    pool->num_entries = 0;
    memset(pool->next_tx, 0, pool->next_tx_cap * sizeof(*pool->next_tx));
    pool->next_tx_used = 0;
    pool->next_tx_meta_used = 0;
    pool->total_tx_size = 0;
    pool->txs_updated++;
    zcl_mutex_unlock(&pool->cs);
}

size_t tx_mempool_size(struct tx_mempool *pool)
{
    zcl_mutex_lock(&pool->cs);
    size_t n = pool->num_entries;
    zcl_mutex_unlock(&pool->cs);
    return n;
}

uint64_t tx_mempool_total_size(struct tx_mempool *pool)
{
    zcl_mutex_lock(&pool->cs);
    uint64_t s = pool->total_tx_size;
    zcl_mutex_unlock(&pool->cs);
    return s;
}

void tx_mempool_stats_snapshot(struct tx_mempool *pool,
                               struct tx_mempool_stats *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!pool)
        return;
    zcl_mutex_lock(&pool->cs);
    out->size = pool->num_entries;
    out->bytes = pool->total_tx_size;
    out->added_total = pool->added_total;
    out->removed_direct_total = pool->removed_direct_total;
    out->removed_for_block_total = pool->removed_for_block_total;
    out->removed_for_branch_total = pool->removed_for_branch_total;
    out->cleared_total = pool->cleared_total;
    zcl_mutex_unlock(&pool->cs);
}

unsigned int tx_mempool_txs_updated(struct tx_mempool *pool)
{
    zcl_mutex_lock(&pool->cs);
    unsigned int n = pool->txs_updated;
    zcl_mutex_unlock(&pool->cs);
    return n;
}

void tx_mempool_add_txs_updated(struct tx_mempool *pool, unsigned int n)
{
    zcl_mutex_lock(&pool->cs);
    pool->txs_updated += n;
    zcl_mutex_unlock(&pool->cs);
}

/* Sentinel outpoint.n namespaces inside pool->next_tx (no valid transparent
 * output index can reach UINT32_MAX - 2; coins_from_transaction caps at 65536). */
#define MEMPOOL_OP_SELF       UINT32_MAX
#define MEMPOOL_OP_NF_SPROUT  (UINT32_MAX - 1u)
#define MEMPOOL_OP_NF_SAPLING (UINT32_MAX - 2u)

static int find_entry_by_hash(const struct tx_mempool *pool,
                              const struct uint256 *hash)
{
    if (!pool || !hash || pool->next_tx_cap == 0)
        return -1;
    struct outpoint op = { *hash, MEMPOOL_OP_SELF };
    struct outpoint_map_entry *found =
        outpoint_find((struct outpoint_map_entry *)pool->next_tx,
                      pool->next_tx_cap, &op);
    if (!found || found->value.tx_index >= pool->num_entries)
        return -1;
    return (int)found->value.tx_index;
}

int tx_mempool_find_index_locked(const struct tx_mempool *pool,
                                 const struct uint256 *hash)
{
    return find_entry_by_hash(pool, hash);
}

static bool mempool_nullifier_in_pool_locked(const struct tx_mempool *pool,
                                             uint32_t nf_slot,
                                             const struct uint256 *nf)
{
    struct outpoint op = { *nf, nf_slot };
    return outpoint_find((struct outpoint_map_entry *)pool->next_tx,
                         pool->next_tx_cap, &op) != NULL;
}

static bool mempool_tx_has_conflict_locked(const struct tx_mempool *pool,
                                           const struct transaction *tx)
{
    for (size_t i = 0; i < tx->num_vin; i++) {
        struct outpoint op = { tx->vin[i].prevout.hash, tx->vin[i].prevout.n };
        if (op.n >= MEMPOOL_OP_NF_SAPLING)
            continue;
        if (outpoint_find((struct outpoint_map_entry *)pool->next_tx,
                          pool->next_tx_cap, &op) != NULL)
            return true;
    }
    for (size_t i = 0; i < tx->num_joinsplit; i++) {
        for (size_t j = 0; j < ZC_NUM_JS_INPUTS; j++) {
            if (mempool_nullifier_in_pool_locked(
                    pool, MEMPOOL_OP_NF_SPROUT,
                    &tx->v_joinsplit[i].nullifiers[j]))
                return true;
        }
    }
    for (size_t i = 0; i < tx->num_shielded_spend; i++) {
        if (mempool_nullifier_in_pool_locked(
                pool, MEMPOOL_OP_NF_SAPLING,
                &tx->v_shielded_spend[i].nullifier))
            return true;
    }
    return false;
}

static size_t mempool_entry_map_keys(const struct transaction *tx)
{
    return 1 + tx->num_vin + tx->num_joinsplit * ZC_NUM_JS_INPUTS +
           tx->num_shielded_spend;
}

static void mempool_map_put_key(struct tx_mempool *pool,
                                const struct outpoint *op,
                                struct inpoint ip,
                                size_t *counter)
{
    bool added = false;
    if (!outpoint_insert(pool->next_tx, pool->next_tx_cap, op, &ip, &added)) {
        LOG_WARN("mempool",
                 "outpoint_insert unexpectedly failed (cap=%zu, used=%zu)",
                 pool->next_tx_cap, pool->next_tx_used + pool->next_tx_meta_used);
    } else if (added) {
        (*counter)++;
    }
}

static void mempool_map_del_key(struct tx_mempool *pool,
                                const struct outpoint *op,
                                size_t *counter)
{
    if (outpoint_remove(pool->next_tx, pool->next_tx_cap, op) && *counter > 0)
        (*counter)--;
}

static void mempool_map_update_idx(struct tx_mempool *pool,
                                   const struct outpoint *op,
                                   size_t idx)
{
    struct outpoint_map_entry *found =
        outpoint_find(pool->next_tx, pool->next_tx_cap, op);
    if (found)
        found->value.tx_index = idx;
}

static void mempool_index_entry_keys(struct tx_mempool *pool, size_t idx,
                                     const struct mempool_entry *e)
{
    struct outpoint self_op = { e->tx.hash, MEMPOOL_OP_SELF };
    mempool_map_put_key(pool, &self_op, (struct inpoint){ idx, 0 },
                        &pool->next_tx_meta_used);

    for (size_t i = 0; i < e->tx.num_vin; i++) {
        struct outpoint op = { e->tx.vin[i].prevout.hash, e->tx.vin[i].prevout.n };
        if (op.n >= MEMPOOL_OP_NF_SAPLING)
            continue;
        mempool_map_put_key(pool, &op, (struct inpoint){ idx, (uint32_t)i },
                            &pool->next_tx_used);
    }
    for (size_t i = 0; i < e->tx.num_joinsplit; i++) {
        for (size_t j = 0; j < ZC_NUM_JS_INPUTS; j++) {
            struct outpoint op = {
                e->tx.v_joinsplit[i].nullifiers[j], MEMPOOL_OP_NF_SPROUT
            };
            mempool_map_put_key(pool, &op, (struct inpoint){ idx, 0 },
                                &pool->next_tx_meta_used);
        }
    }
    for (size_t i = 0; i < e->tx.num_shielded_spend; i++) {
        struct outpoint op = {
            e->tx.v_shielded_spend[i].nullifier, MEMPOOL_OP_NF_SAPLING
        };
        mempool_map_put_key(pool, &op, (struct inpoint){ idx, 1 },
                            &pool->next_tx_meta_used);
    }
}

static void mempool_unindex_entry_keys(struct tx_mempool *pool,
                                       const struct mempool_entry *e)
{
    struct outpoint self_op = { e->tx.hash, MEMPOOL_OP_SELF };
    mempool_map_del_key(pool, &self_op, &pool->next_tx_meta_used);

    for (size_t i = 0; i < e->tx.num_vin; i++) {
        struct outpoint op = { e->tx.vin[i].prevout.hash, e->tx.vin[i].prevout.n };
        if (op.n >= MEMPOOL_OP_NF_SAPLING)
            continue;
        mempool_map_del_key(pool, &op, &pool->next_tx_used);
    }
    for (size_t i = 0; i < e->tx.num_joinsplit; i++) {
        for (size_t j = 0; j < ZC_NUM_JS_INPUTS; j++) {
            struct outpoint op = {
                e->tx.v_joinsplit[i].nullifiers[j], MEMPOOL_OP_NF_SPROUT
            };
            mempool_map_del_key(pool, &op, &pool->next_tx_meta_used);
        }
    }
    for (size_t i = 0; i < e->tx.num_shielded_spend; i++) {
        struct outpoint op = {
            e->tx.v_shielded_spend[i].nullifier, MEMPOOL_OP_NF_SAPLING
        };
        mempool_map_del_key(pool, &op, &pool->next_tx_meta_used);
    }
}

static void mempool_reindex_moved_entry(struct tx_mempool *pool, size_t idx)
{
    const struct mempool_entry *moved = &pool->entries[idx];
    struct outpoint self_op = { moved->tx.hash, MEMPOOL_OP_SELF };
    mempool_map_update_idx(pool, &self_op, idx);

    for (size_t i = 0; i < moved->tx.num_vin; i++) {
        struct outpoint op = {
            moved->tx.vin[i].prevout.hash, moved->tx.vin[i].prevout.n
        };
        if (op.n >= MEMPOOL_OP_NF_SAPLING)
            continue;
        mempool_map_update_idx(pool, &op, idx);
    }
    for (size_t i = 0; i < moved->tx.num_joinsplit; i++) {
        for (size_t j = 0; j < ZC_NUM_JS_INPUTS; j++) {
            struct outpoint op = {
                moved->tx.v_joinsplit[i].nullifiers[j], MEMPOOL_OP_NF_SPROUT
            };
            mempool_map_update_idx(pool, &op, idx);
        }
    }
    for (size_t i = 0; i < moved->tx.num_shielded_spend; i++) {
        struct outpoint op = {
            moved->tx.v_shielded_spend[i].nullifier, MEMPOOL_OP_NF_SAPLING
        };
        mempool_map_update_idx(pool, &op, idx);
    }
}

/* If projected occupancy would exceed 70% of next_tx_cap, grow the map.
 * Returns false when growth fails and true otherwise. */
static bool mempool_reserve_outpoint_map(struct tx_mempool *pool,
                                         size_t projected)
{
    if (projected * 10 > pool->next_tx_cap * 7) {
        size_t target = (projected * 4 < OUTPOINT_MAP_CAP)
                        ? (size_t)OUTPOINT_MAP_CAP : projected * 4;
        if (target <= pool->next_tx_cap)
            target = pool->next_tx_cap * 2;
        return outpoint_map_grow(pool, target);
    }
    return true;
}

/* If the entries array is full, double it. Returns NULL only when that
 * realloc fails, and then the pool is left unchanged. */
static struct mempool_entry *mempool_grow_entries_if_full(struct tx_mempool *pool)
{
    if (pool->num_entries < pool->entries_cap)
        return pool->entries != NULL ? pool->entries
                                      : (struct mempool_entry *)(void *)pool;
    size_t newcap = pool->entries_cap * 2;
    struct mempool_entry *tmp = zcl_realloc(pool->entries,
                                             newcap * sizeof(*tmp), "mempool_entries_grow");
    if (tmp == NULL)
        return NULL;
    pool->entries = tmp;
    pool->entries_cap = newcap;
    return tmp;
}

static bool mempool_parents_present_and_depth(
    const struct tx_mempool *pool,
    const struct transaction *tx,
    const struct uint256 *pool_parents,
    size_t num_pool_parents,
    uint16_t *depth_out,
    bool *has_parent_out)
{
    uint16_t max_parent_depth = 0;
    bool has_parent = false;

    for (size_t k = 0; k < num_pool_parents; k++) {
        int pidx = find_entry_by_hash(pool, &pool_parents[k]);
        if (pidx < 0)
            return false;
        has_parent = true;
        if (pool->entries[pidx].ancestor_depth > max_parent_depth)
            max_parent_depth = pool->entries[pidx].ancestor_depth;
    }
    for (size_t i = 0; i < tx->num_vin; i++) {
        int pidx = find_entry_by_hash(pool, &tx->vin[i].prevout.hash);
        if (pidx >= 0) {
            has_parent = true;
            if (pool->entries[pidx].ancestor_depth > max_parent_depth)
                max_parent_depth = pool->entries[pidx].ancestor_depth;
        }
    }
    *has_parent_out = has_parent;
    *depth_out = has_parent
        ? (uint16_t)(max_parent_depth < UINT16_MAX ? max_parent_depth + 1 : UINT16_MAX)
        : 0;
    return true;
}

static enum tx_mempool_add_status tx_mempool_add_internal(
    struct tx_mempool *pool,
    const struct uint256 *hash,
    const struct mempool_entry *entry,
    const struct uint256 *pool_parents,
    size_t num_pool_parents,
    bool enforce_depth)
{
    zcl_mutex_lock(&pool->cs);

    if (find_entry_by_hash(pool, hash) >= 0) {
        zcl_mutex_unlock(&pool->cs);
        return TX_MEMPOOL_ADD_DUPLICATE;
    }
    if (pool->total_tx_size + entry->tx_size > 300 * 1024 * 1024) {
        zcl_mutex_unlock(&pool->cs);
        LOG_WARN("mempool",
                 "mempool full: total_size=%zu + tx_size=%zu exceeds 300MB limit",
                 (size_t)pool->total_tx_size, (size_t)entry->tx_size);
        return TX_MEMPOOL_ADD_ERROR;
    }
    if (mempool_tx_has_conflict_locked(pool, &entry->tx)) {
        zcl_mutex_unlock(&pool->cs);
        return TX_MEMPOOL_ADD_CONFLICT;
    }

    uint16_t depth = 0;
    bool has_parent = false;
    if (!mempool_parents_present_and_depth(pool, &entry->tx, pool_parents,
                                           num_pool_parents, &depth,
                                           &has_parent)) {
        zcl_mutex_unlock(&pool->cs);
        return TX_MEMPOOL_ADD_MISSING_PARENT;
    }
    if (enforce_depth && depth > MEMPOOL_MAX_ANCESTOR_DEPTH) {
        zcl_mutex_unlock(&pool->cs);
        return TX_MEMPOOL_ADD_TOO_LONG_CHAIN;
    }

    size_t projected = pool->next_tx_used + pool->next_tx_meta_used +
                       mempool_entry_map_keys(&entry->tx);
    if (!mempool_reserve_outpoint_map(pool, projected)) {
        zcl_mutex_unlock(&pool->cs);
        LOG_WARN("mempool", "outpoint map grow failed (cap=%zu, projected=%zu)",
                 pool->next_tx_cap, projected);
        return TX_MEMPOOL_ADD_ERROR;
    }

    struct mempool_entry *tmp = mempool_grow_entries_if_full(pool);
    if (!tmp) {
        zcl_mutex_unlock(&pool->cs);
        LOG_WARN("mempool", "realloc failed expanding entries from %zu",
                 pool->entries_cap);
        return TX_MEMPOOL_ADD_ERROR;
    }

    size_t idx = pool->num_entries;
    struct mempool_entry *e = &pool->entries[idx];
    mempool_entry_init(e, &entry->tx, entry->fee, entry->time,
                       entry->priority, entry->height, !has_parent,
                       entry->spends_coinbase, entry->branch_id);
    e->tx.hash = *hash;
    e->ancestor_depth = depth;
    pool->num_entries++;
    pool->added_total++;

    mempool_index_entry_keys(pool, idx, e);
    pool->txs_updated++;
    pool->total_tx_size += entry->tx_size;

    zcl_mutex_unlock(&pool->cs);

    tx_mempool_post_add_hook_fn hook = g_post_add_hook;
    if (hook) hook(pool);

    return TX_MEMPOOL_ADD_OK;
}

enum tx_mempool_add_status tx_mempool_add_with_parents(
    struct tx_mempool *pool,
    const struct uint256 *hash,
    const struct mempool_entry *entry,
    const struct uint256 *pool_parents,
    size_t num_pool_parents)
{
    if (!pool || !hash || !entry)
        return TX_MEMPOOL_ADD_ERROR;
    return tx_mempool_add_internal(pool, hash, entry, pool_parents,
                                   num_pool_parents, true);
}

bool tx_mempool_add_unchecked(struct tx_mempool *pool,
                               const struct uint256 *hash,
                               const struct mempool_entry *entry)
{
    if (!pool || !hash || !entry)
        return false;
    return tx_mempool_add_internal(pool, hash, entry, NULL, 0, false) ==
           TX_MEMPOOL_ADD_OK;
}

bool tx_mempool_exists(const struct tx_mempool *pool,
                        const struct uint256 *hash)
{
    zcl_mutex_lock((zcl_mutex_t *)&pool->cs);
    int idx = find_entry_by_hash(pool, hash);
    zcl_mutex_unlock((zcl_mutex_t *)&pool->cs);
    return idx >= 0;
}

bool tx_mempool_lookup(const struct tx_mempool *pool,
                        const struct uint256 *hash,
                        struct transaction *result)
{
    zcl_mutex_lock((zcl_mutex_t *)&pool->cs);
    int idx = find_entry_by_hash(pool, hash);
    if (idx < 0) {
        zcl_mutex_unlock((zcl_mutex_t *)&pool->cs);
        return false;
    }
    transaction_copy(result, &pool->entries[idx].tx);
    zcl_mutex_unlock((zcl_mutex_t *)&pool->cs);
    return true;
}

static void remove_entry_at(struct tx_mempool *pool, size_t idx)
{
    struct mempool_entry *e = &pool->entries[idx];

    mempool_unindex_entry_keys(pool, e);
    pool->total_tx_size -= e->tx_size;
    mempool_entry_free(e);

    if (idx < pool->num_entries - 1)
        pool->entries[idx] = pool->entries[pool->num_entries - 1];
    pool->num_entries--;
    pool->txs_updated++;

    if (idx < pool->num_entries)
        mempool_reindex_moved_entry(pool, idx);
}

static size_t mempool_remove_recursive_locked(struct tx_mempool *pool,
                                              size_t idx,
                                              uint64_t *counter);

void tx_mempool_remove(struct tx_mempool *pool, const struct uint256 *hash)
{
    zcl_mutex_lock(&pool->cs);
    int idx = find_entry_by_hash(pool, hash);
    if (idx >= 0)
        (void)mempool_remove_recursive_locked(
            pool, (size_t)idx, &pool->removed_direct_total);
    zcl_mutex_unlock(&pool->cs);
}

struct mempool_evicted_tx {
    struct uint256 hash;
    size_t num_vout;
};

static bool mempool_evict_q_push(struct mempool_evicted_tx **q,
                                 struct mempool_evicted_tx *stack_q,
                                 size_t *cap,
                                 size_t *tail,
                                 struct mempool_evicted_tx item)
{
    if (*tail == *cap) {
        size_t new_cap = (*cap) * 2;
        struct mempool_evicted_tx *next = (*q == stack_q)
            ? zcl_malloc(new_cap * sizeof(*next), "mempool_evict_q")
            : zcl_realloc(*q, new_cap * sizeof(*next), "mempool_evict_q");
        if (!next)
            return false;
        if (*q == stack_q)
            memcpy(next, stack_q, (*tail) * sizeof(*next));
        *q = next;
        *cap = new_cap;
    }
    (*q)[(*tail)++] = item;
    return true;
}

/* Remove entry at `idx` and any mempool descendants spending its outputs
 * via a stack-fast-path BFS queue (heap fallback if >256 entries) over the
 * O(1) outpoint map. */
static size_t mempool_remove_recursive_locked(struct tx_mempool *pool,
                                              size_t idx,
                                              uint64_t *counter)
{
    if (idx >= pool->num_entries)
        return 0;

    struct mempool_evicted_tx stack_q[256];
    struct mempool_evicted_tx *q = stack_q;
    size_t cap = 256, head = 0, tail = 0, count = 0;

    q[tail++] = (struct mempool_evicted_tx){
        pool->entries[idx].tx.hash, pool->entries[idx].tx.num_vout
    };
    if (counter) (*counter)++;
    remove_entry_at(pool, idx);
    count++;

    while (head < tail) {
        struct mempool_evicted_tx cur = q[head++];
        for (size_t n = 0; n < cur.num_vout; n++) {
            struct outpoint op = { cur.hash, (uint32_t)n };
            struct outpoint_map_entry *found =
                outpoint_find(pool->next_tx, pool->next_tx_cap, &op);
            if (!found || found->value.tx_index >= pool->num_entries)
                continue;
            size_t cidx = found->value.tx_index;
            struct mempool_evicted_tx child = {
                pool->entries[cidx].tx.hash, pool->entries[cidx].tx.num_vout
            };
            if (counter) (*counter)++;
            remove_entry_at(pool, cidx);
            count++;
            (void)mempool_evict_q_push(&q, stack_q, &cap, &tail, child);
        }
    }
    if (q != stack_q)
        free(q);
    return count;
}

static void mempool_evict_by_key_locked(struct tx_mempool *pool,
                                        const struct outpoint *op)
{
    struct outpoint_map_entry *found =
        outpoint_find(pool->next_tx, pool->next_tx_cap, op);
    if (found && found->value.tx_index < pool->num_entries)
        (void)mempool_remove_recursive_locked(
            pool, found->value.tx_index, &pool->removed_for_block_total);
}

static void mempool_remove_conflicts_locked(struct tx_mempool *pool,
                                            const struct transaction *tx)
{
    if (!tx || transaction_is_coinbase(tx))
        return;
    for (size_t i = 0; i < tx->num_vin; i++) {
        struct outpoint op = { tx->vin[i].prevout.hash, tx->vin[i].prevout.n };
        if (op.n < MEMPOOL_OP_NF_SAPLING)
            mempool_evict_by_key_locked(pool, &op);
    }
    for (size_t i = 0; i < tx->num_joinsplit; i++) {
        for (size_t j = 0; j < ZC_NUM_JS_INPUTS; j++) {
            struct outpoint op = {
                tx->v_joinsplit[i].nullifiers[j], MEMPOOL_OP_NF_SPROUT
            };
            mempool_evict_by_key_locked(pool, &op);
        }
    }
    for (size_t i = 0; i < tx->num_shielded_spend; i++) {
        struct outpoint op = {
            tx->v_shielded_spend[i].nullifier, MEMPOOL_OP_NF_SAPLING
        };
        mempool_evict_by_key_locked(pool, &op);
    }
}

static uint16_t mempool_recompute_depth_at(struct tx_mempool *pool, size_t idx,
                                           uint8_t *vis)
{
    if (vis[idx] == 2)
        return pool->entries[idx].ancestor_depth;
    if (vis[idx] == 1)
        return 0;
    vis[idx] = 1;
    uint16_t max_parent = 0;
    bool has_parent = false;
    const struct transaction *tx = &pool->entries[idx].tx;
    for (size_t i = 0; i < tx->num_vin; i++) {
        int pidx = find_entry_by_hash(pool, &tx->vin[i].prevout.hash);
        if (pidx >= 0) {
            uint16_t pd = mempool_recompute_depth_at(pool, (size_t)pidx, vis);
            if (!has_parent || pd > max_parent)
                max_parent = pd;
            has_parent = true;
        }
    }
    pool->entries[idx].ancestor_depth = has_parent
        ? (uint16_t)(max_parent < UINT16_MAX ? max_parent + 1 : UINT16_MAX)
        : 0;
    pool->entries[idx].had_no_deps = !has_parent;
    vis[idx] = 2;
    return pool->entries[idx].ancestor_depth;
}

static void mempool_refresh_depths_locked(struct tx_mempool *pool)
{
    if (pool->num_entries == 0)
        return;
    uint8_t stack_vis[256];
    uint8_t *vis = pool->num_entries <= sizeof(stack_vis)
        ? stack_vis
        : zcl_calloc(pool->num_entries, 1, "mempool_refresh_depths");
    if (!vis)
        return;
    if (vis == stack_vis)
        memset(stack_vis, 0, pool->num_entries);
    for (size_t i = 0; i < pool->num_entries; i++)
        (void)mempool_recompute_depth_at(pool, i, vis);
    if (vis != stack_vis)
        free(vis);
}

static size_t mempool_remove_expired_locked(struct tx_mempool *pool,
                                            unsigned int block_height)
{
    size_t evicted = 0;
    size_t i = 0;
    while (i < pool->num_entries) {
        const struct transaction *etx = &pool->entries[i].tx;
        if (etx->expiry_height != 0 && !transaction_is_coinbase(etx) &&
            block_height >= etx->expiry_height) {
            size_t removed = mempool_remove_recursive_locked(
                pool, i, &pool->removed_for_block_total);
            evicted += removed;
            /* Single-entry swap-remove only replaces slot i; only multi-entry
             * recursive eviction can swap an unvisited entry into an index < i. */
            if (removed > 1)
                i = 0;
        } else {
            i++;
        }
    }
    return evicted;
}

size_t tx_mempool_remove_expired(struct tx_mempool *pool,
                                 unsigned int block_height)
{
    if (!pool)
        return 0;
    zcl_mutex_lock(&pool->cs);
    size_t evicted = mempool_remove_expired_locked(pool, block_height);
    zcl_mutex_unlock(&pool->cs);
    return evicted;
}

void tx_mempool_remove_for_block(struct tx_mempool *pool,
                                  const struct transaction *txs,
                                  size_t num_txs,
                                  unsigned int block_height)
{
    zcl_mutex_lock(&pool->cs);
    bool removed_confirmed = false;
    for (size_t t = 0; t < num_txs; t++) {
        int idx = find_entry_by_hash(pool, &txs[t].hash);
        if (idx >= 0) {
            pool->removed_for_block_total++;
            remove_entry_at(pool, (size_t)idx);
            removed_confirmed = true;
        }
        mempool_remove_conflicts_locked(pool, &txs[t]);
    }
    (void)mempool_remove_expired_locked(pool, block_height);
    if (removed_confirmed)
        mempool_refresh_depths_locked(pool);
    zcl_mutex_unlock(&pool->cs);
}

void tx_mempool_remove_without_branch_id(struct tx_mempool *pool,
                                          uint32_t branch_id)
{
    zcl_mutex_lock(&pool->cs);
    for (size_t i = 0; i < pool->num_entries; ) {
        if (pool->entries[i].branch_id != branch_id) {
            size_t removed = mempool_remove_recursive_locked(
                pool, i, &pool->removed_for_branch_total);
            if (removed > 1)
                i = 0;
        } else {
            i++;
        }
    }
    zcl_mutex_unlock(&pool->cs);
}

bool tx_mempool_has_no_inputs_of(const struct tx_mempool *pool,
                                  const struct transaction *tx)
{
    zcl_mutex_lock((zcl_mutex_t *)&pool->cs);
    for (size_t i = 0; i < tx->num_vin; i++) {
        if (find_entry_by_hash(pool, &tx->vin[i].prevout.hash) >= 0) {
            zcl_mutex_unlock((zcl_mutex_t *)&pool->cs);
            return false;
        }
    }
    zcl_mutex_unlock((zcl_mutex_t *)&pool->cs);
    return true;
}

bool tx_mempool_has_conflict(const struct tx_mempool *pool,
                              const struct transaction *tx)
{
    if (!pool || !tx) return false;
    zcl_mutex_t *cs = (zcl_mutex_t *)&pool->cs;
    zcl_mutex_lock(cs);
    bool conflict = mempool_tx_has_conflict_locked(pool, tx);
    zcl_mutex_unlock(cs);
    return conflict;
}

/* ── tx_mempool_view (CCoinsViewMemPool parity) ───────────────────── */

static bool mpv_get_coins(void *self, const struct uint256 *txid,
                          struct coins *out)
{
    struct tx_mempool_view *v = (struct tx_mempool_view *)self;
    if (!v || !txid || !out)
        return false;
    if (v->base && coins_view_get_coins(v->base, txid, out))
        return true;
    if (!v->pool)
        return false;
    zcl_mutex_lock(&v->pool->cs);
    int idx = find_entry_by_hash(v->pool, txid);
    bool ok = false;
    if (idx >= 0)
        ok = coins_from_transaction(out, &v->pool->entries[idx].tx,
                                    MEMPOOL_HEIGHT);
    zcl_mutex_unlock(&v->pool->cs);
    return ok;
}

static bool mpv_have_coins(void *self, const struct uint256 *txid)
{
    struct tx_mempool_view *v = (struct tx_mempool_view *)self;
    if (!v || !txid)
        return false;
    if (v->base && coins_view_have_coins(v->base, txid))
        return true;
    return v->pool && tx_mempool_exists(v->pool, txid);
}

static bool mpv_get_best_block(void *self, struct uint256 *hash)
{
    struct tx_mempool_view *v = (struct tx_mempool_view *)self;
    return v && v->base && coins_view_get_best_block(v->base, hash);
}

static bool mpv_batch_write(void *self, struct coins_map *map_coins,
                            const struct uint256 *hash_block)
{
    (void)self; (void)map_coins; (void)hash_block;
    return false;
}

static enum coins_anchor_lookup_result mpv_get_anchor(
    void *self, enum coins_anchor_pool pool, const struct uint256 *root,
    struct incremental_merkle_tree *tree_out)
{
    struct tx_mempool_view *v = (struct tx_mempool_view *)self;
    return (v && v->base)
        ? coins_view_get_anchor(v->base, pool, root, tree_out)
        : COINS_ANCHOR_HISTORY_INCOMPLETE;
}

static enum coins_anchor_lookup_result mpv_get_nullifier(
    void *self, enum coins_nullifier_pool pool, const uint8_t nf[32])
{
    struct tx_mempool_view *v = (struct tx_mempool_view *)self;
    if (!v || !nf)
        return COINS_ANCHOR_ERROR;
    if (v->pool && (pool == COINS_NULLIFIER_SPROUT ||
                    pool == COINS_NULLIFIER_SAPLING)) {
        uint32_t slot = pool == COINS_NULLIFIER_SPROUT
            ? MEMPOOL_OP_NF_SPROUT : MEMPOOL_OP_NF_SAPLING;
        struct uint256 nf_hash;
        memcpy(nf_hash.data, nf, 32);
        zcl_mutex_lock(&v->pool->cs);
        bool in_pool = mempool_nullifier_in_pool_locked(v->pool, slot, &nf_hash);
        zcl_mutex_unlock(&v->pool->cs);
        if (in_pool)
            return COINS_ANCHOR_FOUND;
    }
    return v->base ? coins_view_get_nullifier(v->base, pool, nf)
                   : COINS_ANCHOR_MISSING;
}

static struct coins_view_vtable g_mempool_view_vtable = {
    .get_coins = mpv_get_coins,
    .have_coins = mpv_have_coins,
    .get_best_block = mpv_get_best_block,
    .batch_write = mpv_batch_write,
    .get_stats = NULL,
    .get_anchor = mpv_get_anchor,
    .get_nullifier = mpv_get_nullifier,
};

void tx_mempool_view_init(struct tx_mempool_view *v,
                          struct tx_mempool *pool,
                          struct coins_view *base)
{
    v->view.vtable = &g_mempool_view_vtable;
    v->view.impl = v;
    v->pool = pool;
    v->base = base;
}

void tx_mempool_query_hashes(struct tx_mempool *pool,
                              struct uint256 *out, size_t max_out,
                              size_t *num_out)
{
    zcl_mutex_lock(&pool->cs);
    size_t n = pool->num_entries < max_out ? pool->num_entries : max_out;
    for (size_t i = 0; i < n; i++)
        out[i] = pool->entries[i].tx.hash;
    *num_out = n;
    zcl_mutex_unlock(&pool->cs);
}

bool tx_mempool_snapshot_txs(struct tx_mempool *pool,
                             struct transaction **out, size_t *num_out)
{
    *out = NULL;
    *num_out = 0;

    zcl_mutex_lock(&pool->cs);
    size_t cap = pool->num_entries;
    zcl_mutex_unlock(&pool->cs);
    if (cap == 0)
        return true;

    /* Allocated outside the lock; the copy takes at most cap entries. */
    struct transaction *txs =
        zcl_calloc(cap, sizeof(struct transaction), "mempool_snapshot_txs");
    if (!txs)
        return false;

    /* Copied in chunks so validation never waits on the whole pool: the lock
     * is dropped between chunks. A removal in between swaps the last entry
     * into the freed slot, and a transaction removed and added again lands at
     * the end, so a transaction can be missing or repeated. A reconstruction
     * treats a missing one like any transaction not held, and a repeat adds
     * nothing. */
    size_t n = 0;
    bool ok = true;
    while (ok && n < cap) {
        zcl_mutex_lock(&pool->cs);
        size_t end = pool->num_entries < cap ? pool->num_entries : cap;
        if (end > n + TX_MEMPOOL_SNAPSHOT_CHUNK)
            end = n + TX_MEMPOOL_SNAPSHOT_CHUNK;
        bool drained = end <= n;
        while (n < end) {
            if (!transaction_copy(&txs[n], &pool->entries[n].tx)) {
                ok = false;
                break;
            }
            n++;
        }
        zcl_mutex_unlock(&pool->cs);
        if (drained)
            break;
    }

    if (!ok || n == 0) {
        for (size_t i = 0; i < n; i++)
            transaction_free(&txs[i]);
        free(txs);
        return ok; /* an emptied pool is success with no array */
    }
    *out = txs;
    *num_out = n;
    return true;
}

size_t tx_mempool_collect_views(struct tx_mempool *pool,
                                 struct tx_mempool_entry_view *out,
                                 size_t max_out)
{
    if (!pool || !out || max_out == 0) return 0;
    zcl_mutex_lock(&pool->cs);
    size_t n = pool->num_entries < max_out ? pool->num_entries : max_out;
    for (size_t i = 0; i < n; i++) {
        out[i].hash    = pool->entries[i].tx.hash;
        out[i].fee     = pool->entries[i].fee;
        out[i].tx_size = pool->entries[i].tx_size;
        out[i].time    = pool->entries[i].time;
    }
    zcl_mutex_unlock(&pool->cs);
    return n;
}

/* --- priority deltas --- */

static int find_delta(const struct tx_mempool *pool, const struct uint256 *hash)
{
    for (size_t i = 0; i < pool->num_deltas; i++)
        if (pool->deltas[i].used && uint256_eq(&pool->deltas[i].hash, hash))
            return (int)i;
    return -1;
}

void tx_mempool_prioritise(struct tx_mempool *pool,
                            const struct uint256 *hash,
                            double priority_delta, int64_t fee_delta)
{
    zcl_mutex_lock(&pool->cs);
    int idx = find_delta(pool, hash);
    if (idx >= 0) {
        pool->deltas[idx].priority_delta += priority_delta;
        pool->deltas[idx].fee_delta += fee_delta;
    } else {
        if (pool->num_deltas >= pool->deltas_cap) {
            size_t newcap = pool->deltas_cap * 2;
            struct priority_delta *tmp = zcl_realloc(pool->deltas,
                                                   newcap * sizeof(*tmp), "mempool_deltas_grow");
            if (!tmp) { zcl_mutex_unlock(&pool->cs); return; }
            memset(tmp + pool->deltas_cap, 0,
                   (newcap - pool->deltas_cap) * sizeof(*tmp));
            pool->deltas = tmp;
            pool->deltas_cap = newcap;
        }
        pool->deltas[pool->num_deltas].hash = *hash;
        pool->deltas[pool->num_deltas].priority_delta = priority_delta;
        pool->deltas[pool->num_deltas].fee_delta = fee_delta;
        pool->deltas[pool->num_deltas].used = true;
        pool->num_deltas++;
    }
    zcl_mutex_unlock(&pool->cs);
}

void tx_mempool_apply_deltas(struct tx_mempool *pool,
                              const struct uint256 *hash,
                              double *priority_out, int64_t *fee_out)
{
    zcl_mutex_lock(&pool->cs);
    int idx = find_delta(pool, hash);
    if (idx >= 0) {
        *priority_out += pool->deltas[idx].priority_delta;
        *fee_out += pool->deltas[idx].fee_delta;
    }
    zcl_mutex_unlock(&pool->cs);
}

void tx_mempool_clear_prioritisation(struct tx_mempool *pool,
                                      const struct uint256 *hash)
{
    zcl_mutex_lock(&pool->cs);
    int idx = find_delta(pool, hash);
    if (idx >= 0)
        pool->deltas[idx].used = false;
    zcl_mutex_unlock(&pool->cs);
}
