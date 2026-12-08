/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Queued-hash membership set for the block download manager.
 * See download_qset.h for the contract. */

#include "download_qset.h"
#include "util/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

size_t dl_hash_slot(const struct uint256 *h, size_t mask)
{
    uint64_t fnv = 14695981039346656037ULL;
    for (int i = 0; i < 32; i++) {
        fnv ^= h->data[i];
        fnv *= 1099511628211ULL;
    }
    return (size_t)(fnv & mask);
}

const struct dl_queued_key *dl_qset_find(const struct download_manager *dm,
                                         const struct uint256 *hash)
{
    if (!dm->qset || dm->qset_slots == 0) return NULL;
    size_t mask = dm->qset_slots - 1;
    size_t idx = dl_hash_slot(hash, mask);
    for (size_t i = 0; i < dm->qset_slots; i++) {
        const struct dl_queued_key *e = &dm->qset[(idx + i) & mask];
        if (e->state == 0) return NULL;             /* virgin: chain end */
        if (e->state == 1 && uint256_eq(&e->hash, hash)) return e;
    }
    return NULL;
}

bool dl_qset_contains(const struct download_manager *dm,
                      const struct uint256 *hash)
{
    return dl_qset_find(dm, hash) != NULL;
}

void dl_qset_insert_raw(struct download_manager *dm,
                        const struct uint256 *hash,
                        enum dl_work_class work_class)
{
    size_t mask = dm->qset_slots - 1;
    size_t idx = dl_hash_slot(hash, mask);
    for (size_t i = 0; i < dm->qset_slots; i++) {
        struct dl_queued_key *e = &dm->qset[(idx + i) & mask];
        if (e->state != 1) {
            if (e->state == 2) dm->qset_tombs--;
            e->hash = *hash;
            e->work_class = work_class;
            e->state = 1;
            dm->qset_live++;
            return;
        }
    }
}

/* Rebuild the set from the queue array (drops tombstones), growing to
 * `new_slots` (power of 2). Keeps the old table on alloc failure —
 * correctness is unaffected, only probe lengths suffer. */
static void qset_rebuild(struct download_manager *dm, size_t new_slots)
{
    struct dl_queued_key *ns =
        zcl_calloc(new_slots, sizeof(struct dl_queued_key), "dl_qset");
    if (!ns) return;
    free(dm->qset);
    dm->qset = ns;
    dm->qset_slots = new_slots;
    dm->qset_live = 0;
    dm->qset_tombs = 0;
    for (size_t i = 0; i < dm->queue_len; i++)
        dl_qset_insert_raw(dm, &dm->queue[i], dm->queue_classes[i]);
}

void dl_qset_reserve_one(struct download_manager *dm)
{
    if (!dm->qset || dm->qset_slots == 0) return;
    if ((dm->qset_live + dm->qset_tombs + 1) * 2 < dm->qset_slots) return;
    size_t want = dm->qset_slots;
    if ((dm->qset_live + 1) * 2 >= want)
        want *= 2;                  /* genuinely full: grow */
    /* else: tombstone-heavy — rebuild at same size */
    qset_rebuild(dm, want);
}

/* Bulk callers MUST reserve before staging inserts: qset_rebuild
 * repopulates from dm->queue only, so a rebuild fired mid-batch (by a
 * per-insert reserve) wipes every staged-but-not-yet-merged hash from
 * the set — dedup breaks, blocks download twice, and the duplicate
 * in-flight slots leak num_active. Same reason dl_queue_push reserves
 * BEFORE its queue insertion. */
void dl_qset_reserve_n(struct download_manager *dm, size_t n_more)
{
    if (!dm->qset || dm->qset_slots == 0) return;
    /* Live entries are bounded by queue cap + one staged batch; clamp a
     * pathological request so the doubling below cannot overflow. Past
     * the clamp the set degrades to silent dedup misses, never UB. */
    if (n_more > (size_t)DL_QUEUE_MAX_CAP * 2)
        n_more = (size_t)DL_QUEUE_MAX_CAP * 2;
    size_t want = dm->qset_slots;
    while ((dm->qset_live + n_more + 1) * 2 >= want)
        want *= 2;
    if (want == dm->qset_slots &&
        (dm->qset_live + dm->qset_tombs + n_more + 1) * 2 < dm->qset_slots)
        return;             /* enough live+tombstone headroom already */
    qset_rebuild(dm, want);
}

void dl_qset_remove(struct download_manager *dm, const struct uint256 *hash)
{
    if (!dm->qset || dm->qset_slots == 0) return;
    size_t mask = dm->qset_slots - 1;
    size_t idx = dl_hash_slot(hash, mask);
    for (size_t i = 0; i < dm->qset_slots; i++) {
        struct dl_queued_key *e = &dm->qset[(idx + i) & mask];
        if (e->state == 0) return;
        if (e->state == 1 && uint256_eq(&e->hash, hash)) {
            e->state = 2;
            dm->qset_live--;
            dm->qset_tombs++;
            return;
        }
    }
}

void dl_qset_clear(struct download_manager *dm)
{
    if (!dm->qset || dm->qset_slots == 0) return;
    memset(dm->qset, 0, dm->qset_slots * sizeof(struct dl_queued_key));
    dm->qset_live = 0;
    dm->qset_tombs = 0;
}

static bool dl_entry_is_forward_through(const struct download_manager *dm,
                                        size_t idx, int32_t max_height)
{
    return dm->queue_classes[idx] == DL_WORK_FORWARD &&
           dm->queue_heights[idx] >= 0 &&
           dm->queue_heights[idx] <= max_height;
}

size_t dl_peek_forward_through(struct download_manager *dm,
                               int32_t max_height,
                               struct uint256 *out_hashes,
                               size_t max_out)
{
    if (!dm || max_height < 0 || !out_hashes || max_out == 0)
        return 0;
    zcl_mutex_lock(&dm->cs);
    size_t n = 0;
    while (n < max_out && n < dm->queue_len &&
           dl_entry_is_forward_through(dm, n, max_height)) {
        out_hashes[n] = dm->queue[n];
        n++;
    }
    zcl_mutex_unlock(&dm->cs);
    return n;
}

static void dl_queue_move_slot(struct download_manager *dm,
                               size_t dst, size_t src)
{
    dm->queue[dst] = dm->queue[src];
    dm->queue_heights[dst] = dm->queue_heights[src];
    dm->queue_avoid_peers[dst] = dm->queue_avoid_peers[src];
    dm->queue_avoid_until[dst] = dm->queue_avoid_until[src];
    dm->queue_classes[dst] = dm->queue_classes[src];
}

static bool dl_hash_in_list(const struct uint256 *target,
                            const struct uint256 *list, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (uint256_eq(target, &list[i]))
            return true;
    }
    return false;
}

static size_t dl_remove_via_qset(struct download_manager *dm,
                                 const struct uint256 *hashes, size_t count)
{
    size_t qset_removed = 0;
    for (size_t j = 0; j < count; j++) {
        size_t before = dm->qset_live;
        dl_qset_remove(dm, &hashes[j]);
        if (dm->qset_live < before)
            qset_removed++;
    }
    if (qset_removed == 0)
        return 0;
    size_t removed = 0;
    size_t w = 0;
    for (size_t i = 0; i < dm->queue_len; i++) {
        if (!dl_qset_contains(dm, &dm->queue[i])) {
            removed++;
            continue;
        }
        if (w != i)
            dl_queue_move_slot(dm, w, i);
        w++;
    }
    dm->queue_len = w;
    return removed;
}

static size_t dl_remove_via_scan(struct download_manager *dm,
                                 const struct uint256 *hashes, size_t count)
{
    size_t removed = 0;
    size_t w = 0;
    for (size_t i = 0; i < dm->queue_len; i++) {
        if (dl_hash_in_list(&dm->queue[i], hashes, count)) {
            removed++;
            continue;
        }
        if (w != i)
            dl_queue_move_slot(dm, w, i);
        w++;
    }
    dm->queue_len = w;
    return removed;
}

size_t dl_remove_queued_hashes(struct download_manager *dm,
                               const struct uint256 *hashes,
                               size_t count)
{
    if (!dm || !hashes || count == 0)
        return 0;
    zcl_mutex_lock(&dm->cs);
    size_t removed = (dm->qset && dm->qset_slots > 0)
        ? dl_remove_via_qset(dm, hashes, count)
        : dl_remove_via_scan(dm, hashes, count);
    if (removed > 0) {
        dm->queue_generation++;
        if (dm->queue_generation == 0)
            dm->queue_generation = 1;
    }
    zcl_mutex_unlock(&dm->cs);
    return removed;
}
