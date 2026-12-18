/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbakeorch/zbakeorch.h"

static bool workers_are_valid(const struct zbakeorch_worker *workers, size_t count)
{
    for (size_t i = 0u; i < count; ++i) {
        if (workers[i].max_inflight == 0u)
            return false;
        for (size_t j = 0u; j < i; ++j)
            if (workers[i].worker_id == workers[j].worker_id)
                return false;
    }
    return true;
}

static bool units_are_valid(const struct zbakeorch_work_unit *units, size_t count)
{
    for (size_t i = 0u; i < count; ++i) {
        if (!zbakeorch_unit_is_valid(&units[i]))
            return false;
        uint64_t key = zbakeorch_work_key_digest(&units[i].key);
        for (size_t j = 0u; j < i; ++j)
            if (key == zbakeorch_work_key_digest(&units[j].key))
                return false;
    }
    return true;
}

bool zbakeorch_pool_init(struct zbakeorch_pool *pool,
                         struct zbakeorch_worker *workers, size_t worker_count,
                         struct zbakeorch_lease *leases, size_t lease_cap,
                         const struct zbakeorch_work_unit *units, size_t unit_count)
{
    if (!pool || !workers || !leases || !units || unit_count > lease_cap ||
        lease_cap > SIZE_MAX / sizeof(*leases) ||
        worker_count > SIZE_MAX / sizeof(*workers))
        return false;
    if (!workers_are_valid(workers, worker_count) || !units_are_valid(units, unit_count))
        return false;
    for (size_t i = 0u; i < unit_count; ++i) {
        leases[i] = (struct zbakeorch_lease){
            .unit = units[i],
            .key_digest = zbakeorch_work_key_digest(&units[i].key),
            .state = ZBAKEORCH_PENDING
        };
    }
    *pool = (struct zbakeorch_pool){workers, worker_count, leases, unit_count, lease_cap};
    return true;
}

static bool pool_is_valid(const struct zbakeorch_pool *pool)
{
    return pool && pool->workers && pool->leases &&
           pool->lease_count <= pool->lease_cap &&
           pool->lease_cap <= SIZE_MAX / sizeof(*pool->leases) &&
           pool->worker_count <= SIZE_MAX / sizeof(*pool->workers);
}

static struct zbakeorch_lease *find_lease(const struct zbakeorch_pool *pool,
                                         uint64_t key_digest)
{
    for (size_t i = 0u; i < pool->lease_count; ++i)
        if (pool->leases[i].key_digest == key_digest)
            return &pool->leases[i];
    return NULL;
}

bool zbakeorch_pool_seed_cache(struct zbakeorch_pool *pool,
                               uint64_t key_digest, uint64_t result_digest)
{
    if (!pool_is_valid(pool))
        return false;
    struct zbakeorch_lease *lease = find_lease(pool, key_digest);
    if (!lease || lease->state != ZBAKEORCH_PENDING || lease->dirty)
        return false;
    lease->result_digest = result_digest;
    lease->state = ZBAKEORCH_CACHED;
    return true;
}

static void reclaim(struct zbakeorch_lease *lease)
{
    lease->state = ZBAKEORCH_PENDING;
    lease->worker_id = 0u;
    lease->lease_expiry_ms = 0u;
    lease->result_digest = 0u;
}

static bool bounds_are_valid(const struct zbakeorch_aabb *dirty)
{
    if (!dirty)
        return false;
    for (size_t axis = 0u; axis < 3u; ++axis)
        if (dirty->min[axis] < 0 || dirty->min[axis] >= dirty->max[axis])
            return false;
    return true;
}

static bool tile_intersects(const struct zbakeorch_work_unit *unit,
                            const struct zbakeorch_aabb *dirty)
{
    int64_t x = unit->key.tile_x;
    int64_t y = unit->key.tile_y;
    return unit->key.target_kind == ZBAKEORCH_LIGHTMAP_TILE &&
           x < dirty->max[0] && dirty->min[0] < x + unit->texel_width &&
           y < dirty->max[1] && dirty->min[1] < y + unit->texel_height;
}

bool zbakeorch_pool_mark_dirty_tiles(struct zbakeorch_pool *pool,
                                     const struct zbakeorch_aabb *dirty)
{
    if (!pool_is_valid(pool) || !bounds_are_valid(dirty))
        return false;
    for (size_t i = 0u; i < pool->lease_count; ++i) {
        struct zbakeorch_lease *lease = &pool->leases[i];
        if (tile_intersects(&lease->unit, dirty)) {
            reclaim(lease);
            lease->dirty = true;
        }
    }
    return true;
}

bool zbakeorch_pool_mark_dirty_mask(struct zbakeorch_pool *pool,
                                    const uint8_t *dirty, size_t count)
{
    if (!pool_is_valid(pool) || !dirty || count != pool->lease_count)
        return false;
    for (size_t i = 0u; i < count; ++i) {
        if (dirty[i] != 0u) {
            reclaim(&pool->leases[i]);
            pool->leases[i].dirty = true;
        }
    }
    return true;
}

static bool leased_to(const struct zbakeorch_lease *lease, uint64_t worker_id)
{
    return lease->state == ZBAKEORCH_LEASED && lease->worker_id == worker_id;
}

static bool worker_has_slot(const struct zbakeorch_pool *pool,
                            const struct zbakeorch_worker *worker)
{
    if (!worker->online)
        return false;
    size_t inflight = 0u;
    for (size_t i = 0u; i < pool->lease_count; ++i)
        inflight += leased_to(&pool->leases[i], worker->worker_id);
    return inflight < worker->max_inflight;
}

static bool prefer_gpu(const struct zbakeorch_work_unit *unit)
{
    const uint64_t threshold = 4096u;
    uint64_t texels = (uint64_t)unit->texel_width * unit->texel_height;
    /* Divide before comparing to avoid overflowing the workload estimate. */
    return unit->key.sample_count > (threshold - 1u) / texels;
}

static bool worker_outranks(const struct zbakeorch_worker *worker,
                            const struct zbakeorch_worker *best, bool gpu_preferred)
{
    if (!best)
        return true;
    if (worker->has_gpu != best->has_gpu)
        return worker->has_gpu == gpu_preferred;
    if (worker->has_gpu && worker->vram_mib != best->vram_mib)
        return worker->vram_mib > best->vram_mib;
    if (worker->cores != best->cores)
        return worker->cores > best->cores;
    return worker->worker_id < best->worker_id;
}

static const struct zbakeorch_worker *pick_worker(const struct zbakeorch_pool *pool,
                                                   bool gpu_preferred)
{
    const struct zbakeorch_worker *best = NULL;
    for (size_t i = 0u; i < pool->worker_count; ++i) {
        const struct zbakeorch_worker *worker = &pool->workers[i];
        if (worker_outranks(worker, best, gpu_preferred) && worker_has_slot(pool, worker))
            best = worker;
    }
    return best;
}

static struct zbakeorch_lease *next_pending(const struct zbakeorch_pool *pool)
{
    for (size_t i = 0u; i < pool->lease_count; ++i) {
        struct zbakeorch_lease *lease = &pool->leases[i];
        if (lease->state == ZBAKEORCH_PENDING && lease->attempt != UINT64_MAX)
            return lease;
    }
    return NULL;
}

const struct zbakeorch_lease *zbakeorch_pool_assign(struct zbakeorch_pool *pool,
                                                   uint64_t now_ms,
                                                   uint64_t duration_ms)
{
    if (!pool_is_valid(pool) || duration_ms == 0u || duration_ms > UINT64_MAX - now_ms)
        return NULL;
    struct zbakeorch_lease *lease = next_pending(pool);
    if (!lease)
        return NULL;
    const struct zbakeorch_worker *worker = pick_worker(pool, prefer_gpu(&lease->unit));
    if (!worker)
        return NULL;
    lease->state = ZBAKEORCH_LEASED;
    lease->worker_id = worker->worker_id;
    ++lease->attempt;
    lease->lease_expiry_ms = now_ms + duration_ms;
    return lease;
}

bool zbakeorch_pool_complete(struct zbakeorch_pool *pool, uint64_t worker_id,
                             uint64_t key_digest, uint64_t attempt,
                             uint64_t now_ms, uint64_t result_digest)
{
    if (!pool_is_valid(pool))
        return false;
    struct zbakeorch_lease *lease = find_lease(pool, key_digest);
    if (!lease || !leased_to(lease, worker_id) || lease->attempt != attempt ||
        now_ms >= lease->lease_expiry_ms)
        return false;
    lease->state = ZBAKEORCH_COMPLETED;
    lease->lease_expiry_ms = 0u;
    lease->result_digest = result_digest;
    lease->dirty = false;
    return true;
}

bool zbakeorch_pool_worker_disconnect(struct zbakeorch_pool *pool,
                                      uint64_t worker_id)
{
    if (!pool_is_valid(pool))
        return false;
    for (size_t i = 0u; i < pool->worker_count; ++i) {
        if (pool->workers[i].worker_id != worker_id)
            continue;
        pool->workers[i].online = false;
        for (size_t j = 0u; j < pool->lease_count; ++j)
            if (leased_to(&pool->leases[j], worker_id))
                reclaim(&pool->leases[j]);
        return true;
    }
    return false;
}

bool zbakeorch_pool_expire(struct zbakeorch_pool *pool, uint64_t now_ms)
{
    if (!pool_is_valid(pool))
        return false;
    for (size_t i = 0u; i < pool->lease_count; ++i) {
        struct zbakeorch_lease *lease = &pool->leases[i];
        if (lease->state == ZBAKEORCH_LEASED && now_ms >= lease->lease_expiry_ms)
            reclaim(lease);
    }
    return true;
}
