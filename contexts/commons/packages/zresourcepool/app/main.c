/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zresourcepool/zresourcepool.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define MIB UINT64_C(1048576)

struct acceptance {
    struct zrp_pool pool;
    struct zrp_slot slots[64];
    uint32_t buckets[128];
    struct zrp_retire_node queue[64];
};

static const int mesh_data;
static const int texture_data;
static const int animation_data;
static const int replacement_data;

static int fail(enum zrp_err error, int line)
{
    fprintf(stderr, "zresourcepool: %s at line %d\n", zrp_err_str(error), line);
    return 1;
}

static enum zrp_err init_acceptance(struct acceptance *a)
{
    memset(a, 0, sizeof *a);
    const struct zrp_config config = {
        .slots = a->slots,
        .slot_capacity = 64,
        .buckets = a->buckets,
        .bucket_count = 128,
        .retire_queue = a->queue,
        .retire_capacity = 64,
        .max_cpu_bytes = 64u * MIB,
        .max_gpu_bytes = 128u * MIB,
        .defer_frames = 3
    };
    return zrp_init(&a->pool, &config);
}

static struct zrp_key key(enum zrp_kind kind, uint64_t id)
{
    return (struct zrp_key){.digest64 = id, .kind = kind};
}

static enum zrp_err acquire(struct acceptance *a, struct zrp_key content,
                            const void *data, uint64_t cpu, uint64_t gpu,
                            zrp_handle *out)
{
    const struct zrp_desc desc = {
        .key = content, .data = data, .cpu_bytes = cpu,
        .gpu_bytes = gpu, .asset_rev = 1
    };
    return zrp_acquire(&a->pool, &desc, out);
}

static enum zrp_err shared_assets(struct acceptance *a, zrp_handle handles[4])
{
    const enum zrp_kind kinds[] = {ZRP_MESH, ZRP_TEXTURE, ZRP_TEXTURE, ZRP_ANIMATION};
    const void *data[] = {&mesh_data, &texture_data, &texture_data, &animation_data};
    const uint64_t cpu[] = {2u * MIB, MIB, MIB, 3u * MIB};
    const uint64_t gpu[] = {8u * MIB, 16u * MIB, 16u * MIB, 0};
    for (unsigned asset = 0; asset < 4; ++asset) {
        for (unsigned instance = 0; instance < 50; ++instance) {
            zrp_handle handle;
            enum zrp_err result = acquire(a, key(kinds[asset], asset + 1u),
                                          data[asset], cpu[asset], gpu[asset], &handle);
            if (result != ZRP_OK)
                return result;
            if (!instance)
                handles[asset] = handle;
            else if (handle != handles[asset])
                return ZRP_CORRUPT;
        }
    }
    struct zrp_stats stats;
    enum zrp_err result = zrp_stats(&a->pool, &stats);
    if (result != ZRP_OK)
        return result;
    if (stats.total.resident_count != 4 || stats.total.cpu_bytes != 7u * MIB ||
        stats.total.gpu_bytes != 40u * MIB || stats.dedup_hits != 196)
        return ZRP_CORRUPT;
    for (unsigned i = 0; i < 4; ++i) {
        struct zrp_view view;
        result = zrp_resolve(&a->pool, handles[i], ZRP_KIND_NONE, &view);
        if (result != ZRP_OK)
            return result;
        if (view.refcount != 50)
            return ZRP_CORRUPT;
    }
    return ZRP_OK;
}

static enum zrp_err deferred_resurrection(struct acceptance *a, zrp_handle old,
                                          zrp_handle revived)
{
    for (uint64_t frame = 10; frame <= 12; ++frame) {
        enum zrp_err result = zrp_begin_frame(&a->pool, frame);
        if (result != ZRP_OK)
            return result;
        struct zrp_view view;
        result = zrp_resolve(&a->pool, old, ZRP_TEXTURE, &view);
        if (result != ZRP_OK)
            return result;
        if (view.state != ZRP_RETIRED_PENDING)
            return ZRP_CORRUPT;
    }
    zrp_handle again;
    enum zrp_err result = acquire(a, key(ZRP_ANIMATION, 21), &animation_data,
                                  99, 99, &again);
    if (result != ZRP_OK)
        return result;
    if (again != revived || a->pool.resurrection_count != 1)
        return ZRP_CORRUPT;
    result = zrp_begin_frame(&a->pool, 13);
    if (result != ZRP_OK)
        return result;
    struct zrp_view view;
    result = zrp_resolve(&a->pool, old, ZRP_TEXTURE, &view);
    return result == ZRP_OK && view.state == ZRP_EVICTABLE ? ZRP_OK : ZRP_CORRUPT;
}

static bool state_is(struct acceptance *a, zrp_handle handle,
                     enum zrp_state state, bool pinned)
{
    struct zrp_view view;
    return zrp_resolve(&a->pool, handle, ZRP_KIND_NONE, &view) == ZRP_OK &&
           view.state == state && view.pinned == pinned;
}

static enum zrp_err budget_fill(struct acceptance *a, zrp_handle handles[5],
                                zrp_handle *stream)
{
    const uint64_t fill = (128u * MIB / 100u) * 95u;
    const uint64_t sizes[] = {
        32u * MIB, 32u * MIB, 32u * MIB, 16u * MIB, fill - 112u * MIB
    };
    for (unsigned i = 0; i < 5; ++i) {
        enum zrp_err result = acquire(a, key(i == 3 ? ZRP_MESH : ZRP_TEXTURE, 30 + i),
                                      &texture_data, 4096, sizes[i], &handles[i]);
        if (result != ZRP_OK)
            return result;
    }
    enum zrp_err result = zrp_pin(&a->pool, handles[3]);
    const unsigned release_order[] = {3, 0, 1, 2};
    for (unsigned i = 0; i < 4 && result == ZRP_OK; ++i)
        result = zrp_release(&a->pool, handles[release_order[i]]);
    if (result == ZRP_OK)
        result = zrp_begin_frame(&a->pool, 13);
    if (result == ZRP_OK)
        result = zrp_release(&a->pool, handles[4]);
    if (result == ZRP_OK)
        result = acquire(a, key(ZRP_TEXTURE, 35), &texture_data, 4096,
                         40u * MIB, stream);
    return result;
}

static enum zrp_err budget_verify(struct acceptance *a, const zrp_handle handles[5],
                                  zrp_handle stream)
{
    struct zrp_view view;
    bool stale_a = zrp_resolve(&a->pool, handles[0], ZRP_KIND_NONE, &view) ==
                   ZRP_STALE_HANDLE;
    bool stale_b = zrp_resolve(&a->pool, handles[1], ZRP_KIND_NONE, &view) ==
                   ZRP_STALE_HANDLE;
    if (!stale_a || !stale_b ||
        !state_is(a, handles[2], ZRP_EVICTABLE, false) ||
        !state_is(a, handles[3], ZRP_EVICTABLE, true) ||
        !state_is(a, handles[4], ZRP_RETIRED_PENDING, false))
        return ZRP_CORRUPT;
    struct zcontract_parts ap = zcontract_handle_unpack(handles[0]);
    struct zcontract_parts bp = zcontract_handle_unpack(handles[1]);
    struct zcontract_parts sp = zcontract_handle_unpack(stream);
    if (sp.index != bp.index || a->pool.free_head != ap.index)
        return ZRP_CORRUPT;

    struct acceptance before = *a;
    zrp_handle refused;
    enum zrp_err result = acquire(a, key(ZRP_TEXTURE, 36), &texture_data, 4096,
                                  64u * MIB, &refused);
    if (result != ZRP_BUDGET_EXCEEDED)
        return result == ZRP_OK ? ZRP_CORRUPT : result;
    return refused == ZRP_HANDLE_NULL && memcmp(&before, a, sizeof *a) == 0
               ? ZRP_OK : ZRP_CORRUPT;
}

static enum zrp_err budget_eviction(struct acceptance *a)
{
    zrp_handle handles[5];
    zrp_handle stream;
    enum zrp_err result = budget_fill(a, handles, &stream);
    return result == ZRP_OK ? budget_verify(a, handles, stream) : result;
}

static enum zrp_err hot_reload(struct acceptance *a)
{
    zrp_handle material;
    enum zrp_err result = acquire(a, key(ZRP_MATERIAL, 40), &texture_data,
                                  MIB, 4u * MIB, &material);
    if (result == ZRP_OK) {
        const struct zrp_payload next = {&replacement_data, 2u * MIB, 6u * MIB};
        result = zrp_hot_replace(&a->pool, material, &next);
    }
    if (result != ZRP_OK)
        return result;
    struct zrp_view view;
    result = zrp_resolve(&a->pool, material, ZRP_MATERIAL, &view);
    if (result != ZRP_OK)
        return result;
    return view.asset_rev == 2 && view.data == &replacement_data &&
           view.cpu_bytes == 2u * MIB && view.gpu_bytes == 6u * MIB
               ? ZRP_OK : ZRP_CORRUPT;
}

static uint64_t acceptance_digest(const zrp_handle handles[4],
                                  const struct zrp_stats *stats)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned shift = 0; shift < 64; shift += 8) {
            digest ^= (uint8_t)(handles[i] >> shift);
            digest *= UINT64_C(1099511628211);
        }
    }
    const uint64_t values[] = {
        stats->total.cpu_bytes, stats->total.gpu_bytes, stats->dedup_hits,
        stats->resurrection_count
    };
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned shift = 0; shift < 64; shift += 8) {
            digest ^= (uint8_t)(values[i] >> shift);
            digest *= UINT64_C(1099511628211);
        }
    }
    return digest;
}

int main(void)
{
    struct acceptance a;
    enum zrp_err result = init_acceptance(&a);
    if (result != ZRP_OK)
        return fail(result, __LINE__);
    zrp_handle handles[4];
    result = shared_assets(&a, handles);
    if (result == ZRP_OK)
        result = zrp_begin_frame(&a.pool, 10);
    zrp_handle old, revived;
    if (result == ZRP_OK)
        result = acquire(&a, key(ZRP_TEXTURE, 20), &texture_data, MIB, 4u * MIB, &old);
    if (result == ZRP_OK)
        result = acquire(&a, key(ZRP_ANIMATION, 21), &animation_data, MIB, 0, &revived);
    if (result == ZRP_OK)
        result = zrp_release(&a.pool, old);
    if (result == ZRP_OK)
        result = zrp_release(&a.pool, revived);
    if (result == ZRP_OK)
        result = deferred_resurrection(&a, old, revived);
    if (result == ZRP_OK)
        result = init_acceptance(&a);
    if (result == ZRP_OK)
        result = budget_eviction(&a);
    if (result == ZRP_OK)
        result = hot_reload(&a);
    if (result != ZRP_OK)
        return fail(result, __LINE__);
    struct zrp_stats stats;
    result = zrp_stats(&a.pool, &stats);
    if (result != ZRP_OK)
        return fail(result, __LINE__);
    printf("zresourcepool acceptance=ok resident=%u cpu=%" PRIu64
           " gpu=%" PRIu64 " dedup=%" PRIu64 " resurrections=%" PRIu64
           " digest=%016" PRIx64 "\n",
           stats.total.resident_count, stats.total.cpu_bytes, stats.total.gpu_bytes,
           stats.dedup_hits, stats.resurrection_count,
           acceptance_digest(handles, &stats));
    return 0;
}
