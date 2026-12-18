/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zresourcepool/zresourcepool.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define MIB UINT64_C(1048576)
#define GOLDEN_DIGEST UINT64_C(0x6d23d7e1015b8528)
#define SLOTS 64u
#define BUCKETS 128u

struct fixture {
    struct zrp_pool pool;
    struct zrp_slot slots[SLOTS];
    uint32_t buckets[BUCKETS];
    struct zrp_retire_node queue[SLOTS];
};

static int failures;
static uint64_t digest = UINT64_C(14695981039346656037);
static const int payload_a;
static const int payload_b;

static void check(int line, bool condition)
{
    if (!condition) {
        fprintf(stderr, "FAIL line %d\n", line);
        failures++;
    }
}

static void mix(uint64_t value)
{
    for (unsigned shift = 0; shift < 64; shift += 8) {
        digest ^= (uint8_t)(value >> shift);
        digest *= UINT64_C(1099511628211);
    }
}

static struct zrp_key key64(enum zrp_kind kind, uint64_t id)
{
    return (struct zrp_key){.digest64 = id, .kind = kind};
}

static void init_n(struct fixture *f, uint32_t capacity)
{
    memset(f, 0, sizeof *f);
    const struct zrp_config config = {
        .slots = f->slots,
        .slot_capacity = capacity,
        .buckets = f->buckets,
        .bucket_count = BUCKETS,
        .retire_queue = f->queue,
        .retire_capacity = SLOTS,
        .max_cpu_bytes = 64u * MIB,
        .max_gpu_bytes = 128u * MIB,
        .defer_frames = 3
    };
    check(__LINE__, zrp_init(&f->pool, &config) == ZRP_OK);
}

static void init_pool(struct fixture *f)
{
    init_n(f, SLOTS);
}

static zrp_handle get(struct fixture *f, struct zrp_key key,
                      uint64_t cpu, uint64_t gpu)
{
    const struct zrp_desc desc = {
        .key = key, .data = &payload_a, .cpu_bytes = cpu,
        .gpu_bytes = gpu, .asset_rev = 1
    };
    zrp_handle handle = ZRP_HANDLE_NULL;
    check(__LINE__, zrp_acquire(&f->pool, &desc, &handle) == ZRP_OK);
    return handle;
}

static struct zrp_view view(struct fixture *f, zrp_handle handle)
{
    struct zrp_view out;
    check(__LINE__, zrp_resolve(&f->pool, handle, ZRP_KIND_NONE, &out) == ZRP_OK);
    return out;
}

static struct zrp_stats stats(struct fixture *f)
{
    struct zrp_stats out;
    check(__LINE__, zrp_stats(&f->pool, &out) == ZRP_OK);
    return out;
}

static void mix_stats(struct zrp_stats s)
{
    mix(s.total.resident_count);
    mix(s.total.evictable_count);
    mix(s.total.pinned_count);
    mix(s.total.cpu_bytes);
    mix(s.total.gpu_bytes);
    mix(s.dedup_hits);
    mix(s.eviction_count);
    mix(s.resurrection_count);
}

static void scenario_dedup(void)
{
    struct fixture f;
    init_pool(&f);
    const enum zrp_kind kinds[] = {ZRP_MESH, ZRP_TEXTURE, ZRP_TEXTURE, ZRP_ANIMATION};
    const uint64_t cpu[] = {2u * MIB, MIB, MIB, 3u * MIB};
    const uint64_t gpu[] = {8u * MIB, 16u * MIB, 16u * MIB, 0};
    zrp_handle handles[4] = {0};
    for (unsigned asset = 0; asset < 4; ++asset) {
        struct zrp_key key = key64(kinds[asset], asset + 1u);
        for (unsigned instance = 0; instance < 50; ++instance) {
            zrp_handle handle = get(&f, key, cpu[asset], gpu[asset]);
            if (!instance)
                handles[asset] = handle;
            else
                check(__LINE__, handle == handles[asset]);
        }
        mix(handles[asset]);
    }
    for (unsigned asset = 0; asset < 4; ++asset) {
        struct zrp_view v = view(&f, handles[asset]);
        check(__LINE__, v.refcount == 50 && v.state == ZRP_ACTIVE);
    }
    struct zrp_stats s = stats(&f);
    check(__LINE__, s.total.resident_count == 4);
    check(__LINE__, s.total.cpu_bytes == 7u * MIB);
    check(__LINE__, s.total.gpu_bytes == 40u * MIB);
    check(__LINE__, s.dedup_hits == 196 && s.eviction_count == 0);
    check(__LINE__, s.by_kind[ZRP_TEXTURE].resident_count == 2);
    mix_stats(s);
}

static void scenario_retirement(void)
{
    struct fixture f;
    init_pool(&f);
    check(__LINE__, zrp_begin_frame(&f.pool, 10) == ZRP_OK);
    struct zrp_key old_key = key64(ZRP_TEXTURE, 20);
    struct zrp_key revived_key = key64(ZRP_ANIMATION, 21);
    zrp_handle old = get(&f, old_key, MIB, 4u * MIB);
    zrp_handle revived = get(&f, revived_key, MIB, 0);
    check(__LINE__, zrp_release(&f.pool, old) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, revived) == ZRP_OK);
    for (uint64_t frame = 10; frame <= 12; ++frame) {
        check(__LINE__, zrp_begin_frame(&f.pool, frame) == ZRP_OK);
        check(__LINE__, view(&f, old).state == ZRP_RETIRED_PENDING);
    }
    zrp_handle again = get(&f, revived_key, 99, 99);
    check(__LINE__, again == revived);
    struct zrp_view v = view(&f, revived);
    check(__LINE__, v.refcount == 1 && v.state == ZRP_ACTIVE && v.data == &payload_a);
    check(__LINE__, v.cpu_bytes == MIB && v.gpu_bytes == 0);
    check(__LINE__, stats(&f).resurrection_count == 1);
    check(__LINE__, zrp_begin_frame(&f.pool, 13) == ZRP_OK);
    check(__LINE__, view(&f, old).state == ZRP_EVICTABLE);
    check(__LINE__, view(&f, revived).state == ZRP_ACTIVE);
    uint32_t reclaimed = 99;
    check(__LINE__, zrp_collect_retired(&f.pool, false, &reclaimed) == ZRP_OK);
    check(__LINE__, reclaimed == 0);
    mix(old);
    mix(revived);
    mix_stats(stats(&f));
}

static void scenario_budget(void)
{
    struct fixture f;
    init_pool(&f);
    check(__LINE__, zrp_begin_frame(&f.pool, 9) == ZRP_OK);
    const uint64_t fill = (128u * MIB / 100u) * 95u;
    const uint64_t pending_size = fill - 112u * MIB;
    zrp_handle a = get(&f, key64(ZRP_TEXTURE, 30), 4096, 32u * MIB);
    zrp_handle b = get(&f, key64(ZRP_TEXTURE, 31), 4096, 32u * MIB);
    zrp_handle c = get(&f, key64(ZRP_TEXTURE, 32), 4096, 32u * MIB);
    zrp_handle terrain = get(&f, key64(ZRP_MESH, 33), 4096, 16u * MIB);
    zrp_handle pending = get(&f, key64(ZRP_TEXTURE, 34), 4096, pending_size);
    check(__LINE__, stats(&f).total.gpu_bytes == fill);
    check(__LINE__, zrp_pin(&f.pool, terrain) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, terrain) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, a) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, b) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, c) == ZRP_OK);
    check(__LINE__, zrp_begin_frame(&f.pool, 13) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, pending) == ZRP_OK);
    zrp_handle stream = get(&f, key64(ZRP_TEXTURE, 35), 4096, 40u * MIB);
    check(__LINE__, zrp_resolve(&f.pool, a, ZRP_KIND_NONE, &(struct zrp_view){0}) ==
                    ZRP_STALE_HANDLE);
    check(__LINE__, zrp_resolve(&f.pool, b, ZRP_KIND_NONE, &(struct zrp_view){0}) ==
                    ZRP_STALE_HANDLE);
    check(__LINE__, view(&f, c).state == ZRP_EVICTABLE);
    check(__LINE__, view(&f, terrain).pinned);
    check(__LINE__, view(&f, terrain).state == ZRP_EVICTABLE);
    check(__LINE__, view(&f, pending).state == ZRP_RETIRED_PENDING);
    struct zcontract_parts ap = zcontract_handle_unpack(a);
    struct zcontract_parts bp = zcontract_handle_unpack(b);
    struct zcontract_parts sp = zcontract_handle_unpack(stream);
    check(__LINE__, sp.index == bp.index && f.pool.free_head == ap.index);
    struct zrp_stats s = stats(&f);
    check(__LINE__, s.eviction_count == 2);
    check(__LINE__, s.total.gpu_bytes == fill - 24u * MIB);

    struct fixture before = f;
    const struct zrp_desc too_large = {
        .key = key64(ZRP_TEXTURE, 36), .data = &payload_b,
        .cpu_bytes = 4096, .gpu_bytes = 64u * MIB, .asset_rev = 1
    };
    zrp_handle refused = 99;
    check(__LINE__, zrp_acquire(&f.pool, &too_large, &refused) == ZRP_BUDGET_EXCEEDED);
    check(__LINE__, refused == ZRP_HANDLE_NULL);
    check(__LINE__, memcmp(&before, &f, sizeof f) == 0);
    mix(stream);
    mix_stats(s);
}

static void scenario_hot_replace(void)
{
    struct fixture f;
    init_pool(&f);
    zrp_handle material = get(&f, key64(ZRP_MATERIAL, 40), MIB, 4u * MIB);
    const struct zrp_payload next = {&payload_b, 2u * MIB, 6u * MIB};
    check(__LINE__, zrp_hot_replace(&f.pool, material, &next) == ZRP_OK);
    struct zrp_view v = view(&f, material);
    check(__LINE__, v.asset_rev == 2 && v.data == &payload_b);
    check(__LINE__, v.cpu_bytes == 2u * MIB && v.gpu_bytes == 6u * MIB);
    check(__LINE__, zrp_release(&f.pool, material) == ZRP_OK);
    check(__LINE__, zrp_begin_frame(&f.pool, 3) == ZRP_OK);
    check(__LINE__, zrp_destroy(&f.pool, material) == ZRP_OK);
    check(__LINE__, zrp_resolve(&f.pool, material, ZRP_KIND_NONE,
                                &(struct zrp_view){0}) == ZRP_STALE_HANDLE);
    zrp_handle shader = get(&f, key64(ZRP_SHADER, 41), 128, 256);
    struct zcontract_parts old_parts = zcontract_handle_unpack(material);
    struct zcontract_parts new_parts = zcontract_handle_unpack(shader);
    check(__LINE__, new_parts.index == old_parts.index);
    check(__LINE__, new_parts.generation == old_parts.generation + 1u);
    check(__LINE__, zrp_resolve(&f.pool, material, ZRP_KIND_NONE,
                                &(struct zrp_view){0}) == ZRP_STALE_HANDLE);
    zrp_handle wrong = zcontract_handle_pack(new_parts.index, new_parts.generation,
                                             ZRP_AUDIO);
    check(__LINE__, zrp_resolve(&f.pool, wrong, ZRP_KIND_NONE,
                                &(struct zrp_view){0}) == ZRP_WRONG_KIND);
    check(__LINE__, zrp_resolve(&f.pool, shader, ZRP_MESH,
                                &(struct zrp_view){0}) == ZRP_WRONG_KIND);
    mix(material);
    mix(shader);
    mix_stats(stats(&f));
}

static void scenario_256_and_errors(void)
{
    struct fixture f;
    init_n(&f, 2);
    struct zrp_key key = {.kind = ZRP_AUDIO};
    for (unsigned i = 0; i < 32; ++i)
        key.asset.sha3_256[i] = (uint8_t)(i + 1u);
    zrp_handle audio = get(&f, key, 64, 128);
    check(__LINE__, get(&f, key, 1, 1) == audio);
    check(__LINE__, zrp_release(&f.pool, audio) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, audio) == ZRP_OK);
    check(__LINE__, zrp_release(&f.pool, audio) == ZRP_UNDERFLOW);
    check(__LINE__, zrp_unpin(&f.pool, audio) == ZRP_NOT_PINNED);
    check(__LINE__, zrp_pin(&f.pool, audio) == ZRP_OK);
    check(__LINE__, zrp_pin(&f.pool, audio) == ZRP_OK);
    check(__LINE__, zrp_unpin(&f.pool, audio) == ZRP_OK);
    zrp_handle second = get(&f, key64(ZRP_MESH, 50), 1, 1);
    (void)second;
    struct fixture before = f;
    zrp_handle full = 7;
    const struct zrp_desc desc = {key64(ZRP_MESH, 51), &payload_a, 1, 1, 1};
    check(__LINE__, zrp_acquire(&f.pool, &desc, &full) == ZRP_CAPACITY);
    check(__LINE__, full == 0 && memcmp(&before, &f, sizeof f) == 0);
    check(__LINE__, zrp_acquire(&f.pool, NULL, &full) == ZRP_INVALID_ARG);
    check(__LINE__, zrp_acquire(&f.pool, &desc, NULL) == ZRP_INVALID_ARG);
    check(__LINE__, zrp_resolve(&f.pool, 0, ZRP_KIND_NONE,
                                &(struct zrp_view){0}) == ZRP_STALE_HANDLE);
    check(__LINE__, zrp_begin_frame(&f.pool, 5) == ZRP_OK);
    check(__LINE__, zrp_begin_frame(&f.pool, 4) == ZRP_OUT_OF_RANGE);
    check(__LINE__, zrp_collect_retired(&f.pool, false, NULL) == ZRP_INVALID_ARG);
    check(__LINE__, zrp_hot_replace(&f.pool, audio, NULL) == ZRP_INVALID_ARG);
    struct zrp_pool empty;
    check(__LINE__, zrp_init(&empty, NULL) == ZRP_INVALID_ARG);
    check(__LINE__, zrp_init(NULL, NULL) == ZRP_INVALID_ARG);
    check(__LINE__, strcmp(zrp_err_str(ZRP_BUDGET_EXCEEDED), "BUDGET_EXCEEDED") == 0);
    mix(audio);
    mix_stats(stats(&f));
}

int main(void)
{
    scenario_dedup();
    scenario_retirement();
    scenario_budget();
    scenario_hot_replace();
    scenario_256_and_errors();
    printf("zresourcepool golden=%016" PRIx64 " failures=%d\n", digest, failures);
    if (digest != GOLDEN_DIGEST)
        fprintf(stderr, "golden mismatch: expected %016" PRIx64 " got %016" PRIx64 "\n",
                (uint64_t)GOLDEN_DIGEST, digest);
    check(__LINE__, digest == GOLDEN_DIGEST);
    return failures != 0;
}
