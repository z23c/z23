/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "crypto/ed25519.h"
#include "vcs/zcode_world_epoch.h"
#include <stdlib.h>
#include <string.h>

#if defined(__linux__) && defined(ZCL_TESTING)
#include "platform/clock.h"
#include <pthread.h>
#include <stdatomic.h>
struct zwe_concurrent {
    struct vcs_world_epoch *epoch;
    const uint64_t *x, *y;
    _Atomic bool held, release, done, ok;
};
static bool zwe_wait(_Atomic bool *value)
{
    int64_t end = clock_now_monotonic_ns() + 1000000000LL;
    while (!atomic_load(value) && clock_now_monotonic_ns() < end) { }
    return atomic_load(value);
}
static void *zwe_hold(void *arg)
{
    struct zwe_concurrent *c = arg;
    vcs_world_epoch_test_lock(c->epoch); atomic_store(&c->held, true);
    while (!atomic_load(&c->release)) { }
    vcs_world_epoch_test_unlock(c->epoch); return NULL;
}
static void *zwe_publish(void *arg)
{
    struct zwe_concurrent *c = arg;
    atomic_store(&c->ok, vcs_world_epoch_publish(c->epoch));
    atomic_store(&c->done, true); return NULL;
}
static void *zwe_prepare(void *arg)
{
    struct zwe_concurrent *c = arg;
    atomic_store(&c->ok, vcs_world_epoch_prepare(c->epoch, 0, c->x, c->y, NULL, NULL, NULL, 0) == VCS_ZCODE_HS_OK);
    atomic_store(&c->done, true); return NULL;
}
static void *zwe_reader(void *arg)
{
    struct zwe_concurrent *c = arg;
    const struct vcs_world_snapshot *s = vcs_world_epoch_acquire(c->epoch);
    atomic_store(&c->ok, s && vcs_world_snapshot_verify(s));
    if (s) vcs_world_epoch_release(c->epoch, s);
    atomic_store(&c->done, true); return NULL;
}
static void *zwe_health(void *arg)
{
    struct zwe_concurrent *c = arg;
    atomic_store(&c->ok, vcs_world_epoch_health(c->epoch, "sim", 0, 0) == VCS_ZCODE_HS_OK);
    atomic_store(&c->done, true); return NULL;
}
static bool zwe_publish_busy(struct zwe_concurrent *c)
{
    pthread_t a, b;
    if (vcs_world_epoch_prepare(c->epoch, 0, c->x, c->y, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK ||
        pthread_create(&a, NULL, zwe_hold, c)) return false;
    if (!zwe_wait(&c->held)) { atomic_store(&c->release, true); pthread_join(a, NULL); return false; }
    if (pthread_create(&b, NULL, zwe_publish, c)) { atomic_store(&c->release, true); pthread_join(a, NULL); return false; }
    bool ok = zwe_wait(&c->done) && atomic_load(&c->ok);
    atomic_store(&c->release, true); pthread_join(a, NULL); pthread_join(b, NULL); return ok;
}
static bool zwe_prepare_paused(struct zwe_concurrent *c)
{
    pthread_t a, b; atomic_store(&c->done, false); atomic_store(&c->ok, false);
    vcs_world_epoch_test_pause(true);
    if (pthread_create(&a, NULL, zwe_prepare, c)) { vcs_world_epoch_test_pause(false); return false; }
    int64_t end = clock_now_monotonic_ns() + 1000000000LL;
    while (!vcs_world_epoch_test_waiting() && clock_now_monotonic_ns() < end) { }
    if (!vcs_world_epoch_test_waiting()) { vcs_world_epoch_test_pause(false); pthread_join(a, NULL); return false; }
    if (pthread_create(&b, NULL, zwe_reader, c)) { vcs_world_epoch_test_pause(false); pthread_join(a, NULL); return false; }
    bool ok = zwe_wait(&c->done) && atomic_load(&c->ok);
    vcs_world_epoch_test_pause(false); pthread_join(a, NULL); pthread_join(b, NULL);
    vcs_world_epoch_cancel(c->epoch); return ok;
}
static bool zwe_source_switch(struct zwe_concurrent *c)
{
    pthread_t a; atomic_store(&c->done, false); atomic_store(&c->ok, false);
    if (vcs_world_epoch_prepare(c->epoch, 0, c->x, c->y, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK) return false;
    vcs_world_epoch_test_pause_copy(true);
    if (pthread_create(&a, NULL, zwe_health, c)) { vcs_world_epoch_test_pause_copy(false); return false; }
    int64_t end = clock_now_monotonic_ns() + 1000000000LL;
    while (!vcs_world_epoch_test_copy_waiting() && clock_now_monotonic_ns() < end) { }
    bool ok = vcs_world_epoch_test_copy_waiting() && vcs_world_epoch_publish(c->epoch);
    vcs_world_epoch_test_pause_copy(false); pthread_join(a, NULL);
    return ok && atomic_load(&c->done) && atomic_load(&c->ok);
}
static bool zwe_concurrency(struct vcs_world_epoch *e, const uint64_t *x, const uint64_t *y)
{
    struct zwe_concurrent c = { .epoch = e, .x = x, .y = y };
    return zwe_publish_busy(&c) && zwe_prepare_paused(&c) && zwe_source_switch(&c);
}
#endif
static int zwe_case_rollback(void)
{
    int failures = 0;
    TEST_CASE("world epoch: retained state, stale publish, bounded retry and retirement") {
        const size_t count = VCS_WORLD_EPOCH_PAGES * VCS_WORLD_EPOCH_ITEMS;
        uint64_t *x = calloc(count, sizeof(*x)), *y = calloc(count, sizeof(*y));
        ASSERT(x != NULL && y != NULL);
        for (size_t i = 0; i < count; ++i) { x[i] = i; y[i] = i * 3u; }
        uint8_t asset[32], schema[32], seed[32], pub[32], secret[32], wire[VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
        memset(asset, 1, 32); memset(schema, 2, 32); memset(seed, 3, 32);
        ed25519_keypair(pub, secret, seed);
        struct vcs_zcode_hotswap_slot_spec spec = { .slot_id = "sim", .allowed_caps = VCS_ZCODE_PCAP_ECS_WRITE, .max_frame_us = 2000 };
        memset(spec.abi_root, 4, 32); memset(spec.initial_code_root, 5, 32);
        struct vcs_zcode_hotswap_world world;
        ASSERT_EQ(vcs_zcode_hotswap_world_init(&world, asset, schema, &spec, 1), VCS_ZCODE_HS_OK);
        struct vcs_world_epoch *e = vcs_world_epoch_create(&world, x, y);
        ASSERT(e != NULL);
#if defined(__linux__) && defined(ZCL_TESTING)
        ASSERT(zwe_concurrency(e, x, y));
#endif
        struct vcs_zcode_plugin_module_v1 module = { .version = 1, .required_caps = VCS_ZCODE_PCAP_ECS_WRITE,
            .created_unix = 100, .expires_unix = 1000, .slot_id = "sim" };
        memcpy(module.abi_root, spec.abi_root, 32); memcpy(module.state_schema_root, schema, 32);
        memset(module.code_root, 6, 32); memset(module.toolchain_root, 7, 32);
        size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_plugin_module_seal(&module, secret, pub, wire, sizeof(wire), &wire_len), VCS_ZCODE_HS_OK);
        struct vcs_zcode_hotswap_policy policy = {0};
        const struct vcs_world_snapshot *original = vcs_world_epoch_acquire(e);
        ASSERT(original != NULL && vcs_world_snapshot_verify(original));
        uint8_t initial[32], before[32], state[32], tuple[32];
        vcs_world_snapshot_roots(original, initial, before, NULL);
        x[0]++;
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, x, y, &module, NULL, &policy, 500), VCS_ZCODE_HS_OK);
        ASSERT(vcs_world_epoch_publish(e));
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, x, y, &module, NULL, &policy, 500), VCS_WORLD_EPOCH_BUSY);
#if defined(__linux__) && defined(ZCL_TESTING)
        ASSERT(zwe_concurrency(e, x, y));
#endif
        for (size_t page = 0; page < VCS_WORLD_EPOCH_PAGES; ++page) {
            size_t offset = page * VCS_WORLD_EPOCH_ITEMS;
            x[offset]++;
            ASSERT_EQ(vcs_world_epoch_prepare(e, page, x + offset, y + offset, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
            ASSERT(vcs_world_epoch_publish(e));
        }
        ASSERT(vcs_world_snapshot_verify(original));
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, x, y, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
        ASSERT_EQ(vcs_world_epoch_health(e, "sim", 0, 1), VCS_ZCODE_HS_ROLLED_BACK);
        ASSERT(!vcs_world_epoch_publish(e));
        const struct vcs_world_snapshot *restored = vcs_world_epoch_acquire(e);
        ASSERT(restored != NULL && vcs_world_snapshot_verify(restored));
        vcs_world_snapshot_roots(restored, state, tuple, NULL);
        ASSERT(memcmp(initial, state, 32) == 0 && memcmp(before, tuple, 32) == 0);
        for (size_t page = 0; page < VCS_WORLD_EPOCH_PAGES; ++page) {
            uint64_t ax[VCS_WORLD_EPOCH_ITEMS], ay[VCS_WORLD_EPOCH_ITEMS];
            uint64_t bx[VCS_WORLD_EPOCH_ITEMS], by[VCS_WORLD_EPOCH_ITEMS];
            ASSERT(vcs_world_snapshot_page(original, page, ax, ay));
            ASSERT(vcs_world_snapshot_page(restored, page, bx, by));
            ASSERT(memcmp(ax, bx, sizeof(ax)) == 0 && memcmp(ay, by, sizeof(ay)) == 0);
        }
        memset(module.code_root, 8, 32);
        ASSERT_EQ(vcs_zcode_plugin_module_seal(&module, secret, pub, wire, sizeof(wire), &wire_len), VCS_ZCODE_HS_OK);
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, x, y, &module, NULL, &policy, 500), VCS_ZCODE_HS_OK);
        ASSERT(vcs_world_epoch_publish(e));
        ASSERT(vcs_world_epoch_retire(e, "sim"));
        memset(module.code_root, 9, 32);
        ASSERT_EQ(vcs_zcode_plugin_module_seal(&module, secret, pub, wire, sizeof(wire), &wire_len), VCS_ZCODE_HS_OK);
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, x, y, &module, NULL, &policy, 500), VCS_ZCODE_HS_OK);
        ASSERT(vcs_world_epoch_publish(e));
        const struct vcs_world_snapshot *held = vcs_world_epoch_acquire(e);
        ASSERT(held != NULL && vcs_world_snapshot_verify(held));
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, x, y, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
        ASSERT(vcs_world_epoch_publish(e));
        ASSERT_EQ(vcs_world_epoch_health(e, "sim", 0, 1), VCS_WORLD_EPOCH_BUSY);
        vcs_world_epoch_release(e, held);
        ASSERT_EQ(vcs_world_epoch_health(e, "sim", 0, 1), VCS_ZCODE_HS_ROLLED_BACK);
        vcs_world_epoch_release(e, restored); vcs_world_epoch_release(e, original);
        ASSERT(vcs_world_epoch_destroy(e));
        free(x); free(y);
    } TEST_END
    return failures;
}
static bool zwe_oracle(struct vcs_world_epoch *e, const uint64_t *x, const uint64_t *y,
                       uint8_t root[32])
{
    if (vcs_world_epoch_prepare(e, 0, x, y, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(e)) return false;
    const struct vcs_world_snapshot *s = vcs_world_epoch_acquire(e);
    if (!s) return false;
    vcs_world_snapshot_roots(s, NULL, root, NULL);
    vcs_world_epoch_release(e, s); return true;
}
#if defined(__linux__) && defined(ZCL_TESTING)
struct zwe_publisher { struct vcs_world_epoch *epoch; const uint8_t *root; bool ok; };
static void *zwe_publish_expected(void *arg)
{
    struct zwe_publisher *p = arg;
    p->ok = vcs_world_epoch_publish_expected(p->epoch, p->root); return NULL;
}
static bool zwe_competing_publishers(struct vcs_world_epoch *e, const uint8_t root[32])
{
    struct zwe_publisher a = { .epoch = e, .root = root }, b = { .epoch = e, .root = root };
    pthread_t ta, tb;
    if (pthread_create(&ta, NULL, zwe_publish_expected, &a)) return false;
    if (pthread_create(&tb, NULL, zwe_publish_expected, &b)) { pthread_join(ta, NULL); return false; }
    if (pthread_join(ta, NULL) || pthread_join(tb, NULL)) return false;
    return a.ok != b.ok;
}
#endif
static int zwe_case_expected(void)
{
    int failures = 0;
    TEST_CASE("world epoch: authenticated prepared tuple and single-winner publication") {
        const size_t count = VCS_WORLD_EPOCH_PAGES * VCS_WORLD_EPOCH_ITEMS;
        uint64_t *x = calloc(count, sizeof(*x)), *y = calloc(count, sizeof(*y));
        ASSERT(x && y);
        uint8_t asset[32] = {1}, schema[32] = {2};
        struct vcs_zcode_hotswap_slot_spec spec = { .slot_id = "sim", .max_frame_us = 2000 };
        spec.abi_root[0] = 3; spec.initial_code_root[0] = 4;
        struct vcs_zcode_hotswap_world world;
        ASSERT_EQ(vcs_zcode_hotswap_world_init(&world, asset, schema, &spec, 1), VCS_ZCODE_HS_OK);
        struct vcs_world_epoch *e = vcs_world_epoch_create(&world, x, y);
        struct vcs_world_epoch *oracle = vcs_world_epoch_create(&world, x, y);
        ASSERT(e && oracle);
        const struct vcs_world_snapshot *old = vcs_world_epoch_acquire(e);
        uint8_t before[32], expected[32], actual[32], wrong[32];
        ASSERT(old);
        vcs_world_snapshot_roots(old, NULL, before, NULL);
        uint64_t changed[VCS_WORLD_EPOCH_ITEMS] = {1};
        ASSERT(zwe_oracle(oracle, changed, y, expected));
        memcpy(wrong, expected, 32); wrong[0] ^= 1;
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, changed, y, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
        vcs_world_epoch_cancel(e);
        ASSERT(!vcs_world_epoch_publish_expected(e, expected));
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, changed, y, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
        ASSERT(!vcs_world_epoch_publish_expected(e, NULL));
        ASSERT(!vcs_world_epoch_publish_expected(e, wrong));
        ASSERT(!vcs_world_epoch_publish_expected(e, expected));
        const struct vcs_world_snapshot *current = vcs_world_epoch_acquire(e);
        ASSERT(current); vcs_world_snapshot_roots(current, NULL, actual, NULL);
        ASSERT(memcmp(actual, before, 32) == 0); vcs_world_epoch_release(e, current);
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, changed, y, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
        ASSERT(vcs_world_epoch_publish_expected(e, expected));
        changed[0] = 2;
        ASSERT(zwe_oracle(oracle, changed, y, expected));
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, changed, y, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
        ASSERT_EQ(vcs_world_epoch_health(e, "sim", 0, 1), VCS_ZCODE_HS_NO_ROLLBACK);
        ASSERT(!vcs_world_epoch_publish_expected(e, expected));
        ASSERT_EQ(vcs_world_epoch_prepare(e, 0, changed, y, NULL, NULL, NULL, 0), VCS_ZCODE_HS_OK);
#if defined(__linux__) && defined(ZCL_TESTING)
        ASSERT(zwe_competing_publishers(e, expected));
#else
        ASSERT(vcs_world_epoch_publish_expected(e, expected));
#endif
        current = vcs_world_epoch_acquire(e);
        ASSERT(current && vcs_world_snapshot_verify(current));
        vcs_world_snapshot_roots(current, NULL, actual, NULL);
        ASSERT(memcmp(actual, expected, 32) == 0);
        vcs_world_epoch_release(e, current); vcs_world_epoch_release(e, old);
        ASSERT(vcs_world_epoch_destroy(e)); ASSERT(vcs_world_epoch_destroy(oracle));
        free(x); free(y);
    } TEST_END
    return failures;
}
int test_zcode_world_epoch_cases(void) { return zwe_case_rollback() + zwe_case_expected(); }
