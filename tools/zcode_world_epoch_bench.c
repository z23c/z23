/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#if !defined(__linux__)
#error This standalone benchmark requires Linux.
#endif
#include "vcs/zcode_world_epoch.h"
#include "crypto/ed25519.h"
#include "platform/clock.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define FAIL() (fprintf(stderr, "failure at line %d\n", __LINE__), 1)
#define TICKS 601u
#define PERIOD_NS 8333333LL
static uint64_t xs[VCS_WORLD_EPOCH_PAGES * VCS_WORLD_EPOCH_ITEMS];
static uint64_t ys[VCS_WORLD_EPOCH_PAGES * VCS_WORLD_EPOCH_ITEMS];
static _Atomic bool stop;
static _Atomic unsigned bad, reads;
static struct vcs_world_epoch *epoch;
static void *reader(void *unused)
{
    (void)unused;
    while (!atomic_load(&stop)) {
        const struct vcs_world_snapshot *s = vcs_world_epoch_acquire(epoch);
        if (!s || !vcs_world_snapshot_verify(s)) atomic_fetch_add(&bad, 1);
        if (s) vcs_world_epoch_release(epoch, s);
        atomic_fetch_add(&reads, 1);
    }
    return NULL;
}
static int compare(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}
static void report(const char *name, int64_t *samples)
{
    qsort(samples, TICKS, sizeof(*samples), compare);
    printf("%s_p50_ns=%lld %s_p99_ns=%lld ", name, (long long)samples[TICKS / 2],
           name, (long long)samples[TICKS * 99u / 100u]);
}
static bool sleep_until(int64_t when)
{
    struct timespec t = { .tv_sec = when / 1000000000LL, .tv_nsec = when % 1000000000LL };
    return clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL) == 0;
}
#ifdef VCS_WORLD_EPOCH_TESTING
static _Atomic bool held, release_lock, published, publish_ok;
static void *hold_lock(void *unused)
{
    (void)unused; vcs_world_epoch_test_lock(epoch); atomic_store(&held, true);
    while (!atomic_load(&release_lock)) { }
    vcs_world_epoch_test_unlock(epoch); return NULL;
}
static void *publish_thread(void *unused)
{
    (void)unused; atomic_store(&publish_ok, vcs_world_epoch_publish(epoch));
    atomic_store(&published, true); return NULL;
}
static _Atomic bool paused_reader_done, paused_reader_ok;
static void *paused_prepare(void *unused)
{
    (void)unused;
    return (void *)(uintptr_t)(vcs_world_epoch_prepare(epoch, 0, xs, ys, NULL, NULL, NULL, 0) == VCS_ZCODE_HS_OK);
}
static void *paused_reader(void *unused)
{
    (void)unused;
    const struct vcs_world_snapshot *s = vcs_world_epoch_acquire(epoch);
    atomic_store(&paused_reader_ok, s && vcs_world_snapshot_verify(s));
    if (s) vcs_world_epoch_release(epoch, s);
    atomic_store(&paused_reader_done, true); return NULL;
}
static bool paused_prepare_test(void)
{
    vcs_world_epoch_test_pause(true);
    pthread_t prep, read; void *result = NULL;
    if (pthread_create(&prep, NULL, paused_prepare, NULL)) return false;
    while (!vcs_world_epoch_test_waiting()) { }
    if (pthread_create(&read, NULL, paused_reader, NULL)) { vcs_world_epoch_test_pause(false); pthread_join(prep, NULL); return false; }
    int64_t end = clock_now_monotonic_ns() + 1000000000LL;
    while (!atomic_load(&paused_reader_done) && clock_now_monotonic_ns() < end) { }
    bool ok = atomic_load(&paused_reader_done) && atomic_load(&paused_reader_ok);
    vcs_world_epoch_test_pause(false);
    if (pthread_join(prep, &result) || pthread_join(read, NULL)) return false;
    vcs_world_epoch_cancel(epoch); return ok && (uintptr_t)result == 1u;
}
static void *healthy_check(void *unused)
{
    (void)unused;
    return (void *)(uintptr_t)(vcs_world_epoch_health(epoch, "sim", 0, 0) == VCS_ZCODE_HS_OK);
}
static bool source_interleave_test(void)
{
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK) return false;
    vcs_world_epoch_test_pause_copy(true);
    pthread_t thread; void *result = NULL;
    if (pthread_create(&thread, NULL, healthy_check, NULL)) return false;
    while (!vcs_world_epoch_test_copy_waiting()) { }
    bool ok = vcs_world_epoch_publish(epoch);
    vcs_world_epoch_test_pause_copy(false);
    if (pthread_join(thread, &result)) return false;
    const struct vcs_world_snapshot *s = vcs_world_epoch_acquire(epoch);
    ok = ok && (uintptr_t)result == 1u && s && vcs_world_snapshot_verify(s);
    if (s) vcs_world_epoch_release(epoch, s);
    return ok;
}
static bool contention_test(void)
{
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK) return false;
    pthread_t holder, publisher;
    if (pthread_create(&holder, NULL, hold_lock, NULL)) return false;
    while (!atomic_load(&held)) { }
    if (pthread_create(&publisher, NULL, publish_thread, NULL)) { atomic_store(&release_lock, true); pthread_join(holder, NULL); return false; }
    int64_t end = clock_now_monotonic_ns() + 1000000000LL;
    while (!atomic_load(&published) && clock_now_monotonic_ns() < end) { }
    bool passed = atomic_load(&published) && atomic_load(&publish_ok);
    atomic_store(&release_lock, true);
    if (pthread_join(holder, NULL) || pthread_join(publisher, NULL)) return false;
    return passed;
}
#endif
static bool rollback_sample(const struct vcs_zcode_hotswap_world *world,
                            const struct vcs_zcode_plugin_module_v1 *module,
                            const struct vcs_zcode_hotswap_policy *policy, size_t index, int64_t *sample)
{
    struct vcs_world_epoch *e = vcs_world_epoch_create(world, xs, ys);
    if (!e) return false;
    const struct vcs_world_snapshot *old = vcs_world_epoch_acquire(e);
    uint8_t old_state[32], old_tuple[32], state[32], tuple[32];
    uint64_t changed[VCS_WORLD_EPOCH_ITEMS], rx[VCS_WORLD_EPOCH_ITEMS], ry[VCS_WORLD_EPOCH_ITEMS];
    if (!old) return false;
    vcs_world_snapshot_roots(old, old_state, old_tuple, NULL);
    memcpy(changed, xs, sizeof(changed)); changed[0]++;
    if (vcs_world_epoch_prepare(e, 0, changed, ys, module, NULL, policy, 500) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(e)) return false;
    int64_t start = clock_now_monotonic_ns();
    if (vcs_world_epoch_health(e, "sim", (index & 1u) ? 2001u : 0u, (index & 1u) ? 0u : 1u) != VCS_ZCODE_HS_ROLLED_BACK) return false;
    int64_t end = clock_now_monotonic_ns();
    const struct vcs_world_snapshot *restored = vcs_world_epoch_acquire(e);
    if (!restored || !vcs_world_snapshot_verify(old) || !vcs_world_snapshot_verify(restored)) return false;
    vcs_world_snapshot_roots(restored, state, tuple, NULL);
    if (memcmp(old_state, state, 32) || memcmp(old_tuple, tuple, 32) || start <= 0 || end < start) return false;
    for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES; ++i) {
        if (!vcs_world_snapshot_page(restored, i, rx, ry) ||
            memcmp(rx, xs + i * VCS_WORLD_EPOCH_ITEMS, sizeof(rx)) ||
            memcmp(ry, ys + i * VCS_WORLD_EPOCH_ITEMS, sizeof(ry))) return false;
    }
    vcs_world_epoch_release(e, restored); vcs_world_epoch_release(e, old);
    *sample = end - start; return vcs_world_epoch_destroy(e);
}
int main(void)
{
    uint8_t asset[32], schema[32], seed[32], pub[32], secret[32], wire[VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
    memset(asset, 1, 32); memset(schema, 2, 32); memset(seed, 3, 32);
    ed25519_keypair(pub, secret, seed);
    struct vcs_zcode_hotswap_slot_spec spec = { .slot_id = "sim", .allowed_caps = VCS_ZCODE_PCAP_ECS_WRITE, .max_frame_us = 2000 };
    memset(spec.abi_root, 4, 32); memset(spec.initial_code_root, 5, 32);
    struct vcs_zcode_hotswap_world world;
    if (vcs_zcode_hotswap_world_init(&world, asset, schema, &spec, 1) != VCS_ZCODE_HS_OK) return FAIL();
    for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES * VCS_WORLD_EPOCH_ITEMS; ++i) { xs[i] = i; ys[i] = i * 3; }
    epoch = vcs_world_epoch_create(&world, xs, ys); if (!epoch) return FAIL();
#ifdef VCS_WORLD_EPOCH_TESTING
    if (!source_interleave_test() || !contention_test() || !paused_prepare_test()) return FAIL();
#endif
    struct vcs_zcode_plugin_module_v1 module = { .version = 1, .required_caps = VCS_ZCODE_PCAP_ECS_WRITE,
        .created_unix = 100, .expires_unix = 1000, .slot_id = "sim" };
    memcpy(module.abi_root, spec.abi_root, 32); memcpy(module.state_schema_root, schema, 32);
    memset(module.code_root, 6, 32); memset(module.toolchain_root, 7, 32);
    size_t wire_len = 0;
    if (vcs_zcode_plugin_module_seal(&module, secret, pub, wire, sizeof(wire), &wire_len) != VCS_ZCODE_HS_OK) return FAIL();
    struct vcs_zcode_hotswap_policy policy = {0};
    const struct vcs_world_snapshot *original = vcs_world_epoch_acquire(epoch);
    uint8_t orig_state[32], orig_tuple[32], state[32], tuple[32];
    uint64_t before_x[VCS_WORLD_EPOCH_ITEMS], before_y[VCS_WORLD_EPOCH_ITEMS];
    if (!original || !vcs_world_snapshot_verify(original) ||
        !vcs_world_snapshot_page(original, 0, before_x, before_y)) return FAIL();
    vcs_world_snapshot_roots(original, orig_state, orig_tuple, NULL);
    xs[0]++;
    int64_t transition_start = clock_now_monotonic_ns();
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, &module, NULL, &policy, 500) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch)) return FAIL();
    int64_t transition_ns = clock_now_monotonic_ns() - transition_start;
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, &module, NULL, &policy, 500) == VCS_ZCODE_HS_OK) return FAIL();
    const struct vcs_world_snapshot *candidate = vcs_world_epoch_acquire(epoch);
    if (!candidate || !vcs_world_snapshot_verify(candidate)) return FAIL();
    vcs_world_snapshot_roots(candidate, state, tuple, NULL);
    if (!memcmp(orig_tuple, tuple, 32) || !vcs_world_snapshot_verify(original)) return FAIL();
    vcs_world_epoch_release(epoch, candidate);
#ifdef VCS_WORLD_EPOCH_TESTING
    if (!source_interleave_test()) return FAIL();
#endif
    pthread_t thread; if (pthread_create(&thread, NULL, reader, NULL)) return FAIL();
    int64_t prep[TICKS], pubtime[TICKS], total[TICKS], rollback_samples[TICKS]; unsigned overruns = 0;
    int64_t first = clock_now_monotonic_ns();
    for (size_t i = 0; i < TICKS; ++i) {
        int64_t deadline = first + (int64_t)i * PERIOD_NS;
        if (!sleep_until(deadline)) return FAIL();
        size_t page = i % VCS_WORLD_EPOCH_PAGES, offset = page * VCS_WORLD_EPOCH_ITEMS;
        xs[offset]++;
        int64_t a = clock_now_monotonic_ns();
        if (vcs_world_epoch_prepare(epoch, page, xs + offset, ys + offset, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK) { fprintf(stderr, "prepare failed at tick %zu\n", i); return FAIL(); }
        int64_t b = clock_now_monotonic_ns();
        if (!vcs_world_epoch_publish(epoch)) return FAIL();
        int64_t c = clock_now_monotonic_ns();
        if (a <= 0 || b < a || c < b) return FAIL();
        prep[i] = b - a; pubtime[i] = c - b; total[i] = c - a;
        if (!rollback_sample(&world, &module, &policy, i, &rollback_samples[i])) return FAIL();
        if (clock_now_monotonic_ns() > deadline + PERIOD_NS) overruns++;
    }
    atomic_store(&stop, true); if (pthread_join(thread, NULL)) return FAIL();
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK) return FAIL();
    int64_t rollback_start = clock_now_monotonic_ns();
    if (vcs_world_epoch_health(epoch, "sim", 0, 1) != VCS_ZCODE_HS_ROLLED_BACK) return FAIL();
    int64_t rollback_ns = clock_now_monotonic_ns() - rollback_start;
    if (vcs_world_epoch_publish(epoch)) return FAIL();
    const struct vcs_world_snapshot *restored = vcs_world_epoch_acquire(epoch);
    uint64_t rx[VCS_WORLD_EPOCH_ITEMS], ry[VCS_WORLD_EPOCH_ITEMS];
    if (!restored || !vcs_world_snapshot_verify(restored) ||
        !vcs_world_snapshot_page(restored, 0, rx, ry) || memcmp(rx, before_x, sizeof(rx)) || memcmp(ry, before_y, sizeof(ry))) return FAIL();
    vcs_world_snapshot_roots(restored, state, tuple, NULL);
    if (memcmp(orig_state, state, 32) || memcmp(orig_tuple, tuple, 32) || atomic_load(&bad)) return FAIL();
    for (size_t page = 0; page < VCS_WORLD_EPOCH_PAGES; ++page) {
        uint64_t ox[VCS_WORLD_EPOCH_ITEMS], oy[VCS_WORLD_EPOCH_ITEMS];
        if (!vcs_world_snapshot_page(original, page, ox, oy) ||
            !vcs_world_snapshot_page(restored, page, rx, ry) ||
            memcmp(ox, rx, sizeof(rx)) || memcmp(oy, ry, sizeof(ry))) return FAIL();
    }
    memset(module.code_root, 8, 32);
    if (vcs_zcode_plugin_module_seal(&module, secret, pub, wire, sizeof(wire), &wire_len) != VCS_ZCODE_HS_OK ||
        vcs_world_epoch_prepare(epoch, 0, xs, ys, &module, NULL, &policy, 500) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch) || !vcs_world_epoch_retire(epoch, "sim")) return FAIL();
    memset(module.code_root, 9, 32);
    if (vcs_zcode_plugin_module_seal(&module, secret, pub, wire, sizeof(wire), &wire_len) != VCS_ZCODE_HS_OK ||
        vcs_world_epoch_prepare(epoch, 0, xs, ys, &module, NULL, &policy, 500) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch)) return FAIL();
    const struct vcs_world_snapshot *latest = vcs_world_epoch_acquire(epoch);
    if (!latest || !vcs_world_snapshot_verify(latest)) return FAIL();
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch)) return FAIL();
    if (vcs_world_epoch_health(epoch, "sim", 0, 1) != VCS_WORLD_EPOCH_BUSY) return FAIL();
    vcs_world_epoch_release(epoch, latest);
    if (vcs_world_epoch_health(epoch, "sim", 0, 1) != VCS_ZCODE_HS_ROLLED_BACK) return FAIL();
    printf("ticks=%u lock_free_pointer=%d reads=%u torn=%u overruns=%u rollback_ns=%lld transition_ns=%lld ",
           TICKS, vcs_world_epoch_pointer_lock_free(epoch), atomic_load(&reads), atomic_load(&bad), overruns, (long long)rollback_ns, (long long)transition_ns);
    report("prepare", prep); report("publish", pubtime); report("total", total); report("rollback", rollback_samples); puts("");
    vcs_world_epoch_release(epoch, restored); vcs_world_epoch_release(epoch, original);
    return vcs_world_epoch_destroy(epoch) ? 0 : 1;
}
