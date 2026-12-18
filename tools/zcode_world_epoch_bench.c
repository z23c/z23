/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Measure bounded CPU world epoch publication and rollback. */
#if !defined(__linux__)
#error This standalone benchmark requires Linux.
#endif
#include "vcs/zcode_world_epoch.h"
#include "crypto/ed25519.h"
#include "platform/clock.h"
#include "util/compare.h"
#include "util/thread_registry.h"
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
static void report(const char *name, int64_t *samples)
{
    qsort(samples, TICKS, sizeof(*samples), zcl_cmp_i64);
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
    if (thread_registry_spawn("epoch_prepare", paused_prepare, NULL, &prep)) return false;
    while (!vcs_world_epoch_test_waiting()) { }
    if (thread_registry_spawn("epoch_reader", paused_reader, NULL, &read)) { vcs_world_epoch_test_pause(false); pthread_join(prep, NULL); return false; }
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
    if (thread_registry_spawn("epoch_health", healthy_check, NULL, &thread)) return false;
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
    if (thread_registry_spawn("epoch_holder", hold_lock, NULL, &holder)) return false;
    while (!atomic_load(&held)) { }
    if (thread_registry_spawn("epoch_publish", publish_thread, NULL, &publisher)) { atomic_store(&release_lock, true); pthread_join(holder, NULL); return false; }
    int64_t end = clock_now_monotonic_ns() + 1000000000LL;
    while (!atomic_load(&published) && clock_now_monotonic_ns() < end) { }
    bool passed = atomic_load(&published) && atomic_load(&publish_ok);
    atomic_store(&release_lock, true);
    if (pthread_join(holder, NULL) || pthread_join(publisher, NULL)) return false;
    return passed;
}
#endif
static bool matches_input(const struct vcs_world_snapshot *s)
{
    uint64_t rx[VCS_WORLD_EPOCH_ITEMS], ry[VCS_WORLD_EPOCH_ITEMS];
    for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES; ++i) {
        if (!vcs_world_snapshot_page(s, i, rx, ry) ||
            memcmp(rx, xs + i * VCS_WORLD_EPOCH_ITEMS, sizeof(rx)) ||
            memcmp(ry, ys + i * VCS_WORLD_EPOCH_ITEMS, sizeof(ry))) return false;
    }
    return true;
}
static bool rollback_roots_match(const struct vcs_world_snapshot *restored,
                                 const uint8_t state[32], const uint8_t tuple[32])
{
    uint8_t actual_state[32], actual_tuple[32];
    vcs_world_snapshot_roots(restored, actual_state, actual_tuple, NULL);
    return !memcmp(state, actual_state, 32) && !memcmp(tuple, actual_tuple, 32);
}
static bool rollback_sample(const struct vcs_zcode_hotswap_world *world,
                            const struct vcs_zcode_plugin_module_v1 *module,
                            const struct vcs_zcode_hotswap_policy *policy, size_t index, int64_t *sample)
{
    struct vcs_world_epoch *e = vcs_world_epoch_create(world, xs, ys);
    if (!e) return false;
    const struct vcs_world_snapshot *old = vcs_world_epoch_acquire(e);
    uint8_t old_state[32], old_tuple[32];
    uint64_t changed[VCS_WORLD_EPOCH_ITEMS];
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
    if (!rollback_roots_match(restored, old_state, old_tuple) || start <= 0 || end < start || !matches_input(restored)) return false;
    vcs_world_epoch_release(e, restored); vcs_world_epoch_release(e, old);
    *sample = end - start; return vcs_world_epoch_destroy(e);
}
struct bench {
    struct vcs_zcode_hotswap_world world;
    struct vcs_zcode_plugin_module_v1 module;
    struct vcs_zcode_hotswap_policy policy;
    uint8_t pub[32], secret[32], wire[VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
    uint8_t state[32], tuple[32]; size_t wire_len;
    const struct vcs_world_snapshot *original, *restored;
    int64_t transition_ns, rollback_ns;
    int64_t prep[TICKS], pubtime[TICKS], total[TICKS], rollback[TICKS];
    unsigned overruns;
};
static bool seal_module(struct bench *b, uint8_t code)
{
    memset(b->module.code_root, code, 32);
    return vcs_zcode_plugin_module_seal(&b->module, b->secret, b->pub, b->wire,
               sizeof(b->wire), &b->wire_len) == VCS_ZCODE_HS_OK;
}
static bool verify_candidate(const struct bench *b)
{
    const struct vcs_world_snapshot *candidate = vcs_world_epoch_acquire(epoch);
    if (!candidate || !vcs_world_snapshot_verify(candidate)) return false;
    uint8_t tuple[32]; vcs_world_snapshot_roots(candidate, NULL, tuple, NULL);
    bool ok = memcmp(b->tuple, tuple, 32) != 0 && vcs_world_snapshot_verify(b->original);
    vcs_world_epoch_release(epoch, candidate); return ok;
}
static bool setup(struct bench *b)
{
    uint8_t asset[32], schema[32], seed[32];
    memset(asset, 1, 32); memset(schema, 2, 32); memset(seed, 3, 32);
    ed25519_keypair(b->pub, b->secret, seed);
    struct vcs_zcode_hotswap_slot_spec spec = { .slot_id = "sim", .allowed_caps = VCS_ZCODE_PCAP_ECS_WRITE, .max_frame_us = 2000 };
    memset(spec.abi_root, 4, 32); memset(spec.initial_code_root, 5, 32);
    if (vcs_zcode_hotswap_world_init(&b->world, asset, schema, &spec, 1) != VCS_ZCODE_HS_OK) return false;
    for (size_t i = 0; i < VCS_WORLD_EPOCH_PAGES * VCS_WORLD_EPOCH_ITEMS; ++i) { xs[i] = i; ys[i] = i * 3; }
    epoch = vcs_world_epoch_create(&b->world, xs, ys); if (!epoch) return false;
#ifdef VCS_WORLD_EPOCH_TESTING
    if (!source_interleave_test() || !contention_test() || !paused_prepare_test()) return false;
#endif
    b->module = (struct vcs_zcode_plugin_module_v1){ .version = 1, .required_caps = VCS_ZCODE_PCAP_ECS_WRITE,
        .created_unix = 100, .expires_unix = 1000, .slot_id = "sim" };
    memcpy(b->module.abi_root, spec.abi_root, 32); memcpy(b->module.state_schema_root, schema, 32);
    memset(b->module.toolchain_root, 7, 32);
    if (!seal_module(b, 6)) return false;
    b->original = vcs_world_epoch_acquire(epoch);
    if (!b->original || !vcs_world_snapshot_verify(b->original)) return false;
    vcs_world_snapshot_roots(b->original, b->state, b->tuple, NULL); xs[0]++;
    int64_t start = clock_now_monotonic_ns();
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, &b->module, NULL, &b->policy, 500) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch)) return false;
    b->transition_ns = clock_now_monotonic_ns() - start;
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, &b->module, NULL, &b->policy, 500) == VCS_ZCODE_HS_OK) return false;
    bool ok = verify_candidate(b);
#ifdef VCS_WORLD_EPOCH_TESTING
    if (!source_interleave_test()) return false;
#endif
    return ok;
}
static bool run_tick(struct bench *b, size_t i, int64_t deadline)
{
    if (!sleep_until(deadline)) return false;
    size_t page = i % VCS_WORLD_EPOCH_PAGES, offset = page * VCS_WORLD_EPOCH_ITEMS;
    xs[offset]++;
    int64_t a = clock_now_monotonic_ns();
    if (vcs_world_epoch_prepare(epoch, page, xs + offset, ys + offset, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK) return false;
    int64_t mid = clock_now_monotonic_ns();
    if (!vcs_world_epoch_publish(epoch)) return false;
    int64_t end = clock_now_monotonic_ns();
    if (a <= 0 || mid < a || end < mid) return false;
    b->prep[i] = mid - a; b->pubtime[i] = end - mid; b->total[i] = end - a;
    if (!rollback_sample(&b->world, &b->module, &b->policy, i, &b->rollback[i])) return false;
    if (clock_now_monotonic_ns() > deadline + PERIOD_NS) b->overruns++;
    return true;
}
static bool run_ticks(struct bench *b)
{
    pthread_t thread;
    if (thread_registry_spawn("epoch_reader", reader, NULL, &thread)) return false;
    bool ok = true; int64_t first = clock_now_monotonic_ns();
    for (size_t i = 0; i < TICKS; ++i) {
        if (!run_tick(b, i, first + (int64_t)i * PERIOD_NS)) { ok = false; break; }
    }
    atomic_store(&stop, true); return pthread_join(thread, NULL) == 0 && ok;
}
static bool pages_equal(const struct vcs_world_snapshot *a, const struct vcs_world_snapshot *b)
{
    uint64_t ax[VCS_WORLD_EPOCH_ITEMS], ay[VCS_WORLD_EPOCH_ITEMS];
    uint64_t bx[VCS_WORLD_EPOCH_ITEMS], by[VCS_WORLD_EPOCH_ITEMS];
    for (size_t page = 0; page < VCS_WORLD_EPOCH_PAGES; ++page) {
        if (!vcs_world_snapshot_page(a, page, ax, ay) || !vcs_world_snapshot_page(b, page, bx, by) ||
            memcmp(ax, bx, sizeof(ax)) || memcmp(ay, by, sizeof(ay))) return false;
    }
    return true;
}
static bool restore(struct bench *b)
{
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK) return false;
    int64_t start = clock_now_monotonic_ns();
    if (vcs_world_epoch_health(epoch, "sim", 0, 1) != VCS_ZCODE_HS_ROLLED_BACK) return false;
    b->rollback_ns = clock_now_monotonic_ns() - start;
    if (vcs_world_epoch_publish(epoch)) return false;
    b->restored = vcs_world_epoch_acquire(epoch);
    if (!b->restored || !vcs_world_snapshot_verify(b->restored)) return false;
    uint8_t state[32], tuple[32]; vcs_world_snapshot_roots(b->restored, state, tuple, NULL);
    return !memcmp(b->state, state, 32) && !memcmp(b->tuple, tuple, 32) &&
           !atomic_load(&bad) && pages_equal(b->original, b->restored);
}
static bool successors(struct bench *b)
{
    if (!seal_module(b, 8) || vcs_world_epoch_prepare(epoch, 0, xs, ys, &b->module, NULL, &b->policy, 500) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch) || !vcs_world_epoch_retire(epoch, "sim")) return false;
    if (!seal_module(b, 9) || vcs_world_epoch_prepare(epoch, 0, xs, ys, &b->module, NULL, &b->policy, 500) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch)) return false;
    const struct vcs_world_snapshot *latest = vcs_world_epoch_acquire(epoch);
    if (!latest || !vcs_world_snapshot_verify(latest)) return false;
    if (vcs_world_epoch_prepare(epoch, 0, xs, ys, NULL, NULL, NULL, 0) != VCS_ZCODE_HS_OK ||
        !vcs_world_epoch_publish(epoch)) return false;
    if (vcs_world_epoch_health(epoch, "sim", 0, 1) != VCS_WORLD_EPOCH_BUSY) return false;
    vcs_world_epoch_release(epoch, latest);
    return vcs_world_epoch_health(epoch, "sim", 0, 1) == VCS_ZCODE_HS_ROLLED_BACK;
}
int main(void)
{
    struct bench b = {0};
    if (!setup(&b) || !run_ticks(&b) || !restore(&b) || !successors(&b)) return FAIL();
    printf("ticks=%u lock_free_pointer=%d reads=%u torn=%u overruns=%u rollback_ns=%lld transition_ns=%lld ",
           TICKS, vcs_world_epoch_pointer_lock_free(epoch), atomic_load(&reads), atomic_load(&bad), b.overruns, (long long)b.rollback_ns, (long long)b.transition_ns);
    report("prepare", b.prep); report("publish", b.pubtime); report("total", b.total); report("rollback", b.rollback); puts("");
    vcs_world_epoch_release(epoch, b.restored); vcs_world_epoch_release(epoch, b.original);
    return vcs_world_epoch_destroy(epoch) ? 0 : 1;
}
