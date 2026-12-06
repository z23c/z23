/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * thread_registry stress test. */

#include "test/test_core.h"
#include "health/heartbeat.h"
#include "util/thread_registry.h"
#include "util/thread_liveness.h"
#include "util/thread_profile.h"
#include "util/thread_work_probe.h"
#include "util/safe_alloc.h"
#include "json/json.h"

#include <errno.h>
#ifdef _WIN32
#include <windows.h>
#endif
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct worker_ctx {
    _Atomic int started;
    _Atomic int exited;
};

static void *tr_worker(void *arg);

static int t_introspection_liveness_bounds(void)
{
    int failures = 0;
    TEST("thread_liveness: reject missing and truncated names before registration") {
        struct thread_liveness_child child = { .id = SUPERVISOR_INVALID_ID };
        char name[BLOCKER_ID_MAX + 1];
        memset(name, 'x', sizeof name - 1);
        name[sizeof name - 1] = '\0';
        ASSERT_EQ(thread_liveness_register(NULL, "x", 0, 0), SUPERVISOR_INVALID_ID);
        ASSERT_EQ(thread_liveness_register(&child, NULL, 0, 0), SUPERVISOR_INVALID_ID);
        ASSERT_EQ(thread_liveness_register(&child, "", 0, 0), SUPERVISOR_INVALID_ID);
        ASSERT_EQ(thread_liveness_register(&child, name, 0, 0), SUPERVISOR_INVALID_ID);
        ASSERT_EQ(child.blocker_id[0], '\0');
        ASSERT_EQ(atomic_load(&child.id), SUPERVISOR_INVALID_ID);
        ASSERT_EQ(thread_liveness_register_restartable(
            &child, name, 0, 0, tr_worker, NULL, 1, 1), SUPERVISOR_INVALID_ID);
        ASSERT_EQ(child.storm_blocker_id[0], '\0');
        ASSERT_EQ(atomic_load(&child.id), SUPERVISOR_INVALID_ID);
        /* Names must fit both the blocker and the supervisor identity. */
        name[SUPERVISOR_NAME_MAX - 1] = '\0';
        ASSERT(thread_liveness_register(&child, name, 0, 0) != SUPERVISOR_INVALID_ID);
        ASSERT_EQ(strlen(child.contract.name), SUPERVISOR_NAME_MAX - 1);
        ASSERT_EQ(strlen(child.blocker_id), sizeof "thread_stalled_" + SUPERVISOR_NAME_MAX - 2);
        thread_liveness_retire(&child);
        name[SUPERVISOR_NAME_MAX - 1] = 'x';
        name[SUPERVISOR_NAME_MAX] = '\0';
        ASSERT_EQ(thread_liveness_register(&child, name, 0, 0), SUPERVISOR_INVALID_ID);
        thread_liveness_beat(NULL, 0);
        thread_liveness_retire(NULL);
        thread_liveness_worker_alive(NULL);
        thread_liveness_worker_exited(NULL);
        thread_liveness_stop_begin(NULL);
        thread_liveness_stop_finish(NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int t_introspection_wait_bounds(void)
{
    int failures = 0;
    TEST("thread_work_probe: NULL and exact signed deadline boundaries") {
        struct thread_bounded_wait wait = THREAD_BOUNDED_WAIT_INIT;
        struct thread_work_sample sample = { .observed = true };
        ASSERT(!thread_work_probe_sample(1, NULL));
        ASSERT(!thread_work_probe_advanced(NULL, &sample));
        ASSERT(!thread_work_probe_advanced(&sample, NULL));
        ASSERT(!thread_bounded_wait_begin_at(NULL, 0, 1));
        ASSERT_EQ(thread_bounded_wait_deadline(NULL), 0);
        ASSERT(!thread_bounded_wait_active_at(NULL, 0));
        thread_bounded_wait_end(NULL);
        ASSERT(thread_bounded_wait_begin_at(&wait, INT64_MAX - 1, 1));
        ASSERT_EQ(thread_bounded_wait_deadline(&wait), INT64_MAX);
        ASSERT(thread_bounded_wait_active_at(&wait, INT64_MAX - 1));
        ASSERT(!thread_bounded_wait_active_at(&wait, INT64_MAX));
        ASSERT(!thread_bounded_wait_begin_at(&wait, INT64_MAX, 1));
        ASSERT_EQ(thread_bounded_wait_deadline(&wait), 0);
        ASSERT(!thread_bounded_wait_begin_at(&wait, -1, 1));
        ASSERT(!thread_bounded_wait_begin_at(&wait, 0, 0));
        ASSERT(!thread_bounded_wait_begin_at(&wait, 0, INT64_MIN));
        ASSERT(!thread_bounded_wait_begin_at(&wait, 0, INT64_MAX));
        ASSERT(thread_bounded_wait_begin_at(&wait, 0, THREAD_BOUNDED_WAIT_MAX_US));
        ASSERT(!thread_bounded_wait_begin_at(&wait, 0, THREAD_BOUNDED_WAIT_MAX_US + 1));
        ASSERT_EQ(thread_bounded_wait_deadline(&wait), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int t_introspection_profile_bounds(void)
{
    int failures = 0;
    TEST("thread_profile: NULL output, extreme options and allocation failure") {
        struct thread_profile_opts opts = { .sample_ms = INT_MIN, .top_n = INT_MAX };
        struct json_value out;
        json_init(&out);
        ASSERT(!thread_profile_sample(NULL, NULL));
        ASSERT(thread_profile_sample(&opts, &out));
        ASSERT_EQ(json_get_int(json_get(&out, "sample_ms")), 50);
        ASSERT(json_get_int(json_get(&out, "reported_threads")) > 0);
        ASSERT(json_get_int(json_get(&out, "reported_threads")) <= THREAD_PROFILE_TOP_MAX);
        json_free(&out);
        opts.sample_ms = INT_MAX;
        opts.top_n = INT_MIN;
        zcl_alloc_fault_fail_next("thread_profile.entries");
        bool ok = thread_profile_sample(&opts, &out);
        zcl_alloc_fault_clear();
        ASSERT(!ok);
        ASSERT_EQ(out.type, JSON_OBJ);
        ASSERT_EQ(out.num_children, 0);
        json_free(&out);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__APPLE__)
struct darwin_stack_ctx {
    size_t observed;
};

static void *tr_observe_stack(void *arg)
{
    struct darwin_stack_ctx *ctx = arg;
    ctx->observed = pthread_get_stacksize_np(pthread_self());
    return NULL;
}

static int t_registry_darwin_stack_headroom(void)
{
    int failures = 0;
    thread_registry_reset_for_test();

    TEST("thread_registry: Darwin workers receive explicit stack headroom") {
        struct darwin_stack_ctx ctx = {0};
        pthread_t tid;
        ASSERT_EQ(thread_registry_spawn("tr-stack", tr_observe_stack,
                                        &ctx, &tid), 0);
        ASSERT_EQ(pthread_join(tid, NULL), 0);
        ASSERT(ctx.observed >= ZCL_DARWIN_THREAD_STACK_BYTES);
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* Worker polls the registry's shutdown flag every ~10 ms and exits
 * cleanly when it flips. This is the contract every long-running
 * z23 thread must follow. */
static void *tr_worker(void *arg)
{
    struct worker_ctx *ctx = arg;
    atomic_fetch_add_explicit(&ctx->started, 1, memory_order_relaxed);
    while (!thread_registry_shutdown_requested()) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    atomic_fetch_add_explicit(&ctx->exited, 1, memory_order_relaxed);
    return NULL;
}

/* Registry-owned one-shots (out_tid == NULL) used to stay occupied until
 * process shutdown. ZCL_THREAD_REGISTRY_CAP finished rows then made every
 * later spawn fail. Spawn reaps a finished registry-owned row, outside the
 * registry lock, before reserving a new slot. */
struct reap_gate {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    _Atomic int ran;
};

static void *tr_oneshot_reap_worker(void *arg)
{
    struct reap_gate *gate = arg;
    pthread_mutex_lock(&gate->mu);
    atomic_fetch_add_explicit(&gate->ran, 1, memory_order_release);
    pthread_cond_signal(&gate->cv);
    pthread_mutex_unlock(&gate->mu);
    return NULL;
}

/* `ran` is published before the worker returns. The trampoline then clears
 * `running`. Wait for both so the next spawn sees a finished row and reaps
 * it before the table can fill. No wall-clock bound: completion is the
 * counter plus a live-count of zero. */
static void tr_wait_oneshot_settled(struct reap_gate *gate, int want)
{
    pthread_mutex_lock(&gate->mu);
    while (atomic_load_explicit(&gate->ran, memory_order_acquire) < want)
        pthread_cond_wait(&gate->cv, &gate->mu);
    pthread_mutex_unlock(&gate->mu);
    while (thread_registry_live_count() != 0)
        sched_yield();
}

static int t_registry_reaps_oneshot_past_cap(void)
{
    int failures = 0;
    struct reap_gate gate;
    memset(&gate, 0, sizeof(gate));
    pthread_mutex_init(&gate.mu, NULL);
    pthread_cond_init(&gate.cv, NULL);
    thread_registry_reset_for_test();

    TEST("thread_registry: one-shot spawns past cap reap finished slots") {
        const int n = ZCL_THREAD_REGISTRY_CAP * 2;
        for (int i = 0; i < n; i++) {
            ASSERT_EQ(thread_registry_spawn("tr-oneshot",
                                            tr_oneshot_reap_worker,
                                            &gate, NULL), 0);
            tr_wait_oneshot_settled(&gate, i + 1);
        }
        ASSERT_EQ(atomic_load_explicit(&gate.ran, memory_order_acquire), n);
        ASSERT_EQ(thread_registry_live_count(), 0);
        ASSERT_EQ(thread_registry_unreaped_count(), 1);
        ASSERT_EQ(thread_registry_join_all(5), 0);
        ASSERT_EQ(thread_registry_live_count(), 0);
        ASSERT_EQ(thread_registry_unreaped_count(), 0);
        PASS();
    } _test_next:;

    (void)thread_registry_join_all(5);
    pthread_cond_destroy(&gate.cv);
    pthread_mutex_destroy(&gate.mu);
    return failures;
}

/* Spawn N worker threads. Block (condvar) until all of them reach
 * the top of their poll loop, then assert that toggling the registry
 * shutdown flag drains them. */
static int t_registry_stress_50_threads(void)
{
    int failures = 0;
    thread_registry_reset_for_test();

    TEST("thread_registry: 50 workers all exit on shutdown") {
        struct worker_ctx ctx = {0};
        const int N = 50;

        for (int i = 0; i < N; i++) {
            char name[32];
            snprintf(name, sizeof(name), "tr-worker-%d", i);
            ASSERT_EQ(thread_registry_spawn(name, tr_worker, &ctx, NULL), 0);
        }

        /* Wait for all workers to start polling — the registry count
         * stays at N until trampoline unregister runs. */
        int waited_ms = 0;
        while (atomic_load_explicit(&ctx.started, memory_order_relaxed) < N
               && waited_ms < 5000) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
            nanosleep(&ts, NULL);
            waited_ms += 10;
        }
        ASSERT_EQ(atomic_load_explicit(&ctx.started, memory_order_relaxed),
                  N);
        ASSERT_EQ(thread_registry_live_count(), N);
        ASSERT(!thread_registry_shutdown_requested());

        /* Flip the flag → all workers exit their poll loop. */
        thread_registry_request_shutdown();
        ASSERT(thread_registry_shutdown_requested());

        /* Returned registry-owned pthreads are no longer live, but they stay
         * tracked until join_all reaps their pthread resources. This is the
         * distinction TSan's thread-leak detector requires. */
        waited_ms = 0;
        while ((atomic_load_explicit(&ctx.exited, memory_order_relaxed) < N ||
                thread_registry_live_count() != 0)
               && waited_ms < 5000) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
            nanosleep(&ts, NULL);
            waited_ms += 10;
        }
        ASSERT_EQ(atomic_load_explicit(&ctx.exited, memory_order_relaxed), N);
        ASSERT_EQ(thread_registry_live_count(), 0);
        ASSERT_EQ(thread_registry_unreaped_count(), N);

        /* Join with 10s per-thread budget. Returns the count of
         * stragglers; expect 0 because workers poll at 10 ms. */
        int stragglers = thread_registry_join_all(10);
        ASSERT_EQ(stragglers, 0);
        ASSERT_EQ(atomic_load_explicit(&ctx.exited, memory_order_relaxed),
                  N);
        ASSERT_EQ(thread_registry_live_count(), 0);
        ASSERT_EQ(thread_registry_unreaped_count(), 0);

        PASS();
    } _test_next:;
    return failures;
}

/* Stuck worker — ignores the shutdown flag. join_all must report
 * exactly one straggler and name it. */
static void *tr_stuck_worker(void *arg)
{
    (void)arg;
    /* Sleep past the join_all timeout. */
    struct timespec ts = {.tv_sec = 3, .tv_nsec = 0};
    nanosleep(&ts, NULL);
    return NULL;
}

static int t_registry_reports_straggler(void)
{
    int failures = 0;
    thread_registry_reset_for_test();

    TEST("thread_registry: join_all reports straggler after timeout") {
        ASSERT_EQ(thread_registry_spawn("tr-stuck",
                                        tr_stuck_worker, NULL, NULL),
                  0);
        /* 1-second timeout on a 3-second sleep → exactly one straggler. */
        ASSERT_EQ(thread_registry_join_all(1), 1);
        /* The straggler eventually exits; final sweep drains it. */
        ASSERT_EQ(thread_registry_join_all(5), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int t_registry_owned_join_waits_for_straggler(void)
{
    int failures = 0;
    thread_registry_reset_for_test();

    TEST("thread_registry: owned join never abandons a live worker") {
        ASSERT_EQ(thread_registry_spawn("tr-owned",
                                        tr_stuck_worker, NULL, NULL),
                  0);
        ASSERT_EQ(thread_registry_join_all(0), 1);
        thread_registry_join_all_owned();
        ASSERT_EQ(thread_registry_live_count(), 0);
        ASSERT_EQ(thread_registry_unreaped_count(), 0);
        PASS();
    } _test_next:;
    return failures;
}

struct excluded_worker_ctx {
    _Atomic bool started;
    _Atomic bool release;
};

static void *tr_excluded_worker(void *arg)
{
    struct excluded_worker_ctx *ctx = arg;
    atomic_store_explicit(&ctx->started, true, memory_order_release);
    while (!atomic_load_explicit(&ctx->release, memory_order_acquire)) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static int t_registry_exact_exclusion_retains_provider(void)
{
    int failures = 0;
    thread_registry_reset_for_test();

    TEST("thread_registry: exact exclusion retains dependency provider") {
        struct excluded_worker_ctx ctx;
        atomic_init(&ctx.started, false);
        atomic_init(&ctx.release, false);
        pthread_t provider;
        ASSERT_EQ(thread_registry_spawn("tr-provider", tr_excluded_worker,
                                        &ctx, &provider), 0);
        for (int i = 0; i < 100 &&
                        !atomic_load_explicit(&ctx.started,
                                              memory_order_acquire); i++) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
            nanosleep(&ts, NULL);
        }
        ASSERT(atomic_load_explicit(&ctx.started, memory_order_acquire));

        /* The consumer sweep must neither join nor report this exact provider. */
        ASSERT_EQ(thread_registry_join_all_except(0, &provider, 1), 0);
        ASSERT_EQ(thread_registry_live_count(), 1);
        ASSERT_EQ(thread_registry_unreaped_count(), 1);

        atomic_store_explicit(&ctx.release, true, memory_order_release);
        /* out_tid transferred join ownership to this subsystem fixture. */
        ASSERT_EQ(pthread_join(provider, NULL), 0);
        ASSERT_EQ(thread_registry_live_count(), 0);
        ASSERT_EQ(thread_registry_unreaped_count(), 0);
        PASS();
    } _test_next:;
    return failures;
}

/* spawn returns pthread errno on pthread_create failure. Feed it an
 * obviously broken entry (NULL) and assert the registry doesn't leak
 * a reserved slot on the rejected spawn. */
static int t_registry_rejects_null_entry(void)
{
    int failures = 0;
    thread_registry_reset_for_test();

    TEST("thread_registry: spawn(NULL entry) rejects without leaking slot") {
        int rc = thread_registry_spawn("bad", NULL, NULL, NULL);
        ASSERT_EQ(rc, EINVAL);
        ASSERT_EQ(thread_registry_live_count(), 0);
        ASSERT_EQ(thread_registry_unreaped_count(), 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── thread_registry_snapshot ──────────────────────────────────────────
 *
 * Pinned against live registered workers: the snapshot returns exactly
 * the live entries with their exact registered names, honours the `cap`
 * truncation, and reports 0 for a zero cap. The registry mutex is held
 * only briefly inside the call, so the snapshot is consistent without
 * the callers freezing the world. One function per TEST, as the
 * harness's hardcoded `goto _test_next` requires. */
static int t_registry_snapshot(void)
{
    int failures = 0;
    thread_registry_reset_for_test();

    TEST("thread_registry: snapshot lists exact live names and honours cap") {
        struct worker_ctx ctx = {0};
        const int N = 3;
        for (int i = 0; i < N; i++) {
            char name[32];
            snprintf(name, sizeof(name), "tr-snap-%d", i);
            ASSERT_EQ(thread_registry_spawn(name, tr_worker, &ctx, NULL), 0);
        }
        int waited_ms = 0;
        while (atomic_load_explicit(&ctx.started, memory_order_relaxed) < N
               && waited_ms < 5000) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
            nanosleep(&ts, NULL);
            waited_ms += 10;
        }
        ASSERT_EQ(atomic_load_explicit(&ctx.started, memory_order_relaxed),
                  N);

        struct thread_registry_view out[8];
        int n = thread_registry_snapshot(out, 8);
        ASSERT_EQ(n, N);
        for (int i = 0; i < N; i++) {
            char want[32];
            snprintf(want, sizeof(want), "tr-snap-%d", i);
            ASSERT(strncmp(out[i].name, want, sizeof(out[i].name)) == 0);
        }

        /* cap=2 truncates to exactly 2, preserving registry order. */
        struct thread_registry_view few[2];
        ASSERT_EQ(thread_registry_snapshot(few, 2), 2);
        ASSERT(strncmp(few[0].name, "tr-snap-0", sizeof(few[0].name)) == 0);
        ASSERT(strncmp(few[1].name, "tr-snap-1", sizeof(few[1].name)) == 0);

        /* Zero cap writes nothing and reports 0. */
        unsigned char saved[sizeof out[0]];
        memcpy(saved, &out[0], sizeof saved);
        ASSERT_EQ(thread_registry_snapshot(out, 0), 0);
        ASSERT_EQ(thread_registry_snapshot(out, -1), 0);
        ASSERT_EQ(thread_registry_snapshot(NULL, 1), 0);
        ASSERT(memcmp(&out[0], saved, sizeof saved) == 0);

        thread_registry_request_shutdown();
        ASSERT_EQ(thread_registry_join_all(INT_MAX), 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── health-sweep join budget ────────────────────────────────────────
 *
 * boot_offline_join_workers_or_exit (engine/composition/src/boot_services_
 * shutdown.c) must call health_stop() BEFORE thread_registry_join_all(2):
 * the heartbeat sweeper (zcl_health_sweep) only obeys its own health_stop
 * lifecycle boundary, never the registry's global shutdown flag, so a join
 * that does not stop it first waits on a loop that never exits and hangs
 * the process (never idle silently on an error path). This pins the
 * invariant that ordering relies on: once health_stop() actually returns
 * (it joins the sweeper itself), a subsequent thread_registry_join_all
 * with the SAME 2s production budget reports zero stragglers -- the
 * sweeper is not still occupying a registry slot. health_set_check_
 * interval_ms shortens the sweeper's own poll cadence so this stays fast
 * without an injected clock (the sweeper's nanosleep has no clock seam;
 * this is the same bounded-real-wait idiom test_heartbeat.c already uses
 * for the identical health_start/health_stop pair, not a wall-clock-keyed
 * assertion). */
static int t_registry_health_sweep_joins_after_stop(void)
{
    int failures = 0;
    thread_registry_reset_for_test();
    health_reset_for_test();

    TEST("thread_registry: health sweeper is gone before the join once "
         "health_stop() returns") {
        health_set_check_interval_ms(5);
        ASSERT(health_start());
        health_stop();
        ASSERT_EQ(thread_registry_join_all(2), 0);
        PASS();
    } _test_next:;

    health_reset_for_test();
    return failures;
}

int test_thread_registry(void);

int test_thread_registry(void)
{
    printf("\n=== thread_registry tests ===\n");
    int failures = 0;
    failures += t_introspection_liveness_bounds();
    failures += t_introspection_wait_bounds();
    failures += t_introspection_profile_bounds();
#if defined(__APPLE__)
    failures += t_registry_darwin_stack_headroom();
#endif
    failures += t_registry_rejects_null_entry();
    failures += t_registry_reaps_oneshot_past_cap();
    failures += t_registry_snapshot();
    failures += t_registry_stress_50_threads();
    failures += t_registry_reports_straggler();
    failures += t_registry_owned_join_waits_for_straggler();
    failures += t_registry_exact_exclusion_retains_provider();
    failures += t_registry_health_sweep_joins_after_stop();
    return failures;
}
