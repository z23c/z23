/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * thread_registry: spawn, track, and drain z23's
 * pthread population. See `util/thread_registry.h` for the API
 * contract and rationale. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE  /* pthread_timedjoin_np, pthread_setname_np */
#endif

#include "platform/time_compat.h"
#include "platform/thread_compat.h"
#include "util/thread_registry.h"
#include "util/safe_alloc.h"
#include "util/signal_handler.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Bounded fixed-size table.  Heap would be simpler but registering
 * from inside pthread creation paths is easier to reason about without
 * allocator round-trips, and the cap catches runaway thread growth. */
struct entry {
    pthread_t tid;
    char      name[48];
    bool      occupied;
    bool      running;
    bool      registry_owns_join;
    bool      registry_joining;
};

static struct entry         g_entries[ZCL_THREAD_REGISTRY_CAP];
static pthread_mutex_t      g_mu = PTHREAD_MUTEX_INITIALIZER;
/* Signaled when a join claim is released (slot cleared or joining dropped). */
static pthread_cond_t       g_join_cv = PTHREAD_COND_INITIALIZER;
static _Atomic bool         g_shutdown = false;

/* A finished registry-owned worker has already cleared `running`. The
 * deadline only covers the trampoline return that follows unregister. */
#define ZCL_THREAD_REGISTRY_REAP_TIMEOUT_SEC 5

/* The trampoline records normal exit. Registry-owned pthreads (spawned with
 * out_tid == NULL) stay occupied until spawn reaps them or join_all joins
 * them. A returned joinable pthread still consumes a stack and a registry
 * slot, so it must not disappear from the ownership table before that join.
 * Caller-owned pthreads unregister on exit because their subsystem retained
 * the tid and is contractually responsible for joining it.
 * Allocated per-spawn and freed in the trampoline. */
struct trampoline_args {
    void *(*entry)(void *);
    void  *arg;
};

static void *thread_registry_trampoline(void *raw)
{
    struct trampoline_args *ta = raw;
    void *(*entry)(void *) = ta->entry;
    void *arg = ta->arg;
    free(ta);
#if defined(__APPLE__)
    if (signal_handler_thread_prepare() != 0)
        fprintf(stderr, "[thread_registry] Could not prepare crash reporting for this background task: %s. Include this message when reporting a crash.\n",
                strerror(errno));
#endif
    void *ret = entry(arg);

    thread_registry_unregister_self();
    return ret;
}

/* Caller must hold g_mu. Returns the first unoccupied slot index, or
 * -1 when the table is full. */
static int thread_registry_find_free_slot_locked(void)
{
    for (int i = 0; i < ZCL_THREAD_REGISTRY_CAP; i++) {
        if (!g_entries[i].occupied) return i;
    }
    return -1;
}

static void thread_registry_set_entry_name(struct entry *e,
                                           const char *name)
{
    strncpy(e->name, name ? name : "?", sizeof(e->name) - 1);
    e->name[sizeof(e->name) - 1] = '\0';
}

static void thread_registry_set_out_tid(pthread_t *out_tid, pthread_t tid)
{
    if (out_tid) *out_tid = tid;
}

static void thread_registry_set_thread_name(pthread_t tid,
                                            const char *name)
{
#if defined(__linux__) || defined(_WIN32)
    /* pthread_setname_np accepts up to 15 chars + NUL; silently
     * truncate without propagating failure — diagnostics only. */
    char short_name[16];
    strncpy(short_name, name ? name : "zcl-thread", sizeof(short_name) - 1);
    short_name[sizeof(short_name) - 1] = '\0';
    (void)pthread_setname_np(tid, short_name);
#else
    (void)tid;
    (void)name;
#endif
}

static void thread_registry_join_deadline(struct timespec *ts, int timeout_sec);
static bool thread_registry_tid_is_excluded(pthread_t tid,
                                            const pthread_t *excluded,
                                            size_t excluded_count);

/* Same portable join as thread_registry_join_all: platform_thread_join_until
 * (timedjoin on Linux, waitable handle on Win32, try-join poll elsewhere).
 * Retries EINTR against the same absolute deadline. Never call while holding
 * g_mu. */
static int thread_registry_join_until(pthread_t tid, const struct timespec *ts)
{
    int rc;
    do {
        rc = platform_thread_join_until(tid, NULL, ts);
    } while (rc == EINTR);
    return rc;
}

/* Caller holds g_mu. Claim one finished registry-owned row at or after
 * start_slot that this thread can join. Skips rows already claimed and skips
 * the caller so a thread that unregistered itself cannot join itself. */
static int thread_registry_claim_finished_locked(int start_slot,
                                                 pthread_t *out_tid)
{
    pthread_t self = pthread_self();
    for (int i = start_slot; i < ZCL_THREAD_REGISTRY_CAP; i++) {
        struct entry *e = &g_entries[i];
        if (!e->occupied || e->running || !e->registry_owns_join ||
            e->registry_joining || pthread_equal(e->tid, self))
            continue;
        e->registry_joining = true;
        *out_tid = e->tid;
        return i;
    }
    return -1;
}

/* Caller holds g_mu. Publish the result of a join claimed earlier.
 * Success always drops the row. Failure releases the claim so a later
 * reap or join_all can retry. A timed join of a caller-owned row that
 * has already exited drops that row too, matching join_all. */
static void thread_registry_note_join_locked(int slot, pthread_t tid, int rc,
                                             bool drop_finished_caller)
{
    struct entry *e = &g_entries[slot];
    if (!e->occupied || !pthread_equal(e->tid, tid)) {
        pthread_cond_broadcast(&g_join_cv);
        return;
    }
    if (rc == 0) {
        memset(e, 0, sizeof(*e));
    } else {
        e->registry_joining = false;
        if (drop_finished_caller && !e->running && !e->registry_owns_join)
            memset(e, 0, sizeof(*e));
    }
    pthread_cond_broadcast(&g_join_cv);
}

/* Caller holds g_mu. Exclusive claim for join_all. Waits while another
 * joiner holds the same tid, then claims it. A slot another joiner already
 * reaped, or a tid that was replaced, is left alone so the pthread is
 * joined exactly once. */
static bool thread_registry_claim_slot_join_locked(int slot,
                                                   const pthread_t *excluded,
                                                   size_t excluded_count,
                                                   pthread_t *out_tid,
                                                   char *name)
{
    if (!g_entries[slot].occupied)
        return false;
    pthread_t seen = g_entries[slot].tid;
    for (;;) {
        struct entry *e = &g_entries[slot];
        if (!e->occupied || !pthread_equal(e->tid, seen))
            return false;
        if (thread_registry_tid_is_excluded(e->tid, excluded, excluded_count))
            return false;
        if (!e->registry_joining)
            break;
        if (pthread_cond_wait(&g_join_cv, &g_mu) != 0)
            return false;
    }
    g_entries[slot].registry_joining = true;
    *out_tid = g_entries[slot].tid;
    memcpy(name, g_entries[slot].name, sizeof(g_entries[slot].name));
    return true;
}

static bool thread_registry_reap_one(int slot, pthread_t tid)
{
    struct timespec ts;
    thread_registry_join_deadline(&ts, ZCL_THREAD_REGISTRY_REAP_TIMEOUT_SEC);
    int rc = thread_registry_join_until(tid, &ts);
    if (rc != 0) {
        fprintf(stderr,  // obs-ok:helper-context-logged
                "[thread_registry] reap of finished worker failed: "
                "rc=%d: %s\n",
                rc, strerror(rc));
    }
    pthread_mutex_lock(&g_mu);
    thread_registry_note_join_locked(slot, tid, rc, false);
    pthread_mutex_unlock(&g_mu);
    return rc == 0;
}

/* Join every finished registry-owned row in one bounded pass. The join itself
 * always runs outside g_mu. Advancing next_slot ensures a single slow or
 * timed-out row neither spins nor blocks reaping higher-numbered rows. */
static void thread_registry_reap_finished(void)
{
    for (int next_slot = 0; next_slot < ZCL_THREAD_REGISTRY_CAP; ) {
        pthread_mutex_lock(&g_mu);
        pthread_t tid;
        memset(&tid, 0, sizeof(tid));
        int slot = thread_registry_claim_finished_locked(next_slot, &tid);
        pthread_mutex_unlock(&g_mu);
        if (slot < 0)
            return;
        (void)thread_registry_reap_one(slot, tid);
        next_slot = slot + 1;
    }
}

int thread_registry_spawn(const char *name,
                          void *(*entry)(void *), void *arg,
                          pthread_t *out_tid)
{
    thread_registry_reap_finished();
    if (!entry) return EINVAL;

#if defined(__APPLE__)
    pthread_attr_t attr;
    int attr_rc = pthread_attr_init(&attr);
    if (attr_rc != 0) return attr_rc;
    attr_rc = pthread_attr_setstacksize(
        &attr, (size_t)ZCL_DARWIN_THREAD_STACK_BYTES);
    if (attr_rc != 0) {
        int destroy_rc = pthread_attr_destroy(&attr);
        if (destroy_rc != 0)
            fprintf(stderr, "[thread_registry] pthread_attr_destroy: %s\n",
                    strerror(destroy_rc));
        return attr_rc;
    }
#endif

    struct trampoline_args *ta = zcl_malloc(sizeof(*ta),
                                             "thread_registry_trampoline");
    if (!ta) {
#if defined(__APPLE__)
        int destroy_rc = pthread_attr_destroy(&attr);
        if (destroy_rc != 0)
            fprintf(stderr, "[thread_registry] pthread_attr_destroy: %s\n",
                    strerror(destroy_rc));
#endif
        return ENOMEM;
    }
    ta->entry = entry;
    ta->arg   = arg;

    /* Reserve a slot BEFORE pthread_create so we can't race with an
     * immediate exit + lifecycle publication. */
    pthread_mutex_lock(&g_mu);
    int slot = thread_registry_find_free_slot_locked();
    if (slot < 0) {
        pthread_mutex_unlock(&g_mu);
        free(ta);
#if defined(__APPLE__)
        int destroy_rc = pthread_attr_destroy(&attr);
        if (destroy_rc != 0)
            fprintf(stderr, "[thread_registry] pthread_attr_destroy: %s\n",
                    strerror(destroy_rc));
#endif
        fprintf(stderr, "[thread_registry] capacity %d exceeded — "
                "cannot spawn '%s'\n",
                ZCL_THREAD_REGISTRY_CAP, name ? name : "?");
        return -1;
    }
    g_entries[slot].occupied = true;
    g_entries[slot].running = true;
    g_entries[slot].registry_owns_join = (out_tid == NULL);
    g_entries[slot].registry_joining = false;
    /* tid filled in after pthread_create succeeds. */
    thread_registry_set_entry_name(&g_entries[slot], name);
    /* Keep g_mu held across create + tid publication. A very short-lived
     * child can reach trampoline unregister immediately; without this barrier
     * it observes an uninitialised tid, misses its slot, and strands an active
     * registry entry forever. The child merely blocks on g_mu until its tid is
     * fully published. */
    pthread_t tid;
    int rc = pthread_create(&tid,
#if defined(__APPLE__)
                            &attr,
#else
                            NULL,
#endif
                            thread_registry_trampoline, ta);
#if defined(__APPLE__)
    int destroy_rc = pthread_attr_destroy(&attr);
    if (destroy_rc != 0)
        fprintf(stderr, "[thread_registry] pthread_attr_destroy: %s\n",
                strerror(destroy_rc));
#endif
    if (rc != 0) {
        memset(&g_entries[slot], 0, sizeof(g_entries[slot]));
        pthread_mutex_unlock(&g_mu);
        free(ta);
        return rc;
    }

    g_entries[slot].tid = tid;
    pthread_mutex_unlock(&g_mu);

    thread_registry_set_out_tid(out_tid, tid);

    thread_registry_set_thread_name(tid, name);

    return 0;
}

bool thread_registry_shutdown_requested(void)
{
    return atomic_load_explicit(&g_shutdown, memory_order_acquire);
}

void thread_registry_request_shutdown(void)
{
    atomic_store_explicit(&g_shutdown, true, memory_order_release);
}

void thread_registry_unregister_self(void)
{
    pthread_t self = pthread_self();
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < ZCL_THREAD_REGISTRY_CAP; i++) {
        if (g_entries[i].occupied &&
            pthread_equal(g_entries[i].tid, self)) {
            g_entries[i].running = false;
            if (!g_entries[i].registry_owns_join &&
                !g_entries[i].registry_joining)
                memset(&g_entries[i], 0, sizeof(g_entries[i]));
            break;
        }
    }
    pthread_mutex_unlock(&g_mu);
}

static bool thread_registry_tid_is_excluded(
    pthread_t tid, const pthread_t *excluded, size_t excluded_count)
{
    if (!excluded)
        return false;
    for (size_t i = 0; i < excluded_count; i++) {
        if (pthread_equal(tid, excluded[i]))
            return true;
    }
    return false;
}

/* Saturate at time_t's actual limit, including 32-bit MinGW time_t builds. */
static void thread_registry_join_deadline(struct timespec *ts, int timeout_sec)
{
    platform_time_realtime_timespec(ts);
    uintmax_t limit = _Generic(ts->tv_sec,
        char: CHAR_MAX, signed char: SCHAR_MAX, unsigned char: UCHAR_MAX,
        short: SHRT_MAX, unsigned short: USHRT_MAX,
        int: INT_MAX, long: LONG_MAX, long long: LLONG_MAX,
        unsigned int: UINT_MAX, unsigned long: ULONG_MAX,
        unsigned long long: ULLONG_MAX);
    if (ts->tv_sec > 0 && (uintmax_t)timeout_sec > limit - (uintmax_t)ts->tv_sec)
        ts->tv_sec = (time_t)limit;
    else
        ts->tv_sec += timeout_sec;
}

int thread_registry_join_all_except(int timeout_sec,
                                    const pthread_t *excluded,
                                    size_t excluded_count)
{
    if (timeout_sec < 0) timeout_sec = 0;
    int failed = 0;

    for (int i = 0; i < ZCL_THREAD_REGISTRY_CAP; i++) {
        pthread_mutex_lock(&g_mu);
        pthread_t tid;
        char name[sizeof(g_entries[i].name)];
        memset(&tid, 0, sizeof(tid));
        memset(name, 0, sizeof(name));
        bool claim = thread_registry_claim_slot_join_locked(
            i, excluded, excluded_count, &tid, name);
        pthread_mutex_unlock(&g_mu);
        if (!claim)
            continue;

        struct timespec ts;
        thread_registry_join_deadline(&ts, timeout_sec);
        int rc = thread_registry_join_until(tid, &ts);
        if (rc != 0) {
            fprintf(stderr, "[thread_registry] straggler after %ds: "  // obs-ok:helper-context-logged
                    "'%s' (rc=%d: %s)\n",
                    timeout_sec, name, rc, strerror(rc));
            failed++;
        }
        pthread_mutex_lock(&g_mu);
        thread_registry_note_join_locked(i, tid, rc, true);
        pthread_mutex_unlock(&g_mu);
    }
    return failed;
}

int thread_registry_join_all(int timeout_sec)
{
    return thread_registry_join_all_except(timeout_sec, NULL, 0);
}

void thread_registry_join_all_owned_except(const pthread_t *excluded,
                                           size_t excluded_count)
{
    for (int i = 0; i < ZCL_THREAD_REGISTRY_CAP; i++) {
        pthread_mutex_lock(&g_mu);
        pthread_t tid;
        char name[sizeof(g_entries[i].name)];
        memset(&tid, 0, sizeof(tid));
        memset(name, 0, sizeof(name));
        bool claim = thread_registry_claim_slot_join_locked(
            i, excluded, excluded_count, &tid, name);
        pthread_mutex_unlock(&g_mu);
        if (!claim)
            continue;

        fprintf(stderr,  // obs-ok:shutdown-owner-join-progress
                "[thread_registry] retaining ownership while joining '%s'\n",
                name);
        int rc;
        do {
            rc = pthread_join(tid, NULL);
        } while (rc == EINTR);

        if (rc != 0) {
            fprintf(stderr,  // obs-ok:shutdown-watchdog-propagates-join-failure
                    "[thread_registry] blocking join of '%s' failed: "
                    "rc=%d: %s\n",
                    name, rc, strerror(rc));
            /* Keep the registry entry active. The caller's shutdown watchdog
             * remains responsible for a truthful unclean process exit; we
             * must not manufacture a successful ownership handoff. */
        }
        pthread_mutex_lock(&g_mu);
        thread_registry_note_join_locked(i, tid, rc, rc == ESRCH);
        pthread_mutex_unlock(&g_mu);
    }
}

void thread_registry_join_all_owned(void)
{
    thread_registry_join_all_owned_except(NULL, 0);
}

int thread_registry_live_count(void)
{
    int n = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < ZCL_THREAD_REGISTRY_CAP; i++)
        if (g_entries[i].running) n++;
    pthread_mutex_unlock(&g_mu);
    return n;
}

int thread_registry_unreaped_count(void)
{
    int n = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < ZCL_THREAD_REGISTRY_CAP; i++)
        if (g_entries[i].occupied) n++;
    pthread_mutex_unlock(&g_mu);
    return n;
}

int thread_registry_snapshot(struct thread_registry_view *out, int cap)
{
    if (!out || cap <= 0) return 0;
    int n = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < ZCL_THREAD_REGISTRY_CAP && n < cap; i++) {
        if (!g_entries[i].running) continue;
        out[n].tid = g_entries[i].tid;
        memcpy(out[n].name, g_entries[i].name, sizeof(out[n].name));
        n++;
    }
    pthread_mutex_unlock(&g_mu);
    return n;
}

void thread_registry_reset_for_test(void)
{
    pthread_mutex_lock(&g_mu);
    memset(g_entries, 0, sizeof(g_entries));
    atomic_store_explicit(&g_shutdown, false, memory_order_release);
    pthread_cond_broadcast(&g_join_cv);
    pthread_mutex_unlock(&g_mu);
}
