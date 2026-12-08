/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright (c) 2014-2017 The Zcash developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 */
// one-result-type-ok:hot-script-verifier
// Background script verifier. A false return is a per-block validation
// failure the caller logs. One pool reuses threads and one job array;
// shutdown joins the workers and frees that array.

#include "bg_validation_internal.h"

#include "validation/tx_verifier.h"
#include "script/interpreter.h"
#include "primitives/transaction.h"
#include "util/safe_alloc.h"
#include "util/log_macros.h"
#include "util/thread_qos.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

/* Callers that ask for more workers still verify every script. */
enum { BG_SCRIPT_POOL_CAP = 8 };

static bool verify_script_item(void *item)
{
    struct script_check_item *sc = item;
    struct tx_sig_checker tsc;
    tx_sig_checker_init(&tsc, sc->tx, sc->input_index,
                        sc->amount, sc->branch_id, &sc->txdata);
    struct sig_checker checker = tx_make_sig_checker(&tsc);

    ScriptError serror = SCRIPT_ERR_OK;
    return verify_script(&sc->tx->vin[sc->input_index].script_sig,
                         &sc->script_pub_key,
                         sc->flags, &checker,
                         sc->branch_id, &serror);
}

/* Small batches and single-worker runs are cheaper to verify inline. */
static bool should_verify_serially(int num_workers, size_t count)
{
    return num_workers <= 1 || count <= 4;
}

/* Index of the first failure, or count when every item verifies. */
static size_t first_failed_script_item(struct script_check_item *items,
                                       size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (!verify_script_item(&items[i]))
            return i;
    }
    return count;
}
static bool verify_scripts_serial(struct script_check_item *items, size_t count)
{
    if (first_failed_script_item(items, count) != count)
        return false;  // raw-return-ok:hot-per-input-verifier-caller-logs-height/tx
    return true;
}

static int cap_pool_workers(int num_workers)
{
    if (num_workers > BG_SCRIPT_POOL_CAP)
        return BG_SCRIPT_POOL_CAP;
    return num_workers;
}

struct script_pool_job {
    struct script_check_item *items;
    size_t start;
    size_t count;
    bool result;
    bool local_failure;
};

struct script_pool_slot {
    int index;
    uint32_t born_epoch;
};

/* Outcome of preparing the worker pthread attribute. */
enum worker_attr_outcome {
    WORKER_ATTR_READY = 0,
    WORKER_ATTR_INIT_FAILED,            /* attr_rc_out holds the error */
    WORKER_ATTR_REFUSED_DESTROYED,      /* QoS refused, attribute destroyed ok */
    WORKER_ATTR_REFUSED_DESTROY_FAILED, /* QoS refused, destroy_rc_out holds it */
};

static pthread_mutex_t g_dispatch = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_wake = PTHREAD_COND_INITIALIZER;
static pthread_cond_t g_done = PTHREAD_COND_INITIALIZER;
static struct script_pool_job *g_jobs;
static pthread_t g_threads[BG_SCRIPT_POOL_CAP];
static struct script_pool_slot g_slots[BG_SCRIPT_POOL_CAP];
static int g_alive;
static int g_expect;
static int g_finished;
static uint32_t g_epoch;
static bool g_stop;
static bool g_atexit_on;
static uint64_t g_spawns;

/* On QoS refusal the attribute is destroyed here. */
static enum worker_attr_outcome prepare_worker_attr(pthread_attr_t *attr,
                                                    int *attr_rc_out,
                                                    int *destroy_rc_out)
{
    *attr_rc_out = 0;
    *destroy_rc_out = 0;

    int attr_rc = pthread_attr_init(attr);
    if (attr_rc != 0) {
        *attr_rc_out = attr_rc;
        return WORKER_ATTR_INIT_FAILED;
    }
    if (zcl_thread_qos_background_attr(attr))
        return WORKER_ATTR_READY;
    *destroy_rc_out = pthread_attr_destroy(attr);
    if (*destroy_rc_out != 0)
        return WORKER_ATTR_REFUSED_DESTROY_FAILED;
    return WORKER_ATTR_REFUSED_DESTROYED;
}

/* QoS-tagged attribute when ready, else NULL (worker sets QoS on entry). */
static pthread_attr_t *worker_create_attr(pthread_attr_t *attr,
                                          bool attr_ready)
{
    return attr_ready ? attr : NULL;
}

static void pool_log_attr(enum worker_attr_outcome outcome,
                          int attr_rc, int destroy_rc)
{
    if (outcome == WORKER_ATTR_INIT_FAILED)
        LOG_WARN("bg.validation",
                 "pthread_attr_init failed (%d); worker will apply background "
                 "QoS on entry", attr_rc);
    if (outcome == WORKER_ATTR_REFUSED_DESTROY_FAILED)
        LOG_WARN("bg.validation",
                 "pthread_attr_destroy after QoS refusal failed: %d",
                 destroy_rc);
}

static void pool_destroy_attr(pthread_attr_t *attr)
{
    int destroy_rc = pthread_attr_destroy(attr);
    if (destroy_rc != 0)
        LOG_WARN("bg.validation",
                 "pthread_attr_destroy after worker creation failed: %d",
                 destroy_rc);
}

static uint32_t pool_next_epoch(uint32_t epoch)
{
    epoch++;
    if (epoch == 0)
        epoch = 1;
    return epoch;
}

/* False: stopping, or this slot has no range. Caller holds g_mu. */
static bool pool_take_job(int index, uint32_t *seen)
{
    while (!g_stop && g_epoch == *seen)
        pthread_cond_wait(&g_wake, &g_mu);
    if (g_stop)
        return false;
    *seen = g_epoch;
    return index < g_expect;
}

/* Stop at the first failing item and note an allocation miss. */
static void pool_run_job(struct script_pool_job *job)
{
    uint64_t before = zcl_alloc_failure_count();
    size_t i;

    job->result = true;
    job->local_failure = false;
    for (i = 0; i < job->count; i++) {
        if (!verify_script_item(&job->items[job->start + i])) {
            job->result = false;
            job->local_failure = zcl_alloc_failure_count() != before;
            return;
        }
    }
}

static void pool_finish_job(int index, const struct script_pool_job *job)
{
    g_jobs[index].result = job->result;
    g_jobs[index].local_failure = job->local_failure;
    g_finished++;
    pthread_cond_signal(&g_done);
}
static void *pool_worker(void *arg)
{
    struct script_pool_slot *slot = arg;
    int index = slot->index;
    uint32_t seen;

    (void)zcl_thread_qos_background();
    seen = slot->born_epoch;
    pthread_mutex_lock(&g_mu);
    for (;;) {
        struct script_pool_job job;
        bool mine = pool_take_job(index, &seen);
        if (g_stop)
            break;
        if (!mine)
            continue;
        job = g_jobs[index];
        pthread_mutex_unlock(&g_mu);
        pool_run_job(&job);
        pthread_mutex_lock(&g_mu);
        pool_finish_job(index, &job);
    }
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

static int pool_spawn_up_to(int want, pthread_attr_t *attr)
{
    int i;

    for (i = g_alive; i < want; i++) {
        int rc;
        g_slots[i].index = i;
        g_slots[i].born_epoch = g_epoch;
        /* raw-pthread-ok: persistent script pool joined by shutdown */
        rc = pthread_create(&g_threads[i], attr, pool_worker, &g_slots[i]);
        if (rc != 0) {
            LOG_WARN("bg.validation",
                     "pthread_create failed (%d) for pool worker %d/%d; "
                     "verifying the batch serially",
                     rc, i, want);
            return -1; /* raw-return-ok:spawn-warn-above */
        }
        g_spawns++;
        g_alive = i + 1;
    }
    return 0;
}

static void pool_stop_and_join(void)
{
    pthread_t threads[BG_SCRIPT_POOL_CAP];
    int n;
    int i;

    pthread_mutex_lock(&g_mu);
    n = g_alive;
    for (i = 0; i < n; i++)
        threads[i] = g_threads[i];
    g_alive = 0;
    g_stop = true;
    pthread_cond_broadcast(&g_wake);
    pthread_mutex_unlock(&g_mu);
    for (i = 0; i < n; i++)
        pthread_join(threads[i], NULL);
    pthread_mutex_lock(&g_mu);
    g_stop = false;
    g_epoch = 0;
    g_expect = 0;
    g_finished = 0;
    pthread_mutex_unlock(&g_mu);
}

static void pool_free_jobs(void)
{
    free(g_jobs);
    g_jobs = NULL;
}

static int pool_alloc_jobs(void)
{
    if (g_jobs)
        return 0;
    g_jobs = zcl_calloc((size_t)BG_SCRIPT_POOL_CAP, sizeof(*g_jobs),
                        "bg_valid script pool");
    if (!g_jobs) {
        LOG_ERR("bg.validation",
                "script pool allocation failed (nthreads=%d)",
                BG_SCRIPT_POOL_CAP);
        return -1; /* raw-return-ok:alloc-err-above */
    }
    return 0;
}

void bg_validation_scripts_pool_shutdown(void);

static void pool_on_exit(void)
{
    bg_validation_scripts_pool_shutdown();
}

static void pool_arm_atexit(void)
{
    if (g_atexit_on)
        return;
    if (atexit(pool_on_exit) != 0) {
        LOG_WARN("bg.validation",
                 "atexit registration for the script pool failed");
        return;
    }
    g_atexit_on = true;
}

/* On failure, join anything started and free the scratch array. */
static int pool_ensure(int want)
{
    pthread_attr_t attr;
    int attr_rc = 0;
    int destroy_rc = 0;
    enum worker_attr_outcome outcome;
    bool ready;
    int rc;

    pool_arm_atexit();
    if (pool_alloc_jobs() != 0)
        return -1; /* raw-return-ok:alloc-err-above */
    if (g_alive >= want)
        return 0;
    outcome = prepare_worker_attr(&attr, &attr_rc, &destroy_rc);
    pool_log_attr(outcome, attr_rc, destroy_rc);
    ready = outcome == WORKER_ATTR_READY;
    rc = pool_spawn_up_to(want, worker_create_attr(&attr, ready));
    if (ready)
        pool_destroy_attr(&attr);
    if (rc != 0) {
        pool_stop_and_join();
        pool_free_jobs();
        return -1; /* raw-return-ok:spawn-warn-above */
    }
    return 0;
}

/* First (count % nthreads) ranges take one extra item. Caller holds g_mu. */
static void assign_pool_jobs(struct script_check_item *items,
                             int nthreads, size_t count)
{
    size_t per_thread = count / (size_t)nthreads;
    size_t remainder = count % (size_t)nthreads;
    size_t offset = 0;
    int t;

    for (t = 0; t < nthreads; t++) {
        g_jobs[t].items = items;
        g_jobs[t].start = offset;
        g_jobs[t].count = per_thread + (t < (int)remainder ? 1u : 0u);
        g_jobs[t].result = true;
        g_jobs[t].local_failure = false;
        offset += g_jobs[t].count;
    }
}

static bool pool_collect(int nthreads, bool *local_out)
{
    bool ok = true;
    bool local = false;
    int t;

    for (t = 0; t < nthreads; t++) {
        if (!g_jobs[t].result)
            ok = false;
        if (g_jobs[t].local_failure)
            local = true;
    }
    *local_out = local;
    return ok;
}

static bool pool_dispatch(struct script_check_item *items,
                          size_t count, int nthreads)
{
    bool local = false;
    bool ok;

    pthread_mutex_lock(&g_mu);
    g_epoch = pool_next_epoch(g_epoch);
    g_expect = nthreads;
    g_finished = 0;
    assign_pool_jobs(items, nthreads, count);
    pthread_cond_broadcast(&g_wake);
    while (g_finished < g_expect)
        pthread_cond_wait(&g_done, &g_mu);
    ok = pool_collect(nthreads, &local);
    pthread_mutex_unlock(&g_mu);
    if (local)
        zcl_alloc_note_failure();
    return ok;
}

static int pool_width(int num_workers, size_t count)
{
    int n = num_workers;
    if (n > g_alive)
        n = g_alive;
    if ((size_t)n > count)
        n = (int)count;
    return n;
}

void bg_validation_scripts_pool_shutdown(void)
{
    pthread_mutex_lock(&g_dispatch);
    pool_stop_and_join();
    pool_free_jobs();
    pthread_mutex_unlock(&g_dispatch);
}

uint64_t bg_validation_scripts_pool_spawn_count(void)
{
    uint64_t n;

    pthread_mutex_lock(&g_dispatch);
    n = g_spawns;
    pthread_mutex_unlock(&g_dispatch);
    return n;
}

/* Serial for small batches and when the pool cannot start. */
bool bg_validation_verify_scripts_parallel(struct script_check_item *items,
                                           size_t count, int num_workers)
{
    int capped;
    int width;
    bool ok;

    if (count == 0)
        return true;
    capped = cap_pool_workers(num_workers);
    if (should_verify_serially(capped, count))
        return verify_scripts_serial(items, count);

    pthread_mutex_lock(&g_dispatch);
    width = pool_ensure(capped) == 0 ? pool_width(capped, count) : 0;
    if (width <= 1)
        ok = verify_scripts_serial(items, count);
    else
        ok = pool_dispatch(items, count, width);
    pthread_mutex_unlock(&g_dispatch);
    return ok;
}
