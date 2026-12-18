/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "jobs/node_pace.h"
#include "supervisors/self_heal.h"
#include "util/log_macros.h"

#include "event/event.h"
#include "framework/condition.h"
#include "platform/time_compat.h"
#include "services/service_state_driver.h"
#include "services/sticky_escalator.h"
#include "storage/progress_store.h"
#include "util/blocker.h"
#include "supervisors/domains.h"
#include "util/supervisor.h"
#include "util/thread_registry.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* Why a dedicated thread (the never-freeze law)
 * ---------------------------------------------
 * The condition engine's detect() probes and remedies can each run for
 * seconds (SQL over the progress store, a reducer-frontier reconcile, a
 * chainstate copy). Running the engine inline on the root supervisor sweep
 * thread is unsafe: supervisor_sweep_heartbeat() is bumped once per
 * sweep_once() before any child callback runs, so a heavy pass freezes the
 * heartbeat and the backstop declares a FATAL ">=30s sweep frozen".
 *
 * Instead the engine runs on a dedicated `zcl_self_heal` runner thread. The
 * supervisor only SUPERVISES the runner's heartbeat — a remedy that hangs past
 * SELF_HEAL_STALL_DEADLINE_SECS becomes a NAMED blocker (self_heal.worker_
 * wedged), never a frozen liveness root. The root sweep keeps beating no matter
 * how slow a remedy is. The runner heartbeats once per loop AND (via the
 * condition-engine progress hook) between every condition, so only a single
 * phase that never returns can lapse the deadline. */

#define SELF_HEAL_PERIOD_SECS 5
/* A phase that never returns is a genuine wedge worth naming; a normal
 * multi-second pass must never trip this. With the per-condition heartbeat
 * hook, only a single hung remedy can lapse it. */
#define SELF_HEAL_STALL_DEADLINE_SECS 120

static struct main_state *g_ms;
static struct liveness_contract g_contract;
static struct liveness_contract g_service_poll_contract;
static bool g_service_poll_contract_initialized;
static _Atomic supervisor_child_id g_id = SUPERVISOR_INVALID_ID;
static supervisor_child_id g_service_poll_id = SUPERVISOR_INVALID_ID;
/* Claimed once by the registering caller. g_id is only published at the end of
 * registration, so an atomic_load(&g_id) check-then-init still lets a second
 * concurrent call double-initialize (g_ms, the condition engine main state,
 * the contract). This CAS lets exactly one caller run the init body. */
static _Atomic bool g_registered = false;

/* Serialize thread ownership across startup, rollback and joining. Workers
 * only read the stop flag and never take the lifecycle lock. */
static pthread_mutex_t g_lifecycle_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic bool g_stop_requested = false;
static pthread_t    g_worker_tid;
static bool g_worker_tid_set;
static pthread_t g_service_poll_tid;
static bool g_service_poll_tid_set;
static _Atomic bool g_service_poll_pending;
static _Atomic(const char *) g_phase = "idle";

#ifdef ZCL_TESTING
static _Atomic(self_heal_test_service_poll_fn) g_service_poll_test_hook;

static void self_heal_service_poll_test_note(bool before_driver)
{
    self_heal_test_service_poll_fn hook = atomic_load(&g_service_poll_test_hook);
    if (hook)
        hook(before_driver);
}
#endif

/* Fine-grained liveness: refresh the runner heartbeat between conditions so a
 * long multi-condition pass never lapses the stall deadline. Cheap atomic. */
static void self_heal_engine_progress(void)
{
    supervisor_tick(atomic_load(&g_id));
}

/* Conditions that guard the device rather than sync progress. They keep running
 * while the app has the node paused: a paused phone still receives headers,
 * mempool traffic and block data, so disk, memory and clock pressure must be
 * relieved. Every other condition judges tip progress and is held. */
static const char *const k_hold_exempt[] = {
    "disk_full_pause", "disk_low_pause", "memory_pressure_high",
    "segment_corruption", "clock_skew_reconcile", "batch_fsync_slow",
    "state_auditor_mismatch", "tor_start_failed", "rpc_start_failed",
};

static bool self_heal_hold_skips(const struct condition *cond)
{
    if (!node_pace_hold_recovery())
        return false;  // raw-return-ok:hold-predicate-not-a-failure
    for (size_t i = 0; i < sizeof(k_hold_exempt) / sizeof(k_hold_exempt[0]); i++)
        if (strcmp(cond->name, k_hold_exempt[i]) == 0)
            return false;  // raw-return-ok:hold-predicate-not-a-failure
    return true;
}

/* Service-state persistence takes the progress transaction lock. Defer the
 * whole optional poll when that lock is already busy, so the driver does not
 * advance the in-memory state and then wait to persist it. Release the probe
 * before entering the driver because its tip evaluator takes other locks.
 * This is an admission sample. The driver still owns its lock ordering. */
static void self_heal_poll_service_state(void)
{
    static bool deferred;
    if (!progress_store_tx_trylock()) {
        if (!deferred) {
            long tid = 0;
            int64_t held_us = 0;
            (void)progress_store_tx_holder(&tid, &held_us);
            LOG_INFO("self_heal", "service-state poll deferred: "
                     "lock=progress_store_tx_lock owner_tid=%ld held_us=%lld",
                     tid, (long long)held_us);
        }
        deferred = true;
        return;
    }
    progress_store_tx_unlock();
    deferred = false;
#ifdef ZCL_TESTING
    self_heal_service_poll_test_note(true);
#endif
    service_state_driver_tick();
}

/* One full self-heal pass, driven by the dedicated runner thread. */
static void self_heal_run_once(void)
{
    if (!g_ms) return;
    bool hold = node_pace_hold_recovery();
    atomic_store(&g_phase, "condition_engine_tick");
    condition_engine_tick();
    /* While paused, device-pressure conditions still run, and blocker
     * escapes and sticky recovery are held. */
    if (!hold) {
        atomic_store(&g_phase, "blocker_supervisor_sweep");
        (void)blocker_supervisor_sweep();
        atomic_store(&g_phase, "sticky_escalator_drive");
        sticky_escalator_drive();
    }
    /* Coalesce requests while the observer is busy. The condition runner
     * never waits for the driver to acquire a lock or persist its result. */
    atomic_store(&g_service_poll_pending, true);
    if (!hold) {
        atomic_store(&g_phase, "condition_engine_get_active_count");
        supervisor_progress(atomic_load(&g_id),
                            (int64_t)condition_engine_get_active_count());
    }
    atomic_store(&g_phase, "idle");
}

/* Runs on the dedicated supervisor stall-delivery worker (edge-triggered,
 * once) when the runner heartbeat lapses. Name the wedge as an operator
 * blocker and page without delaying the root supervisor sweep. */
static void self_heal_on_stall(struct liveness_contract *c)
{
    bool service_poll = c == &g_service_poll_contract;
    const char *phase = service_poll ? "service_state_poll" : atomic_load(&g_phase);
    long owner = 0;
    int64_t held_us = 0;
    (void)progress_store_tx_holder(&owner, &held_us);
    char reason[BLOCKER_REASON_MAX];
    snprintf(reason, sizeof(reason),
             "self-heal heartbeat lapsed phase=%s observed "
             "progress_store_tx_lock owner_tid=%ld held_us=%lld",
             phase, owner, (long long)held_us);
    if (service_poll) {
        LOG_WARN("self_heal", "%s", reason);
        event_emitf(EV_OPERATOR_NEEDED, 0, "check=self_heal.service_poll_wedged %s",
                    reason);
        return;
    }
    struct blocker_record rec;
    if (blocker_init(&rec, "self_heal.worker_wedged", "self_heal",
                     BLOCKER_TRANSIENT, reason) &&
        blocker_set(&rec) == 0)
        event_emitf(EV_OPERATOR_NEEDED, 0, "check=self_heal.worker_wedged %s", reason);
}

static bool self_heal_stopping(void)
{
    return atomic_load(&g_stop_requested) || thread_registry_shutdown_requested();
}

static void self_heal_sleep_slice(void)
{
    struct timespec req = { 0, 100L * 1000000L };
    nanosleep(&req, NULL);
}

static void *self_heal_service_poll_main(void *arg)
{
    (void)arg;
    supervisor_worker_alive(g_service_poll_id);
    while (!self_heal_stopping()) {
        if (atomic_exchange(&g_service_poll_pending, false)) {
            self_heal_poll_service_state();
#ifdef ZCL_TESTING
            self_heal_service_poll_test_note(false);
#endif
        }
        supervisor_tick(g_service_poll_id);
        self_heal_sleep_slice();
    }
    supervisor_worker_exited(g_service_poll_id);
    return NULL;
}

static void *self_heal_worker_main(void *arg)
{
    (void)arg;
    supervisor_child_id id = atomic_load(&g_id);
    supervisor_worker_alive(id);

    while (!self_heal_stopping()) {
        self_heal_run_once();
        supervisor_tick(id);            /* per-loop heartbeat */
        /* A completed pass means the runner is beating again: self-clear a
         * prior wedge blocker so a transient (recovered) hang does not leave a
         * stale operator page. Idempotent no-op when it was never set. */
        atomic_store(&g_phase, "blocker_clear");
        if (blocker_exists("self_heal.worker_wedged"))
            blocker_clear("self_heal.worker_wedged");
        atomic_store(&g_phase, "idle");

        /* Sleep in short slices so stop/shutdown and urgent conditions
         * (e.g. a completed checkpoint rung window awaiting respawn) wake
         * within 100 ms instead of waiting through the full 5 s period. */
        for (int i = 0; i < SELF_HEAL_PERIOD_SECS * 10 && !self_heal_stopping(); i++) {
            self_heal_sleep_slice();
            if (!node_pace_hold_recovery() && condition_engine_has_urgent())
                break;
        }
    }

    supervisor_worker_exited(id);
    thread_registry_unregister_self();
    return NULL;
}

static bool self_heal_start_service_poll(void)
{
    if (g_service_poll_tid_set)
        return true;
    /* A sweep snapshot can outlive registration. Initialize the static
     * contract only once. */
    if (!g_service_poll_contract_initialized) {
        liveness_contract_init(&g_service_poll_contract, "self_heal.service_poll");
        g_service_poll_contract.on_stall = self_heal_on_stall;
        g_service_poll_contract_initialized = true;
    }
    g_service_poll_id = supervisor_register_in_domain(g_op_sup, &g_service_poll_contract);
    if (g_service_poll_id == SUPERVISOR_INVALID_ID) {
        LOG_FAIL("self_heal", "service-state poll unavailable: registration failed");
    }
    int rc = thread_registry_spawn("zcl_service_poll", self_heal_service_poll_main,
                                   NULL, &g_service_poll_tid); // supervised:self_heal.service_poll
    if (rc != 0) {
        supervisor_unregister(g_service_poll_id);
        g_service_poll_id = SUPERVISOR_INVALID_ID;
        LOG_FAIL("self_heal", "service-state poll unavailable: spawn rc=%d", rc);
    }
    supervisor_set_progress_exempt(g_service_poll_id,
                                   "service state may stay stable across polls");
    supervisor_tick(g_service_poll_id);
    supervisor_set_deadline(g_service_poll_id, SELF_HEAL_STALL_DEADLINE_SECS);
    g_service_poll_tid_set = true;
    return true;
}

static void self_heal_join_service_poll(void)
{
    if (!g_service_poll_tid_set)
        return;
    pthread_join(g_service_poll_tid, NULL);
    supervisor_set_deadline(g_service_poll_id, 0);
    supervisor_unregister(g_service_poll_id);
    g_service_poll_id = SUPERVISOR_INVALID_ID;
    g_service_poll_tid_set = false;
    atomic_store(&g_service_poll_pending, false);
}

void self_heal_register(struct main_state *ms)
{
    if (!ms) return;
    bool expected = false;
    if (!atomic_compare_exchange_strong(&g_registered, &expected, true))
        return; /* another caller already initialized */
    g_ms = ms;
    condition_engine_set_main_state(ms);
    /* Fine-grained per-condition heartbeat for the runner thread. */
    condition_engine_set_progress_hook(self_heal_engine_progress);
    condition_engine_set_skip_filter(self_heal_hold_skips);
    liveness_contract_init(&g_contract, "self_heal.engine");
    /* period_secs=0 ⇒ the supervisor NEVER drives on_tick inline. The runner
     * thread drives the engine and heartbeats; the supervisor only watches the
     * heartbeat via deadline_secs and names a blocker if it lapses. */
    atomic_store(&g_contract.period_secs, (int64_t)0);
    atomic_store(&g_contract.progress_max_quiet_us, (int64_t)0);
    g_contract.on_tick = NULL;              /* sweep thread never runs the engine */
    g_contract.on_stall = self_heal_on_stall;
    supervisor_domains_init();
    atomic_store(&g_id, supervisor_register_in_domain(g_op_sup, &g_contract));
    if (atomic_load(&g_id) == SUPERVISOR_INVALID_ID) {
        /* Losing this registration silently loses the condition engine, the
         * blocker escape sweep, and the remedy ladder all at once; a bare
         * LOG_WARN is not loud enough. Make it a durable, operator-visible
         * fact. self_heal_start() below refuses without a valid id. */
        LOG_WARN("self_heal",
                 "[self_heal] register failed — condition engine, blocker "
                 "escape sweep, and the remedy ladder have NO driver");
        struct blocker_record rec;
        if (blocker_init(&rec, "self_heal.unsupervised", "self_heal",
                         BLOCKER_PERMANENT,
                         "supervisor_register_in_domain failed for "
                         "self_heal.engine — condition engine, blocker "
                         "escape sweep, and the remedy ladder are undriven; "
                         "operator must restart the node") &&
            blocker_set(&rec) == 0)
            event_emitf(EV_OPERATOR_NEEDED, 0,
                        "check=self_heal.unsupervised self_heal registration "
                        "failed, spine undriven");
    }
}

static void self_heal_report_start_failure(const char *reason)
{
    struct blocker_record rec;
    if (blocker_init(&rec, "self_heal.unsupervised", "self_heal",
                     BLOCKER_PERMANENT, reason) &&
        blocker_set(&rec) == 0)
        event_emitf(EV_OPERATOR_NEEDED, 0, "check=self_heal.unsupervised %s", reason);
}

static bool self_heal_start_locked(void)
{
    supervisor_child_id id = atomic_load(&g_id);
    if (id == SUPERVISOR_INVALID_ID) {
        LOG_FAIL("self_heal", "cannot start: condition-runner registration is unavailable");
    }
    if (g_worker_tid_set)
        return true;
    atomic_store(&g_stop_requested, false);
    atomic_store(&g_service_poll_pending, false);
    if (!self_heal_start_service_poll()) {
        atomic_store(&g_stop_requested, true);
        self_heal_report_start_failure("service-state observer failed to start; "
                                       "self-heal recovery is undriven; restart the node");
        LOG_FAIL("self_heal", "cannot start: service-state observer is unavailable");
    }

    pthread_t tid;
    /* Supervised: this translation unit registers a liveness contract
     * (self_heal_register above) and the runner heartbeats it, so a wedge is a
     * named blocker (Gate #23). */
    int rc = thread_registry_spawn("zcl_self_heal", self_heal_worker_main,
                                   NULL, &tid);
    if (rc != 0) {
        atomic_store(&g_stop_requested, true);
        self_heal_join_service_poll();
        self_heal_report_start_failure("could not spawn the self-heal condition-runner "
                                       "thread; self-heal recovery is undriven; restart the node");
        LOG_FAIL("self_heal", "thread_registry_spawn(zcl_self_heal) rc=%d", rc);
    }
    g_worker_tid = tid;
    g_worker_tid_set = true;
    supervisor_tick(id);
    supervisor_set_deadline(id, SELF_HEAL_STALL_DEADLINE_SECS);
    return true;
}

bool self_heal_start(void)
{
    pthread_mutex_lock(&g_lifecycle_lock);
    bool started = self_heal_start_locked();
    pthread_mutex_unlock(&g_lifecycle_lock);
    return started;
}

void self_heal_request_stop(void)
{
    atomic_store(&g_stop_requested, true);
}

void self_heal_stop(void)
{
    pthread_mutex_lock(&g_lifecycle_lock);
    self_heal_request_stop();
    if (g_worker_tid_set) {
        pthread_join(g_worker_tid, NULL);
        supervisor_child_id id = atomic_load(&g_id);
        supervisor_set_deadline(id, 0);
        supervisor_tick(id);
        g_worker_tid_set = false;
    }
    self_heal_join_service_poll();
    pthread_mutex_unlock(&g_lifecycle_lock);
}

#ifdef ZCL_TESTING
void self_heal_test_run_once(void)
{
    self_heal_run_once();
}

void self_heal_test_set_service_poll_hook(self_heal_test_service_poll_fn hook)
{
    atomic_store(&g_service_poll_test_hook, hook);
}

bool self_heal_test_start_service_poll(void)
{
    pthread_mutex_lock(&g_lifecycle_lock);
    atomic_store(&g_stop_requested, false);
    atomic_store(&g_service_poll_pending, false);
    bool started = self_heal_start_service_poll();
    pthread_mutex_unlock(&g_lifecycle_lock);
    return started;
}

void self_heal_test_install_hold_filter(void)
{
    condition_engine_set_skip_filter(self_heal_hold_skips);
}

void self_heal_test_reset(void)
{
    self_heal_stop();
    /* After the runner has joined, retire the contract so a live supervisor
     * sweep cannot fire a stray deadline stall against a stopped runner. */
    supervisor_child_id id = atomic_load(&g_id);
    if (id != SUPERVISOR_INVALID_ID)
        supervisor_child_complete(id);
    condition_engine_set_progress_hook(NULL);
    g_ms = NULL;
    atomic_store(&g_id, SUPERVISOR_INVALID_ID);
    atomic_store(&g_registered, false);
    atomic_store(&g_stop_requested, false);
}
#endif
