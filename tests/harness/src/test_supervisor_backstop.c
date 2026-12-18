/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for the independent supervisor-sweep-heartbeat backstop
 * (platform/modules/util/src/supervisor_backstop.c — Pillar 7, "supervise the
 * supervisor").
 *
 * Coverage:
 *   - decision function: heartbeat advancing every poll never fires,
 *     however long the wall-clock span
 *   - decision function: heartbeat frozen for >= threshold fires exactly
 *     ONCE (edge-triggered), not on every subsequent poll
 *   - decision function: heartbeat resumes moving after a declared
 *     freeze re-arms the episode (a later freeze fires again)
 *   - decision function: freeze_threshold_us <= 0 disables the gate
 *   - respawn latch via the production poll seam
 *     (supervisor_backstop_test_poll), against the REAL
 *     supervisor_sweep_heartbeat(): forced off-systemd + an injected
 *     frozen span latches supervisor_backstop_respawn_requested();
 *     forced ON-systemd does NOT latch it (systemd's own WatchdogSec
 *     path handles that case instead — see boot_sd_watchdog.c)
 *   - dump_state_json shape
 *
 * Watchdog ages are injected. The lock test uses a bounded wait for
 * completion while holding the real mutex. */

#include "test/test_core.h"
#include "util/supervisor_backstop.h"
#include "util/supervisor.h"
#include "util/boot_phase.h"
#include "json/json.h"
#include "config/boot_internal.h"
#include "base/safe_alloc.h"
#include "framework/condition.h"
#include "platform/time_compat.h"
#include "services/service_state_driver.h"
#include "storage/progress_store.h"
#include "supervisors/self_heal.h"
#include "util/blocker.h"
#include "util/reducer_drive_guard.h"
#include "util/service_state.h"
#include "validation/main_state.h"

#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#define BS_CHECK(name, expr) do { \
    printf("supervisor_backstop: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

static void *backstop_self_heal_pass(void *arg)
{
    int done_fd = *(int *)arg;
    self_heal_test_run_once();
    if (write(done_fd, "x", 1) != 1)
        return arg;
    return NULL;
}

static bool backstop_wait_signal(int fd, char expected)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    char signal_byte;
    return poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN) &&
           read(fd, &signal_byte, 1) == 1 && signal_byte == expected;
}

static int backstop_check_pass(void)
{
    int failures = 0;
    int done[2];
    int rc = pipe(done);
    BS_CHECK("created pass completion pipe", rc == 0);
    if (rc != 0)
        return failures;
    pthread_t worker;
    rc = pthread_create(&worker, NULL, backstop_self_heal_pass, &done[1]);
    BS_CHECK("started one self-heal pass", rc == 0);
    if (rc == 0) {
        bool completed = backstop_wait_signal(done[0], 'x');
        BS_CHECK("self-heal pass completes while progress_store_tx_lock is held",
                 completed);
        if (!completed) {
            progress_store_tx_unlock();
            pthread_join(worker, NULL);
            progress_store_tx_lock();
        } else {
            pthread_join(worker, NULL);
        }
    }
    close(done[0]);
    close(done[1]);
    return failures;
}

static int backstop_poll_fd;

static void backstop_poll_hook(bool before_driver)
{
    if (!before_driver) {
        (void)!write(backstop_poll_fd, "d", 1);
        return;
    }
    char resume;
    if (write(backstop_poll_fd, "s", 1) == 1)
        (void)!read(backstop_poll_fd, &resume, 1);
}

static bool backstop_wait_for_service_advance(void)
{
    int64_t deadline = platform_time_monotonic_us() + 1000000;
    while (service_state_current() == SERVICE_STATE_SYNCING &&
           platform_time_monotonic_us() < deadline)
        platform_sleep_ms(1); /* real-clock: wait for the peer thread to enter persistence */
    return service_state_current() == SERVICE_STATE_HEALTHY;
}

static int backstop_check_service_poll(int channel[2])
{
    int failures = 0;
    backstop_poll_fd = channel[1];
    self_heal_test_set_service_poll_hook(backstop_poll_hook);
    progress_store_tx_lock();
    bool started = self_heal_test_start_service_poll();
    BS_CHECK("started the service-state observer", started);
    if (started) {
        self_heal_test_run_once();
        BS_CHECK("observer finishes a deferred poll while the lock is held",
                 backstop_wait_signal(channel[0], 'd'));
        BS_CHECK("contended auxiliary poll defers the service-state transition",
                 service_state_current() == SERVICE_STATE_SYNCING);
    }
    progress_store_tx_unlock();
    if (started) {
        self_heal_test_run_once();
        bool at_driver = backstop_wait_signal(channel[0], 's');
        BS_CHECK("observer retries after lock release", at_driver);
        if (at_driver) {
            /* Acquire after readiness was sampled, then let the real driver
             * proceed toward persistence while the recovery pass runs. */
            progress_store_tx_lock();
            BS_CHECK("released observer into post-probe contention",
                     write(channel[0], "x", 1) == 1);
            BS_CHECK("observer enters persistence while the transaction lock is held",
                     backstop_wait_for_service_advance());
            failures += backstop_check_pass();
            progress_store_tx_unlock();
            BS_CHECK("observer completes its retry after contention ends",
                     backstop_wait_signal(channel[0], 'd'));
            BS_CHECK("observer publishes the service-state transition",
                     service_state_current() == SERVICE_STATE_HEALTHY);
        }
    }
    (void)shutdown(channel[0], SHUT_WR);
    self_heal_stop();
    self_heal_test_set_service_poll_hook(NULL);
    if (started) {
        BS_CHECK("service-state observer restarts after stop",
                 self_heal_test_start_service_poll());
        self_heal_stop();
    }
    return failures;
}

static int backstop_check_service_poll_start_failure(void)
{
    int failures = 0;
    struct liveness_contract duplicate;
    liveness_contract_init(&duplicate, "self_heal.service_poll");
    supervisor_child_id id = supervisor_register(&duplicate);
    BS_CHECK("registered observer name collision fixture", id != SUPERVISOR_INVALID_ID);
    if (id == SUPERVISOR_INVALID_ID)
        return failures;

    const char *label = "thread_registry_trampoline";
    zcl_alloc_fault_fail_next(label);
    BS_CHECK("self-heal start fails when observer registration fails", !self_heal_start());
    BS_CHECK("observer registration failure never attempts a thread spawn",
             zcl_alloc_fault_armed_label() == label);
    zcl_alloc_fault_clear();
    BS_CHECK("observer startup failure sets the operator blocker",
             blocker_exists("self_heal.unsupervised"));
    self_heal_stop();
    supervisor_unregister(id);

    zcl_alloc_fault_fail_next(label);
    BS_CHECK("self-heal start fails when observer spawn fails", !self_heal_start());
    BS_CHECK("observer spawn reached the injected failure", !zcl_alloc_fault_armed_label());
    zcl_alloc_fault_clear();
    self_heal_stop();
    self_heal_stop();

    id = supervisor_register(&duplicate);
    BS_CHECK("observer spawn failure releases its supervisor registration",
             id != SUPERVISOR_INVALID_ID);
    if (id != SUPERVISOR_INVALID_ID)
        supervisor_unregister(id);
    blocker_clear("self_heal.unsupervised");
    return failures;
}

static int backstop_self_heal_under_contention(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "supervisor-backstop", "aux-lock");
    bool opened = progress_store_open(dir);
    BS_CHECK("opened isolated progress store", opened);
    if (!opened) {
        test_cleanup_tmpdir(dir);
        return failures;
    }

    struct main_state ms;
    main_state_init(&ms);
    self_heal_register(&ms);
    failures += backstop_check_service_poll_start_failure();
    service_state_advance(SERVICE_STATE_SYNCING, "backstop fixture");
    service_state_driver_test_set_overrides(100, 100, 0);

    int channel[2];
    int rc = socketpair(AF_UNIX, SOCK_STREAM, 0, channel);
    BS_CHECK("created observer fixture channel", rc == 0);
    if (rc == 0) {
        failures += backstop_check_service_poll(channel);
        close(channel[0]);
        close(channel[1]);
    }

    service_state_driver_test_clear_overrides();
    service_state_advance(SERVICE_STATE_BOOT, "boot");
    self_heal_test_reset();
    condition_engine_reset_for_testing();
    main_state_free(&ms);
    progress_store_close();
    test_cleanup_tmpdir(dir);
    return failures;
}

static void backstop_stalled_reducer(struct liveness_contract *contract)
{
    int fd = *(int *)contract->ctx;
    reducer_drive_enter_labeled("backstop_fixture");
    progress_store_tx_lock();
    char release;
    if (write(fd, "x", 1) == 1)
        (void)!read(fd, &release, 1);
    progress_store_tx_unlock();
    reducer_drive_exit();
}

static void *backstop_run_due_ticks(void *arg)
{
    (void)arg;
    supervisor_run_due_ticks_for_testing();
    return NULL;
}

static int backstop_stalled_reducer_withholds(void)
{
    int failures = 0;
    int channel[2];
    int rc = socketpair(AF_UNIX, SOCK_STREAM, 0, channel);
    BS_CHECK("created reducer stall fixture channel", rc == 0);
    if (rc != 0)
        return failures;

    const int64_t freeze = SUPERVISOR_BACKSTOP_DEFAULT_FREEZE_US;
    struct liveness_contract reducer;
    liveness_contract_init(&reducer, "backstop_fixture.reducer");
    reducer.ctx = &channel[1];
    reducer.on_tick = backstop_stalled_reducer;
    atomic_store(&reducer.tick_pending, true);
    supervisor_tick_runner_setup_for_testing(freeze / 1000000);
    supervisor_child_id id = supervisor_register(&reducer);
    BS_CHECK("registered reducer stall fixture", id != SUPERVISOR_INVALID_ID);
    pthread_t worker;
    rc = pthread_create(&worker, NULL, backstop_run_due_ticks, NULL);
    BS_CHECK("started reducer stall fixture", rc == 0);
    if (rc == 0) {
        long tid = 0;
        bool ready = backstop_wait_signal(channel[0], 'x') &&
                     progress_store_tx_holder(&tid, NULL);
        BS_CHECK("reducer drive holds the progress lock while parked",
                 ready && reducer_drive_active() &&
                 strcmp(supervisor_active_callback_name(), "backstop_fixture.reducer") == 0);
        if (ready) {
            supervisor_sweep_once_for_testing();
            bool sweep_alive = boot_sd_watchdog_test_sweep_alive(
                supervisor_sweep_heartbeat(),
                platform_time_monotonic_us() - supervisor_sweep_last_us());
            bool fresh = supervisor_tick_runner_last_hb_age_us() < freeze;
            BS_CHECK("a healthy watchdog gate keeps pinging during lock ownership",
                     boot_sd_watchdog_test_gate_decide(
                         boot_sd_watchdog_test_runtime_pillars(sweep_alive, fresh, true),
                         &tid, 1, true));
            /* Inject the elapsed budget while the drive is actually parked,
             * with no work or bounded-wait lease for the stalled pillar. */
            supervisor_tick_runner_backdate_hb_for_testing(freeze);
            bool tick_alive = boot_sd_watchdog_test_pillar_alive(
                supervisor_tick_runner_last_hb_age_us() < freeze, false, false);
            bool runtime_alive = boot_sd_watchdog_test_runtime_pillars(
                sweep_alive, tick_alive, true);
            BS_CHECK("stalled reducer withholds the watchdog ping with a fresh sweep",
                     !boot_sd_watchdog_test_gate_decide(runtime_alive, &tid, 1, true));
        }
        (void)shutdown(channel[0], SHUT_WR);
        pthread_join(worker, NULL);
        BS_CHECK("reducer stall fixture released", !reducer_drive_active());
    }
    if (id != SUPERVISOR_INVALID_ID)
        supervisor_unregister(id);
    supervisor_reset_for_testing();
    close(channel[0]);
    close(channel[1]);
    return failures;
}

int test_supervisor_backstop(void)
{
    int failures = 0;

    /* ── pure decision function: heartbeat keeps advancing ─────────── */
    {
        struct supervisor_backstop_state st = {0};
        int64_t threshold = 30 * 1000000LL;
        bool any_fired = false;

        /* First observation only seeds state. */
        any_fired |= supervisor_backstop_test_check(&st, 1, 0, threshold);

        /* Heartbeat advances every 5 s of injected clock — never crosses
         * the freeze threshold because last_change_us keeps resetting. */
        for (int i = 2; i <= 50; i++) {
            int64_t now_us = (int64_t)i * 5 * 1000000LL;
            any_fired |= supervisor_backstop_test_check(&st, (uint64_t)i,
                                                        now_us, threshold);
        }
        BS_CHECK("advancing heartbeat never fires", !any_fired);
    }

    /* ── pure decision function: frozen heartbeat fires once ───────── */
    {
        struct supervisor_backstop_state st = {0};
        int64_t threshold = 30 * 1000000LL;

        BS_CHECK("seed poll does not fire",
            !supervisor_backstop_test_check(&st, 7, 0, threshold));

        /* Heartbeat stays at 7 the whole time — inject clock advances
         * without the freeze crossing yet. */
        BS_CHECK("under threshold does not fire",
            !supervisor_backstop_test_check(&st, 7, 10 * 1000000LL, threshold));
        BS_CHECK("just under threshold does not fire",
            !supervisor_backstop_test_check(&st, 7, 29 * 1000000LL, threshold));

        /* Crossing the threshold fires exactly once. */
        BS_CHECK("crossing threshold fires",
            supervisor_backstop_test_check(&st, 7, 30 * 1000000LL, threshold));
        BS_CHECK("still-frozen next poll does NOT re-fire (edge-triggered)",
            !supervisor_backstop_test_check(&st, 7, 45 * 1000000LL, threshold));
        BS_CHECK("still-frozen far later still does NOT re-fire",
            !supervisor_backstop_test_check(&st, 7, 300 * 1000000LL, threshold));
    }

    /* ── pure decision function: resumed movement re-arms the episode ─ */
    {
        struct supervisor_backstop_state st = {0};
        int64_t threshold = 30 * 1000000LL;

        (void)supervisor_backstop_test_check(&st, 1, 0, threshold);
        BS_CHECK("first freeze fires",
            supervisor_backstop_test_check(&st, 1, 30 * 1000000LL, threshold));

        /* The counter starts moving again — the sweep recovered. */
        BS_CHECK("heartbeat moving clears the fired latch (no fire)",
            !supervisor_backstop_test_check(&st, 2, 31 * 1000000LL, threshold));

        /* A second, independent freeze episode fires again. */
        BS_CHECK("under new threshold does not fire",
            !supervisor_backstop_test_check(&st, 2, 50 * 1000000LL, threshold));
        BS_CHECK("second freeze episode fires again",
            supervisor_backstop_test_check(&st, 2, 61 * 1000000LL, threshold));
    }

    /* ── pure decision function: threshold <= 0 disables the gate ──── */
    {
        struct supervisor_backstop_state st = {0};
        (void)supervisor_backstop_test_check(&st, 1, 0, 0);
        BS_CHECK("threshold<=0 never fires however long frozen",
            !supervisor_backstop_test_check(&st, 1, 1000LL * 1000000LL, 0));
    }

    /* ── production poll seam: off-systemd frozen span latches respawn ─
     *
     * This test process never starts the real supervisor thread (no
     * supervisor_start() call in this test group), so the REAL
     * supervisor_sweep_heartbeat() is constant for the whole test — the
     * exact "frozen sweep" precondition, with no thread/timing races.
     * Seed the state from that real value (NOT an arbitrary sentinel —
     * backstop_decide compares by equality, so a mismatched seed would
     * look like "the counter just moved" on every poll and never fire). */
    {
        supervisor_backstop_test_reset();
        supervisor_backstop_test_force_off_systemd(true);
        /* Pin the serving stage so the 30 s bar (not the generous
         * pre-serving boot budget) applies — this test exercises the
         * serving-time escalation plumbing. */
        supervisor_backstop_test_force_boot_stage(BOOT_STAGE_SERVICES_RUNNING);
        struct supervisor_backstop_state st = {0};
        int64_t threshold = 30 * 1000000LL;

        supervisor_backstop_test_poll(&st, 0, threshold);
        BS_CHECK("respawn not yet requested before the freeze crosses",
            !supervisor_backstop_respawn_requested());

        supervisor_backstop_test_poll(&st, 31 * 1000000LL, threshold);
        BS_CHECK("off-systemd frozen span latches respawn_requested",
            supervisor_backstop_respawn_requested());

        supervisor_backstop_test_reset();
    }

    /* ── production poll seam: on-systemd never latches respawn ────── */
    {
        supervisor_backstop_test_reset();
        supervisor_backstop_test_force_off_systemd(false);
        supervisor_backstop_test_force_boot_stage(BOOT_STAGE_SERVICES_RUNNING);
        struct supervisor_backstop_state st = {0};
        int64_t threshold = 30 * 1000000LL;

        supervisor_backstop_test_poll(&st, 0, threshold);
        supervisor_backstop_test_poll(&st, 31 * 1000000LL, threshold);
        BS_CHECK("on-systemd frozen span does NOT latch respawn "
                 "(systemd's own WatchdogSec path owns that case)",
            !supervisor_backstop_respawn_requested());

        supervisor_backstop_test_reset();
    }

    /* ── boot-stage-aware: a chunk-pumping boot loop survives past 30 s ─
     *
     * Reproduces the live false-kill: a single-threaded PRE-serving boot
     * stage (the ~3.1M-entry block-index verify) whose supervisor sweep
     * heartbeat is FROZEN (background threads don't exist yet), but which
     * pumps boot_progress_note() at chunk boundaries. The combined
     * liveness (sweep_hb + boot_progress) keeps advancing, so the backstop
     * must NOT fire — even as the injected wall clock runs far past both
     * the 30 s serving bar AND the generous boot budget. */
    {
        struct supervisor_backstop_state st = {0};
        int64_t serving_bar = SUPERVISOR_BACKSTOP_DEFAULT_FREEZE_US; /* 30 s */
        int     stage = BOOT_STAGE_BLOCK_INDEX_LOADED;              /* pre-serving */
        uint64_t sweep = 5;   /* frozen: boot is single-threaded */
        uint64_t prog  = 0;
        bool any_fired = false;

        any_fired |= supervisor_backstop_test_check_staged(
            &st, sweep, prog, stage, 0, serving_bar);   /* seed */

        /* 40 chunks, each pumps progress once and advances the clock 10 s
         * (=400 s total, well past the 300 s boot budget). A progressing
         * loop must never look like a hang. */
        for (int c = 1; c <= 40; c++) {
            prog++;   /* chunk-tick: boot_progress_note() bumped the marker */
            any_fired |= supervisor_backstop_test_check_staged(
                &st, sweep, prog, stage, (int64_t)c * 10 * 1000000LL,
                serving_bar);
        }
        BS_CHECK("chunk-pumping pre-serving boot loop never false-fires "
                 "past the 30 s bar", !any_fired);
    }

    /* ── boot-stage-aware: frozen sweep DURING SERVING still dies at 30 s ─
     *
     * The invariant the fix must preserve: once the process is serving,
     * boot_progress is static and the 30 s bar applies unchanged, so a
     * genuinely frozen supervisor sweep is killed on time. */
    {
        struct supervisor_backstop_state st = {0};
        int64_t serving_bar = SUPERVISOR_BACKSTOP_DEFAULT_FREEZE_US;
        int     stage = BOOT_STAGE_READY;   /* serving */
        uint64_t sweep = 7;                 /* frozen */
        uint64_t prog  = 100;               /* static: no boot loop runs */

        BS_CHECK("serving seed poll does not fire",
            !supervisor_backstop_test_check_staged(&st, sweep, prog, stage,
                                                   0, serving_bar));
        BS_CHECK("serving just-under-30s does not fire",
            !supervisor_backstop_test_check_staged(&st, sweep, prog, stage,
                                                   29 * 1000000LL, serving_bar));
        BS_CHECK("serving frozen sweep fires at exactly the 30 s bar",
            supervisor_backstop_test_check_staged(&st, sweep, prog, stage,
                                                  30 * 1000000LL, serving_bar));
    }

    /* ── boot-stage-aware: a genuinely wedged boot is bounded, not silent ─
     *
     * A pre-serving stage that makes ZERO progress (no sweep, no pump, no
     * stage advance) must NOT be killed at the 30 s serving bar (that was
     * the false-kill), but IS still caught at the generous boot budget —
     * a wedge is always eventually named, never a silent halt. */
    {
        struct supervisor_backstop_state st = {0};
        int64_t serving_bar = SUPERVISOR_BACKSTOP_DEFAULT_FREEZE_US;
        int     stage = BOOT_STAGE_BLOCK_INDEX_LOADED;  /* pre-serving */
        uint64_t sweep = 5;                             /* frozen */
        uint64_t prog  = 0;                             /* wedged: nothing pumps */

        (void)supervisor_backstop_test_check_staged(&st, sweep, prog, stage,
                                                    0, serving_bar);   /* seed */
        BS_CHECK("wedged pre-serving boot NOT killed at the 30 s serving bar",
            !supervisor_backstop_test_check_staged(&st, sweep, prog, stage,
                                                   30 * 1000000LL, serving_bar));
        BS_CHECK("wedged pre-serving boot still survives just under boot budget",
            !supervisor_backstop_test_check_staged(
                &st, sweep, prog, stage,
                SUPERVISOR_BACKSTOP_BOOT_FREEZE_US - 1000000LL, serving_bar));
        BS_CHECK("wedged pre-serving boot IS caught at the boot budget",
            supervisor_backstop_test_check_staged(
                &st, sweep, prog, stage,
                SUPERVISOR_BACKSTOP_BOOT_FREEZE_US, serving_bar));
    }

    /* Watcher observation gap: process suspension is not a wedge. The
     * production watcher must distinguish a supervisor thread that stays
     * frozen while the watcher continues to poll from SIGSTOP/host suspend,
     * where the watcher itself made no observations for the entire budget. */
    {
        int64_t threshold = SUPERVISOR_BACKSTOP_DEFAULT_FREEZE_US;
        BS_CHECK("ordinary poll cadence is continuous observation",
            !supervisor_backstop_test_observation_gap(
                5 * 1000000LL, 10 * 1000000LL, threshold));
        BS_CHECK("whole-budget watcher absence names an observation gap",
            supervisor_backstop_test_observation_gap(
                5 * 1000000LL, 35 * 1000000LL, threshold));
        BS_CHECK("disabled threshold never classifies a suspension",
            !supervisor_backstop_test_observation_gap(
                5 * 1000000LL, 1000 * 1000000LL, 0));

        struct supervisor_backstop_state st = {0};
        (void)supervisor_backstop_test_check_staged(
            &st, 7, 100, BOOT_STAGE_READY, 5 * 1000000LL, threshold);
        /* Mirror production's rebase after the watcher itself was absent. */
        if (supervisor_backstop_test_observation_gap(
                5 * 1000000LL, 105 * 1000000LL, threshold))
            st.initialized = false;
        BS_CHECK("process suspension rebases instead of false-firing",
            !supervisor_backstop_test_check_staged(
                &st, 7, 100, BOOT_STAGE_READY,
                105 * 1000000LL, threshold));
        BS_CHECK("continuously observed post-resume wedge remains bounded",
            supervisor_backstop_test_check_staged(
                &st, 7, 100, BOOT_STAGE_READY,
                135 * 1000000LL, threshold));
    }

    /* dump_state_json shape. */
    {
        struct json_value out;
        json_init(&out);
        bool ok = supervisor_backstop_dump_state_json(&out, NULL);
        ok = ok && json_get(&out, "running") != NULL;
        ok = ok && json_get(&out, "poll_interval_us") != NULL;
        ok = ok && json_get(&out, "freeze_threshold_us") != NULL;
        ok = ok && json_get(&out, "respawn_requested") != NULL;
        ok = ok && json_get(&out, "sweep_heartbeat") != NULL;
        ok = ok && json_get(&out, "sweep_last_age_us") != NULL;
        ok = ok && json_get(&out, "boot_progress") != NULL;
        ok = ok && json_get(&out, "boot_stage") != NULL;
        ok = ok && json_get(&out, "effective_freeze_threshold_us") != NULL;
        BS_CHECK("dump_state_json exposes the full contract", ok);
        json_free(&out);
    }

    /* Pillar 7's systemd keepalive refusal (boot_sd_watchdog.c). Recovery
     * callbacks now run off the sweep so a blocked one cannot stop the ping —
     * but a sweep that has genuinely stopped advancing still must. This is the
     * one refusal the isolation work must never soften, so it is asserted here
     * rather than left to the decision tables in test_sd_notify.c, which only
     * ever see an already-computed sweep_alive boolean. */
    {
        const int64_t freeze = SUPERVISOR_BACKSTOP_DEFAULT_FREEZE_US;
        BS_CHECK("a sweep that has never run yet is not a wedge",
                 boot_sd_watchdog_test_sweep_alive(0, freeze * 10));
        BS_CHECK("a sweep inside the freeze threshold keeps the ping",
                 boot_sd_watchdog_test_sweep_alive(7, freeze - 1));
        BS_CHECK("a stale sweep withholds the ping",
                 !boot_sd_watchdog_test_sweep_alive(7, freeze));
        BS_CHECK("a long-stale sweep withholds the ping",
                 !boot_sd_watchdog_test_sweep_alive(7, freeze * 4));
    }

    failures += backstop_self_heal_under_contention();
    failures += backstop_stalled_reducer_withholds();
    supervisor_backstop_test_reset();
    return failures;
}
