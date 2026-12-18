/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * boot_sd_watchdog.c — systemd watchdog heartbeat service.
 *
 * Part of the boot composition root (extracted from boot_services.c). This
 * unit owns the systemd WATCHDOG=1 heartbeat: it pings the systemd notify
 * socket every WATCHDOG_USEC/4 microseconds while the process liveness
 * signals remain fresh. A negative node-health verdict stays fail-loud in
 * status/conditions, but is not a process-hang signal: restarting cannot fix
 * an owner gate, trust review, peer outage, or other named degradation.
 * No-op when NOTIFY_SOCKET is absent (e.g. CLI use).
 *
 * Pillar 7 — "supervise the supervisor": the ping is gated on the root
 * supervisor's sweep heartbeat (util/supervisor.h) being fresh, TWICE:
 * once here (the explicit `supervisor_alive` check below, which also
 * drives the STATUS= label) and once more inside sd_notify_watchdog_ping()
 * itself via sd_notify_set_health_check() (registered in
 * boot_sd_watchdog_start below) — a defense-in-depth backstop so the
 * guarantee holds even for a future caller of sd_notify_watchdog_ping()
 * that forgets to check supervisor health first. The node-health snapshot
 * below is collected independently of the supervisor tree, so a
 * wedged/dead zcl_supervisor thread would otherwise leave every
 * supervisor-driven stage frozen while this tick kept pinging. A frozen
 * sweep stops the ping, and systemd's own WatchdogSec timer then kills +
 * restarts the unit (the preferred escalation path). The
 * independent off-systemd fallback (no ping to stop) is
 * platform/modules/util/src/supervisor_backstop.c.
 *
 * Owns: the file-statics g_sd_watchdog_id / g_sd_watchdog_ctx tracking the
 * registered health-ring periodic (the COLLECT half), plus g_pet_tid and
 * friends for the dedicated PET thread. The pet thread is spawned here
 * because it must outlive health-ring contention: a supervised child riding
 * the ring could be starved by the very collect blocking it exists to
 * survive. boot_sd_watchdog_tick stays private here. */

#include "platform/time_compat.h"
#include "config/boot_internal.h"
#include "services/node_health_service.h"
#include "services/binary_ab_fallback.h"
#include "health/heartbeat.h"
#include "util/log_macros.h"
#include "util/sd_notify.h"
#include "util/boot_progress.h"
#include "util/supervisor.h"
#include "util/supervisor_backstop.h"
#include "util/thread_registry.h"
#include "util/thread_work_probe.h"
#include "net/tor_integration.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#if defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#endif

/* ── systemd watchdog heartbeat ─────────────────────────────────
 * Two halves, deliberately on different threads:
 *
 *   1. COLLECT tick (engine/modules/health periodic ring): runs node_health_collect,
 *      which publishes diagnostic health evidence, and emits
 *      the STATUS= line. This half MAY block — a collect can wait minutes
 *      on reducer-held locks during bulk ingest — and when it does, only
 *      the verdict/status go stale.
 *
 *   2. PET thread (dedicated, this file): pings WATCHDOG=1 every
 *      WATCHDOG_USEC/4 from CHEAP ATOMICS ONLY (runtime progress,
 *      boot_progress, supervisor sweep heartbeat). It never runs a collect
 *      and never takes a node lock, so ring contention cannot starve the
 *      heartbeat. The ping does not depend on the collect finishing, nor on
 *      the CONTENT of a fresh health verdict: intentional long-lived
 *      postures (first body-history proof, owner trust review) must not stop
 *      the pet while the process, supervisor, RPC, and health collector
 *      remain live. Restarting cannot satisfy those gates and only prevents
 *      the work that can.
 *
 * Health verdict content and collection cadence are handled by the
 * condition/remedy/operator planes; neither decides process liveness. A
 * collect may remain blocked while the reducer continues useful work. The
 * independently sampled runtime pillars below stop the ping when the process
 * actually freezes.
 *
 * No-op when NOTIFY_SOCKET is absent (e.g. CLI invocation). */
static health_subsystem_id g_sd_watchdog_id = HEALTH_INVALID_ID;
static struct boot_svc_ctx *g_sd_watchdog_ctx;

/* Pet-thread state. */
static _Atomic bool g_pet_stop       = false;
static _Atomic bool g_pet_handle_set = false;
static pthread_t    g_pet_tid;
static _Atomic bool g_notify_ready_sent = false;

/* Type=notify first-boot must not fire READY=1 on hostname-only onion
 * readiness, and must not treat "Tor requested but not running" as
 * "Tor was never asked for". Hold READY until DESCRIPTOR PUBLICATION
 * whenever the operator asked for onion. */
bool boot_sd_watchdog_onion_blocks_ready(void)
{
    if (!tor_integration_is_requested() && !tor_integration_is_enabled())
        return false;
    return !tor_integration_is_ready() && !tor_integration_is_usable();
}

static bool    boot_sd_watchdog_supervisor_alive(void);
static int64_t boot_sd_watchdog_freshness_bound_us(void);

/* ── Earned readiness ────────────────────────────────────────────
 *
 * READY=1 must not be sent while a dead message pump, dead dial scheduler,
 * or frozen supervisor sweep is undetected. Each leg is confirmed on its own evidence and the legs are ANDed.
 * No leg is inferred from another — in particular a published descriptor
 * says nothing about whether a peer can reach us, which is why the
 * status line reports `rendezvous=unconfirmed` verbatim: nothing in this
 * tree observes a completed rendezvous or an inbound circuit, so that
 * fact is named as missing rather than quietly inferred from the
 * descriptor. It is deliberately NOT part of the conjunction: a leg no
 * observable can ever confirm would be a gate that can never pass.
 *
 * Withholding READY is not a kill. While a leg is unconfirmed the node
 * keeps extending the Type=notify start timeout, exactly like a slow
 * boot step does — a node that is slow to confirm a leg must not be
 * SIGTERMed for being slow, and restarting cannot confirm a leg anyway.
 */
bool boot_ready_legs_all_confirmed(const struct boot_ready_legs *l)
{
    return l && l->descriptor && l->listener && l->pump && l->sweep;
}

unsigned boot_ready_legs_confirmed_count(const struct boot_ready_legs *l)
{
    if (!l)
        return 0;
    return (unsigned)(l->descriptor ? 1 : 0) + (unsigned)(l->listener ? 1 : 0) +
           (unsigned)(l->pump ? 1 : 0) + (unsigned)(l->sweep ? 1 : 0);
}

void boot_ready_legs_describe(const struct boot_ready_legs *l,
                              char *out, size_t cap)
{
    if (!out || cap == 0)
        return;
    if (!l) {
        snprintf(out, cap, "legs=unavailable");
        return;
    }
    snprintf(out, cap,
             "descriptor=%s listener=%s pump=%s sweep=%s rendezvous=%s"
             "%s%s%s%s",
             l->descriptor ? "yes" : "no",
             l->listener   ? "yes" : "no",
             l->pump       ? "yes" : "no",
             l->sweep      ? "yes" : "no",
             "unconfirmed",
             l->tor[0] ? " " : "", l->tor,
             l->frontend[0] ? " " : "", l->frontend);
}

static void boot_sd_watchdog_collect_ready_legs(struct boot_ready_legs *out)
{
    if (!out)
        return;
    struct boot_svc_ctx *svc = g_sd_watchdog_ctx;

    /* Descriptor: onion published, or onion was never asked for. */
    out->descriptor = !boot_sd_watchdog_onion_blocks_ready();

    /* Why the descriptor leg is where it is. Not a leg, never gates READY —
     * an operator staring at `descriptor=no` needs to know whether Tor is
     * bootstrapping or already dead, and only this says so. Lock-free
     * atomic loads, safe on the pet thread. */
    boot_tor_watch_status(svc ? &svc->tor_watch : NULL,
                          out->tor, sizeof(out->tor));

    /* Which frontend service is holding a slow start, if any. Also
     * lock-free: the whole point is to describe a start that is still
     * blocked, so this must never wait on it. */
    (void)zcl_service_kernel_describe_starting(
        svc ? &svc->frontend_kernel : NULL, "frontend",
        platform_time_monotonic_us(), ZCL_SERVICE_SLOW_START_US,
        out->frontend, sizeof(out->frontend));

    /* Sweep: the root supervisor is sweeping (or has not swept yet this
     * boot, which is not a wedge). */
    out->sweep = boot_sd_watchdog_supervisor_alive();

    if (!svc || !svc->connman) {
        /* No connman in this process shape (CLI/limited profile): the two
         * network legs are not applicable, and an inapplicable leg must
         * not be an unpassable one. */
        out->listener = true;
        out->pump     = true;
        return;
    }

    /* Listener: a bound P2P socket, or listening was not requested. */
    bool listen_requested = svc->app_ctx ? svc->app_ctx->listen : true;
    out->listener = !listen_requested ||
                    svc->connman->manager.num_listen_sockets > 0;

    /* Pump: BOTH connman loops must have run recently. Unlike the
     * watchdog gate, a connman that was never started does NOT count as
     * fresh here — "the pump never started" is precisely the state this
     * leg exists to refuse. */
    out->pump = svc->connman->started &&
                connman_runtime_progress_fresh(
                    svc->connman, boot_sd_watchdog_freshness_bound_us());
}

/* One hour, same window boot_phase uses for a slow boot step. */
#define BOOT_READY_EXTEND_TIMEOUT_USEC (3600ULL * 1000000ULL)

static void boot_sd_watchdog_maybe_notify_ready(void)
{
    if (atomic_load(&g_notify_ready_sent))
        return;

    struct boot_ready_legs legs = {0};
    boot_sd_watchdog_collect_ready_legs(&legs);
    char desc[192];
    boot_ready_legs_describe(&legs, desc, sizeof(desc));

    if (!boot_ready_legs_all_confirmed(&legs)) {
        char status[256];
        snprintf(status, sizeof(status), "holding READY: %s", desc);
        sd_notify_status(status);

        /* Buy more start budget ONLY when a leg newly confirmed.
         *
         * Extending on every pet period made TimeoutStartSec unreachable:
         * the deadline moved out an hour faster than it could ever
         * arrive, so a leg that would never confirm (a failed bind, a
         * pump that never started) hung the boot forever instead of
         * letting Restart=always retry it — and a restart is frequently
         * the thing that actually clears a stuck descriptor.
         *
         * The high-water mark makes the signal monotonic, so at most one
         * extension is granted per leg (four in a boot's life) and a leg
         * that flaps yes/no/yes cannot buy time by oscillating. Slowness
         * is still generously tolerated: the deadline sits a full
         * BOOT_READY_EXTEND_TIMEOUT_USEC past the last real confirmation,
         * which is an hour to publish a descriptor after everything else
         * is up. */
        static _Atomic unsigned s_best_legs;
        unsigned confirmed = boot_ready_legs_confirmed_count(&legs);
        unsigned prev = atomic_load(&s_best_legs);
        bool new_high = false;
        while (confirmed > prev) {
            /* On failure the CAS reloads `prev` with the current value,
             * so the loop re-tests against whoever raced us. */
            if (atomic_compare_exchange_weak(&s_best_legs, &prev, confirmed)) {
                new_high = true;
                break;
            }
        }
        if (new_high)
            (void)sd_notify_extend_timeout_usec(BOOT_READY_EXTEND_TIMEOUT_USEC);

        /* Log only when the leg set changes, so a long hold costs one
         * line per transition rather than one per pet period. Compared
         * as a hash through one atomic: this runs on both the service
         * start thread and the pet thread. */
        static _Atomic uint32_t s_last_legs_hash;
        uint32_t h = 2166136261u;
        for (const char *p = desc; *p; p++)
            h = (h ^ (uint32_t)(unsigned char)*p) * 16777619u;
        if (atomic_exchange(&s_last_legs_hash, h) != h) {
            printf("[sd-watchdog] holding READY=1: %s\n", desc);
            fflush(stdout);
        }
        return;
    }
    if (!sd_notify_ready())
        return;
    atomic_store(&g_notify_ready_sent, true);
    char status[256];
    snprintf(status, sizeof(status), "z23 started (%s)", desc);
    sd_notify_status(status);
    printf("[sd-watchdog] READY=1 sent: %s\n", desc);
    fflush(stdout);
}

/* Pillar 7: true unless the root supervisor's sweep heartbeat
 * (util/supervisor.h) has gone stale. A heartbeat of 0 means the
 * supervisor hasn't completed its first sweep yet this boot (normal
 * during very early startup, before app_init_services starts it) —
 * that is NOT a wedge, so it does not block the ping. Uses the same
 * freeze threshold as the off-systemd fallback watcher
 * (platform/modules/util/src/supervisor_backstop.c) so the two escalation paths
 * agree on what "frozen" means. */
static bool boot_sd_watchdog_sweep_alive(uint64_t sweep_heartbeat,
                                         int64_t sweep_age_us)
{
    if (sweep_heartbeat == 0)
        return true;
    return sweep_age_us < SUPERVISOR_BACKSTOP_DEFAULT_FREEZE_US;
}

static bool boot_sd_watchdog_supervisor_alive(void)
{
    return boot_sd_watchdog_sweep_alive(
        supervisor_sweep_heartbeat(),
        platform_time_monotonic_us() - supervisor_sweep_last_us());
}

static int64_t boot_sd_watchdog_freshness_bound_us(void)
{
    uint64_t wd_us = sd_notify_watchdog_usec();
    return wd_us > 0 ? (int64_t)wd_us : 120LL * 1000000;
}

static bool boot_sd_watchdog_runtime_pillars(bool sweep_alive,
                                             bool tick_alive,
                                             bool connman_alive)
{
    return sweep_alive && tick_alive && connman_alive;
}

/* ── What a runtime pillar is allowed to measure ─────────────────────────
 *
 * "Did this loop get back to the top of itself within WATCHDOG_USEC?" measures
 * how much work the loop was handed and how fast the machine runs, not
 * liveness, and would grade honest nodes dead:
 *
 *   - The DIAL SCHEDULER. One pass of thread_open_connections() is permitted
 *     by its own code to block for DEFAULT_CONNECT_TIMEOUT on the clearnet
 *     race and then a whole ONION_STREAM_CONNECT_TIMEOUT_MS budget per onion
 *     candidate, with one retry on a FRESH budget after a torn-down circuit.
 *     That permitted budget is larger than the entire watchdog window, so on
 *     any node dialing a slow or dead hidden service the marker goes stale by
 *     construction while the thread is doing exactly what it was told to do.
 *
 *   - The MESSAGE PUMP. A cycle serves whatever the connected peers asked
 *     for. On a rotating disk one run of getblock takes longer than the
 *     window; on an SSD it does not. Same node, same code, opposite verdict.
 *
 *   - The TICK RUNNER. run_due_ticks() is serial, so the heartbeat freezes
 *     for as long as the slowest child's on_tick takes — again a disk-speed
 *     measurement, not a wedge.
 *
 * A bigger number is not the answer. The gate asks whether the kernel reports completed work on the thread,
 * or whether the thread explicitly entered an operation-specific bounded wait.
 * CPU time, major faults and block-I/O bytes cover computing, paging and
 * completed device work. A deadline-bound wait lease covers the intentional
 * interval where a socket poll or device request may complete none of those.
 * Once that declared deadline passes, silence is dead again. See
 * util/thread_work_probe.h.
 *
 * So each pillar is `marker fresh OR that thread is working OR an explicit
 * bounded wait is still within its deadline`. What this cannot see is a thread
 * spinning in a livelock: it burns CPU and reads as working. That is a
 * different failure with a different detector (the supervisor tree's
 * NO_PROGRESS contracts) and must never be claimed as covered here. */
static bool boot_sd_watchdog_pillar_alive(bool marker_fresh,
                                          bool thread_working,
                                          bool bounded_wait_active)
{
    return marker_fresh || thread_working || bounded_wait_active;
}

/* Both connman loops must be alive. The conjunction is safe now that each
 * term is a liveness observation rather than an activity one: before this,
 * ANDing two "did the loop come round" markers meant either loop blocking on
 * its own honest budget killed the process. */
static bool boot_sd_watchdog_connman_alive(bool msg_marker_fresh,
                                           bool msg_working,
                                           bool dial_marker_fresh,
                                           bool dial_working,
                                           bool dial_bounded_wait_active)
{
    return boot_sd_watchdog_pillar_alive(msg_marker_fresh, msg_working,
                                         false) &&
           boot_sd_watchdog_pillar_alive(dial_marker_fresh, dial_working,
                                         dial_bounded_wait_active);
}

/* One work-probe slot per gated thread. Touched only by the pet thread. */
struct wd_work_slot {
    long                      tid;
    struct thread_work_sample prev;
    bool                      have_prev;
};
static struct wd_work_slot g_work_tick;
static struct wd_work_slot g_work_msg;
static struct wd_work_slot g_work_dial;

/* Did the kernel do work on `tid` since the previous pet period? A tid we
 * cannot read — no such thread yet, a non-Linux host, a sandbox that denies
 * /proc — reports NOT working, so the gate falls back to the marker alone
 * exactly as it behaved before this probe existed. Unobservable is never
 * evidence of life. */
static bool boot_sd_watchdog_thread_working(struct wd_work_slot *slot, long tid)
{
    struct thread_work_sample now;
    if (!slot)
        return false;
    if (!thread_work_probe_sample(tid, &now)) {
        slot->have_prev = false;
        return false;
    }
    bool advanced = slot->have_prev && slot->tid == tid &&
                    thread_work_probe_advanced(&slot->prev, &now);
    slot->tid       = tid;
    slot->prev      = now;
    slot->have_prev = true;
    return advanced;
}

/* A healthy sweep alone is insufficient: the sweep intentionally runs apart
 * from child callbacks, the message handler, and the dial scheduler. Gate the
 * keepalive on all three execution pillars so a frozen worker cannot be hidden
 * by an otherwise-live monitoring thread.
 *
 * Sampling happens on every pet period, not only when a marker is stale, so
 * the "since last period" comparison is always over one period. It is four
 * reads of kernel-generated pseudo-files per period; they take no node lock
 * and issue no block-device I/O, so they cannot be delayed by the storage
 * whose slowness this whole function exists to stop mistaking for death. */
static bool boot_sd_watchdog_runtime_alive(void)
{
    int64_t bound_us = boot_sd_watchdog_freshness_bound_us();
    int64_t now_us   = platform_time_monotonic_us();

    /* run_due_ticks() is serial. A permanently wedged callback starves every
     * later periodic callback, so the runner remains a runtime pillar. */
    bool tick_running = supervisor_tick_runner_running();
    bool tick_working = boot_sd_watchdog_thread_working(
        &g_work_tick, supervisor_tick_runner_tid());
    bool tick_alive = !tick_running ||
                      boot_sd_watchdog_pillar_alive(
                          supervisor_tick_runner_last_hb_age_us() < bound_us,
                          tick_working, false);

    struct connman_loop_liveness ll;
    connman_observe_loop_liveness(
        g_sd_watchdog_ctx ? g_sd_watchdog_ctx->connman : NULL, &ll);
    bool msg_working  = boot_sd_watchdog_thread_working(&g_work_msg,
                                                        ll.message_tid);
    bool dial_working = boot_sd_watchdog_thread_working(&g_work_dial,
                                                        ll.dial_tid);
    bool msg_fresh  = ll.message_last_progress_us > 0 &&
                      now_us - ll.message_last_progress_us >= 0 &&
                      now_us - ll.message_last_progress_us < bound_us;
    bool dial_fresh = ll.dial_last_progress_us > 0 &&
                      now_us - ll.dial_last_progress_us >= 0 &&
                      now_us - ll.dial_last_progress_us < bound_us;
    bool dial_wait_active = ll.dial_bounded_wait_until_us > now_us;
    /* A connman that has not started yet is not a wedge — the same carve-out
     * connman_runtime_progress_fresh() makes for its own callers. */
    bool connman_alive = !ll.started || boot_sd_watchdog_connman_alive(
        msg_fresh, msg_working, dial_fresh, dial_working, dial_wait_active);
    return boot_sd_watchdog_runtime_pillars(
        boot_sd_watchdog_supervisor_alive(), tick_alive, connman_alive);
}

/* Name every pillar for the withhold/resume log line. Withholding the ping
 * asks systemd to SIGABRT this process; an operator reading the journal must
 * be told WHICH leg refused, not just that one did. */
static void boot_sd_watchdog_describe_pillars(char *out, size_t cap)
{
    if (!out || cap == 0)
        return;
    int64_t bound_us = boot_sd_watchdog_freshness_bound_us();
    int64_t now_us   = platform_time_monotonic_us();
    struct connman_loop_liveness ll;
    connman_observe_loop_liveness(
        g_sd_watchdog_ctx ? g_sd_watchdog_ctx->connman : NULL, &ll);
    int64_t msg_age  = ll.message_last_progress_us > 0
                           ? now_us - ll.message_last_progress_us : -1;
    int64_t dial_age = ll.dial_last_progress_us > 0
                           ? now_us - ll.dial_last_progress_us : -1;
    char drive[160], hold[96];
    boot_sd_watchdog_live_drive_fields(drive, sizeof(drive));
    boot_sd_watchdog_format_hold_fields(hold, sizeof(hold));
    snprintf(out, cap,
             "sweep=%d tick_running=%d tick_hb_age_us=%lld "
             "connman_started=%d msg_age_us=%lld dial_age_us=%lld "
             "dial_wait_until_us=%lld bound_us=%lld work_probe=%d %s %s",
             (int)boot_sd_watchdog_supervisor_alive(),
             (int)supervisor_tick_runner_running(),
             (long long)supervisor_tick_runner_last_hb_age_us(),
             (int)ll.started, (long long)msg_age, (long long)dial_age,
             (long long)ll.dial_bounded_wait_until_us,
             (long long)bound_us, (int)thread_work_probe_supported(), drive, hold);
}

/* boot_progress freshness, shared by the collect tick (STATUS label) and
 * the pet thread. Snapshot import bulk INSERT, block-by-block catchup, and
 * UTXO replay all take longer than WatchdogSec and would otherwise be
 * killed mid-write, so a recently-bumped boot_progress counts as alive.
 * Freshness window mirrors WATCHDOG_USEC. */
static bool boot_sd_watchdog_recent_progress(void)
{
    int64_t last_us = boot_progress_last_us();
    if (last_us <= 0)
        return false;
    uint64_t wd_us = sd_notify_watchdog_usec();
    int64_t window_us = wd_us > 0 ? (int64_t)wd_us
                                  : (int64_t)(120 * 1000000LL);
    struct timespec now_ts;
    platform_time_monotonic_timespec(&now_ts);
    int64_t now_us = (int64_t)now_ts.tv_sec * 1000000
                   + (int64_t)now_ts.tv_nsec / 1000;
    return now_us - last_us < window_us;
}

/* Pure pet decision — ONE code path for the pet thread and the ZCL_TESTING
 * seam (mirrors supervisor_backstop's backstop_decide factoring). Collection
 * freshness is deliberately absent: node_health_collect may block for minutes
 * on reducer-held locks while every runtime pillar remains live. */
static bool boot_sd_watchdog_pet_decide(bool runtime_gate_alive)
{
    return runtime_gate_alive;
}

/* runtime_alive includes connman. IBD with a peer-floor drop is not a
 * frozen sweep; recent boot_progress keeps the ping in that case. */
static bool boot_sd_watchdog_keepalive_supervisor(bool runtime_alive,
                                                  bool sweep_alive,
                                                  bool recent_progress)
{
    return runtime_alive || (recent_progress && sweep_alive);
}

#ifdef ZCL_TESTING
bool boot_sd_watchdog_test_sweep_alive(uint64_t sweep_heartbeat,
                                       int64_t sweep_age_us)
{
    return boot_sd_watchdog_sweep_alive(sweep_heartbeat, sweep_age_us);
}

bool boot_sd_watchdog_test_pet_decide(bool runtime_gate_alive)
{
    return boot_sd_watchdog_pet_decide(runtime_gate_alive);
}

bool boot_sd_watchdog_test_keepalive_supervisor(bool runtime_alive,
                                                bool sweep_alive,
                                                bool recent_progress)
{
    return boot_sd_watchdog_keepalive_supervisor(runtime_alive, sweep_alive,
                                                 recent_progress);
}

bool boot_sd_watchdog_test_runtime_pillars(bool sweep_alive,
                                           bool tick_alive,
                                           bool connman_alive)
{
    return boot_sd_watchdog_runtime_pillars(sweep_alive, tick_alive,
                                            connman_alive);
}

bool boot_sd_watchdog_test_pillar_alive(bool marker_fresh, bool thread_working,
                                        bool bounded_wait_active)
{
    return boot_sd_watchdog_pillar_alive(marker_fresh, thread_working,
                                         bounded_wait_active);
}

bool boot_sd_watchdog_test_connman_alive(bool msg_marker_fresh,
                                         bool msg_working,
                                         bool dial_marker_fresh,
                                         bool dial_working,
                                         bool dial_bounded_wait_active)
{
    return boot_sd_watchdog_connman_alive(msg_marker_fresh, msg_working,
                                          dial_marker_fresh, dial_working,
                                          dial_bounded_wait_active);
}
#endif

/* ── Disk-stall hold ─────────────────────────────────────────────────────
 * Called by the pet thread only when the runtime gate says "dead". The hold
 * is tied to the STALL, not to the process: it applies only when every
 * stalled pillar thread (the tick runner, or a connman loop whose heartbeat
 * is dead) is itself st=D on a disk-IO wchan, or is futex-waiting on a known
 * lock (cs_main, activation mutex, progress tx lock) whose holder is st=D on
 * a disk-IO wchan. The same D thread must explain two consecutive checks, the
 * network (socket thread, sweep) must be live, and the hold ends after
 * BOOT_SD_DISK_HOLD_GRACE_US from the first dead period of the episode.
 * Everything else withholds exactly as before.
 *
 * The work probe is NOT re-sampled here: its since-last-period state belongs
 * to boot_sd_watchdog_runtime_alive. */
struct wd_stall_state {
    int64_t start_us;   /* 0 = no episode */
    long    prev_d_tid; /* D thread that explained the previous check */
};

static bool boot_sd_watchdog_marker_fresh(int64_t last_us, int64_t now_us,
                                          int64_t bound_us)
{
    return last_us > 0 && now_us - last_us >= 0 && now_us - last_us < bound_us;
}

#ifdef ZCL_TESTING
/* boot_sd_watchdog_test_gate_decide's injected stalled-pillar observation. */
static struct {
    bool   on;
    bool   started;
    size_t n;
    long   tids[3];
} s_test_pillars;

static bool boot_sd_watchdog_test_pillars(long *tids, size_t cap,
                                          bool *started_out, size_t *n_out)
{
    if (!s_test_pillars.on)
        return false;
    size_t n = 0;
    for (; n < s_test_pillars.n && n < cap; n++)
        tids[n] = s_test_pillars.tids[n];
    *started_out = s_test_pillars.started;
    *n_out = n;
    return true;
}
#endif

static size_t boot_sd_watchdog_stalled_pillars(long *tids, size_t cap,
                                               bool *started_out)
{
#ifdef ZCL_TESTING
    size_t injected = 0;
    if (boot_sd_watchdog_test_pillars(tids, cap, started_out, &injected))
        return injected;
#endif
    int64_t bound_us = boot_sd_watchdog_freshness_bound_us();
    int64_t now_us   = platform_time_monotonic_us();
    struct connman_loop_liveness ll;
    connman_observe_loop_liveness(
        g_sd_watchdog_ctx ? g_sd_watchdog_ctx->connman : NULL, &ll);
    *started_out = ll.started;
    bool tick_stalled = supervisor_tick_runner_running() &&
        supervisor_tick_runner_last_hb_age_us() >= bound_us;
    bool msg_stalled = ll.started && !boot_sd_watchdog_marker_fresh(
        ll.message_last_progress_us, now_us, bound_us);
    bool dial_stalled = ll.started &&
        !boot_sd_watchdog_marker_fresh(ll.dial_last_progress_us, now_us,
                                       bound_us) &&
        ll.dial_bounded_wait_until_us <= now_us;
    long cand[3] = { supervisor_tick_runner_tid(), ll.message_tid,
                     ll.dial_tid };
    bool stalled[3] = { tick_stalled, msg_stalled, dial_stalled };
    size_t n = 0;
    for (size_t i = 0; i < 3 && n < cap; i++)
        if (stalled[i])
            tids[n++] = cand[i];
    return n;
}

static void boot_sd_watchdog_drop_stale_node_db(void);

/* Pet-thread only. The LOG_WARN below takes the logger lock on the pet
 * thread; it is rate-limited to one line per BOOT_SD_DISK_HOLD_LOG_US. */
static bool boot_sd_watchdog_disk_hold(struct wd_stall_state *st)
{
    int64_t now_us = platform_time_monotonic_us();
    if (st->start_us == 0)
        st->start_us = now_us;
    if (g_sd_watchdog_ctx && g_sd_watchdog_ctx->state)
        boot_sd_watchdog_register_cs_main(&g_sd_watchdog_ctx->state->cs_main);
    /* node.db's mutex is a known lock of the scan below: drop its name first
     * if the handle it was read from is no longer the live one. */
    boot_sd_watchdog_drop_stale_node_db();
    long tids[3];
    bool started = false;
    size_t n = boot_sd_watchdog_stalled_pillars(tids, 3, &started);
    char ev[768];
    long d_tid = 0;
    enum boot_sd_disk_hold_verdict v = boot_sd_watchdog_disk_hold_scan(
        started, boot_sd_watchdog_supervisor_alive(), now_us - st->start_us,
        tids, n, &d_tid, ev, sizeof(ev));
    v = boot_sd_watchdog_hold_confirm(v, d_tid, &st->prev_d_tid);
    boot_sd_watchdog_disk_hold_note(v);
    static int64_t s_last_log_us;
    if (v == BOOT_SD_HOLD &&
        (s_last_log_us == 0 ||
         now_us - s_last_log_us >= BOOT_SD_DISK_HOLD_LOG_US)) {
        s_last_log_us = now_us;
        LOG_WARN("boot",
                 "[sd_watchdog] disk-stall hold: keeping the ping while the "
                 "stalled work waits on disk IO (d_tid=%ld): held_s=%lld "
                 "grace_s=%lld holds=%lu %s",
                 d_tid, (long long)((now_us - st->start_us) / 1000000),
                 (long long)(BOOT_SD_DISK_HOLD_GRACE_US / 1000000),
                 boot_sd_watchdog_disk_hold_count(), ev);
    }
    return v == BOOT_SD_HOLD;
}

/* The runtime gate, widened by the disk-stall hold. A live gate ends the
 * stall episode (grace clock and D-thread memory reset); a dead one asks
 * the hold. */
static bool boot_sd_watchdog_gate_with_hold(bool runtime_gate_alive,
                                            struct wd_stall_state *st)
{
    if (runtime_gate_alive) {
        st->start_us = 0;
        st->prev_d_tid = 0;
        return true;
    }
    return boot_sd_watchdog_disk_hold(st);
}

#ifdef ZCL_TESTING
bool boot_sd_watchdog_test_gate_decide(bool runtime_gate_alive,
                                       const long *pillar_tids, size_t n,
                                       bool connman_started)
{
    s_test_pillars.n = 0;
    for (size_t i = 0; pillar_tids && i < n && i < 3; i++)
        s_test_pillars.tids[s_test_pillars.n++] = pillar_tids[i];
    s_test_pillars.started = connman_started;
    s_test_pillars.on = true;
    struct wd_stall_state stall = {0};
    bool pet = boot_sd_watchdog_pet_decide(
        boot_sd_watchdog_gate_with_hold(runtime_gate_alive, &stall));
    s_test_pillars.on = false;
    return pet;
}
#endif

/* ── node.db's lock name ─────────────────────────────────────────────────
 * node.db's SQLite connection mutex (FULLMUTEX: a recursive pthread mutex
 * whose address is its futex word) is registered as a NAMED address so a
 * withhold snapshot can say "these threads wait on node.db" and name the
 * holder, and so the disk-hold verdict counts it as its fourth known lock: a
 * pillar waiting on it is explained when its holder is in D on an IO wchan.
 * The one SQLite call, sqlite3_db_mutex, runs on the registering
 * thread (service start or the collect tick), never on the pet thread.
 * svc->node_db is never reopened while the watchdog runs: the quarantine
 * reopen happens only inside the open itself (database.c db_quarantine_and_
 * reopen), and shutdown joins the pet thread and clears the name before
 * node.db closes. The remembered handle is a plain-pointer guard for a
 * future reopen, not proof against a recycled sqlite3* address: the pet
 * thread drops the name when svc->node_db->db no longer equals it, before
 * every disk-hold scan and at every withhold edge. */
static _Atomic(sqlite3 *) g_named_db;

static void boot_sd_watchdog_register_node_db(struct boot_svc_ctx *svc)
{
    if (atomic_load(&g_named_db) || !svc || !svc->node_db || !svc->node_db->db)
        return;
    sqlite3 *db = svc->node_db->db;
    sqlite3_mutex *mu = sqlite3_db_mutex(db);
    if (!mu) {
        LOG_WARN("boot", "[sd_watchdog] node.db connection has no mutex "
                 "(not FULLMUTEX); its lock stays unnamed in withhold "
                 "evidence");
        return;
    }
    if (!boot_sd_watchdog_register_named_lock(BOOT_SD_NODE_DB_LOCK_NAME, mu)) {
        LOG_WARN("boot", "[sd_watchdog] evidence name table full; node.db "
                 "mutex stays unnamed");
        return;
    }
    atomic_store(&g_named_db, db);
    LOG_INFO("boot", "[sd_watchdog] withhold evidence names %s=%p",
             BOOT_SD_NODE_DB_LOCK_NAME, (void *)mu);
}

/* The withhold-edge IO sample gap. The pet thread is already not pinging
 * when it sleeps here, and the lock-evidence block (this gap included) is
 * subtracted from its next period sleep (boot_sd_watchdog_next_sleep_us), so
 * the following decision lands where it did on base. */
static bool boot_sd_watchdog_pet_stopping(void)
{
    /* A stop is in progress only while its join still waits on the pet. */
    return atomic_load(&g_pet_handle_set) && atomic_load(&g_pet_stop);
}

int64_t boot_sd_watchdog_evidence_sleep(int64_t gap_us)
{
    int64_t start_us = platform_time_monotonic_us();
    int64_t left_us = gap_us;
    while (left_us > 0 && !boot_sd_watchdog_pet_stopping() &&
           !thread_registry_shutdown_requested()) {
        int64_t slice_us = left_us < 1000000 ? left_us : 1000000;
        struct timespec req = {
            .tv_sec  = (time_t)(slice_us / 1000000),
            .tv_nsec = (long)((slice_us % 1000000) * 1000),
        };
        nanosleep(&req, NULL);
        left_us -= slice_us;
    }
    int64_t waited_us = platform_time_monotonic_us() - start_us;
    return waited_us > 0 ? waited_us : 0;
}

/* First line of /proc/pressure/io: a kernel-generated file, no block IO. */
bool boot_sd_watchdog_read_pressure_io(char *out, size_t cap)
{
    if (!out || cap < 2)
        return false;
    out[0] = '\0';
#if defined(__linux__)
    int fd = open("/proc/pressure/io", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ssize_t got = read(fd, out, cap - 1);
    (void)close(fd);
    if (got <= 0) {
        out[0] = '\0';
        return false;
    }
    out[got] = '\0';
    char *nl = strchr(out, '\n');
    if (nl)
        *nl = '\0';
    return out[0] != '\0';
#else
    return false;
#endif
}

int64_t boot_sd_watchdog_next_sleep_us(int64_t period_us,
                                       const struct boot_sd_edge_cost *c)
{
    /* Only the lane-added block on a withhold edge; old_us stays
     * uncompensated, exactly as base slept a full period after it. */
    if (!c || !c->withhold || c->new_us <= 0)
        return period_us;
    return c->new_us >= period_us ? 0 : period_us - c->new_us;
}

int64_t boot_sd_watchdog_edge_io_gap_us(int64_t period_us)
{
    int64_t gap = BOOT_SD_LOCK_EVIDENCE_IO_GAP_US;
    if (gap > period_us / 2)
        gap = period_us / 2;
    return gap > 0 ? gap : 0;
}

/* Pet thread, withhold edge: pointer compare only, no SQLite call. */
static void boot_sd_watchdog_drop_stale_node_db(void)
{
    sqlite3 *named = atomic_load(&g_named_db);
    struct boot_svc_ctx *svc = g_sd_watchdog_ctx;
    sqlite3 *live = (svc && svc->node_db) ? svc->node_db->db : NULL;
    if (!named || named == live)
        return;
    (void)boot_sd_watchdog_register_named_lock(BOOT_SD_NODE_DB_LOCK_NAME, NULL);
    atomic_store(&g_named_db, NULL);
    LOG_WARN("boot", "[sd_watchdog] node.db handle changed since its mutex "
             "was named; %s is unnamed in this snapshot",
             BOOT_SD_NODE_DB_LOCK_NAME);
}

/* Withhold/resume edge log. Fills `cost`: old_us is what base already spent
 * here (pillar line, thread snapshot), left uncompensated as on base; new_us
 * is only what this lane added (the stale-name check and the lock-evidence
 * block with its IO gap). boot_sd_watchdog_next_sleep_us subtracts new_us
 * alone on a withhold edge, so the next decision lands at edge start +
 * old_us + period, exactly where it did on base; a resume edge adds nothing
 * and sleeps the full period, as on base. */
static void boot_sd_watchdog_log_edge(bool pet, bool recent, int64_t period_us,
                                      struct boot_sd_edge_cost *cost)
{
    int64_t start_us = platform_time_monotonic_us();
    *cost = (struct boot_sd_edge_cost){ .withhold = !pet };
    /* `runtime=0` names the conjunction, not the term. Print every
     * pillar's raw observation so the journal shows which leg refused
     * and by how much. */
    char pillars[640];
    boot_sd_watchdog_describe_pillars(pillars, sizeof(pillars));
    if (pet) {
        LOG_INFO("boot",
                 "[sd_watchdog] pinging again: recent_progress=%d %s",
                 (int)recent, pillars);
    } else {
        LOG_WARN("boot",
                 "[sd_watchdog] WITHHOLDING the watchdog ping — "
                 "systemd will kill this process unless it resumes: "
                 "recent_progress=%d %s",
                 (int)recent, pillars);
        int64_t drop_start_us = platform_time_monotonic_us();
        boot_sd_watchdog_drop_stale_node_db();
        int64_t drop_us = platform_time_monotonic_us() - drop_start_us;
        cost->new_us = (drop_us > 0 ? drop_us : 0) +
            boot_sd_watchdog_log_thread_snapshot(
                boot_sd_watchdog_edge_io_gap_us(period_us));
    }
    int64_t spent = platform_time_monotonic_us() - start_us;
    cost->old_us = spent > cost->new_us ? spent - cost->new_us : 0;
}

/* Age of a connman loop marker, or -1 when unknown/not started. */
static int64_t boot_sd_watchdog_marker_age(bool started, int64_t last_us,
                                           int64_t now_us)
{
    return started && last_us > 0 ? now_us - last_us : -1;
}

/* Early warning, log only: while any pillar is past half the bound, one
 * line per BOOT_SD_EARLY_WARN_LOG_US. The dial loop inside its declared
 * bounded wait is not late (the same carve-out the stall test makes). Reads
 * the same atomics boot_sd_watchdog_describe_pillars reads; it never samples
 * the work probe, whose since-last-period state the gate owns. Runs on the
 * COLLECT tick, never the pet thread: the log sink is a synchronous locked
 * stderr write, which a disk stall can block, and the pet thread must not
 * gain a blocking write while the gate is still alive. */
static void boot_sd_watchdog_early_warning(void)
{
    static int64_t s_last_warn_us;
    int64_t bound_us = boot_sd_watchdog_freshness_bound_us();
    int64_t now_us   = platform_time_monotonic_us();
    struct connman_loop_liveness ll;
    connman_observe_loop_liveness(
        g_sd_watchdog_ctx ? g_sd_watchdog_ctx->connman : NULL, &ll);
    int64_t tick_age = supervisor_tick_runner_running()
                           ? supervisor_tick_runner_last_hb_age_us() : -1;
    int64_t msg_age  = boot_sd_watchdog_marker_age(
        ll.started, ll.message_last_progress_us, now_us);
    int64_t dial_age = boot_sd_watchdog_marker_age(
        ll.started, ll.dial_last_progress_us, now_us);
    bool dial_wait = ll.dial_bounded_wait_until_us > now_us;
    int64_t ages[3] = { tick_age, msg_age, dial_wait ? -1 : dial_age };
    if (!boot_sd_watchdog_early_warn_due(ages, bound_us, now_us,
                                         &s_last_warn_us))
        return;
    const char *cb = supervisor_active_callback_name();
    /* The hold verdict as the pet thread last computed it (it is computed
     * only on a dead gate); this tick does not re-run the /proc scan. */
    char hold[96];
    boot_sd_watchdog_format_hold_fields(hold, sizeof(hold));
    LOG_WARN("boot",
             "[sd_watchdog] early warning: a pillar is past half the "
             "watchdog bound: tick_hb_age_ms=%lld msg_age_ms=%lld "
             "dial_age_ms=%lld dial_wait=%d half_bound_ms=%lld active_cb=%s "
             "last_pet_check[%s]",
             (long long)(tick_age / 1000), (long long)(msg_age / 1000),
             (long long)(dial_age / 1000), (int)dial_wait,
             (long long)(bound_us / 2000), (cb && cb[0]) ? cb : "none", hold);
}

/* PET half. Sleeps in 1 s slices so boot_sd_watchdog_stop's pthread_join
 * never waits a full period. */
static void *boot_sd_watchdog_pet_main(void *arg)
{
    (void)arg;
    uint64_t wd_us = sd_notify_watchdog_usec();
    int64_t bound_us = wd_us > 0 ? (int64_t)wd_us : 120LL * 1000000;
    int64_t period_us = bound_us / 4;
    if (period_us < 5000000)  period_us = 5000000;  /* never DoS systemd */
    if (period_us > 60000000) period_us = 60000000;
    struct wd_stall_state stall = {0};
    while (!atomic_load(&g_pet_stop) &&
           !thread_registry_shutdown_requested()) {
        bool recent = boot_sd_watchdog_recent_progress();
        bool runtime_gate_alive = boot_sd_watchdog_keepalive_supervisor(
            boot_sd_watchdog_runtime_alive(),
            boot_sd_watchdog_supervisor_alive(),
            recent);
        boot_sd_watchdog_maybe_notify_ready();
        bool pet = boot_sd_watchdog_pet_decide(
            boot_sd_watchdog_gate_with_hold(runtime_gate_alive,
                                            &stall));
        /* Log on the edge only. Withholding the ping asks systemd to SIGABRT
         * this process WatchdogSec later; the log names which leg refused.
         * Edge-triggered, so a long refusal logs once, not once per period. */
        static bool s_last_pet = true;
        struct boot_sd_edge_cost edge = {0};
        if (pet != s_last_pet) {
            boot_sd_watchdog_log_edge(pet, recent, period_us, &edge);
            s_last_pet = pet;
        }
        if (pet) {
            int64_t send_start_us = platform_time_monotonic_us();
            sd_notify_watchdog_ping();
            int64_t send_us = platform_time_monotonic_us() - send_start_us;
            /* The pet thread has one blocking call: sd_send() inside
             * sd_notify_watchdog_ping(). A slow-but-not-yet-full systemd
             * receiver can make it take real time even after it stops
             * hanging outright (sd_notify.c's non-blocking socket now
             * bounds the worst case, but a receiver right at the edge is
             * still worth naming before the next stall repeats it). */
            if (send_us > period_us / 2) {
                LOG_WARN("boot",
                         "[sd_watchdog] notify send took %lld ms",
                         (long long)(send_us / 1000));
            }
        }
        int64_t left_us = boot_sd_watchdog_next_sleep_us(period_us, &edge);
        while (left_us > 0 && !atomic_load(&g_pet_stop) &&
               !thread_registry_shutdown_requested()) {
            int64_t slice_us = left_us < 1000000 ? left_us : 1000000;
            struct timespec req = {
                .tv_sec  = (time_t)(slice_us / 1000000),
                .tv_nsec = (long)((slice_us % 1000000) * 1000),
            };
            nanosleep(&req, NULL);
            left_us -= slice_us;
        }
    }
    thread_registry_unregister_self();
    return NULL;
}

/* COLLECT half: refresh the published verdict + STATUS= line. Runs on the
 * shared health ring, so it may lag behind reducer lock contention — by
 * design that lag now degrades only freshness, never the pet cadence. */
static void boot_sd_watchdog_tick(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!sd_notify_is_active() || !svc)
        return;
    /* Not on the pet thread: the one place a late node.db open (or a
     * reopen after a stale drop) gets its mutex named. */
    boot_sd_watchdog_register_node_db(svc);
    /* Before the collect, which may itself block behind the stall. */
    boot_sd_watchdog_early_warning();
    struct node_health_snapshot snap = {0};
    node_health_collect(&snap, svc->node_db, svc->state);
    /* Refresh status line — useful for `systemctl status z23-node`.
     * Include the recent-progress label so operators can see which
     * subsystem is keeping the watchdog alive during bulk ops, and a
     * supervisor=FROZEN marker when Pillar 7's gate is the reason the
     * ping stopped (as opposed to a plain health/progress lapse). */
    bool recent_progress = boot_sd_watchdog_recent_progress();
    bool supervisor_alive = boot_sd_watchdog_runtime_alive();
    char status[320];
    const char *label = recent_progress ? boot_progress_last_label() : NULL;
    snprintf(status, sizeof(status),
             "h=%d peers=%zu mirror_lag=%lld sev=%s%s%s%s",
             snap.tip_height, snap.peer_count,
             (long long)snap.mirror_lag_blocks,
             snap.mirror_lag_breach_severity[0]
                 ? snap.mirror_lag_breach_severity : "none",
             label ? " busy=" : "",
             label ? label : "",
             supervisor_alive ? "" : " supervisor=FROZEN");
    sd_notify_status(status);
}

/* Start the systemd watchdog heartbeat (runtime service kernel entry). */
bool boot_sd_watchdog_start(void *ctx)
{
    struct boot_svc_ctx *svc = ctx;
    if (!svc)
        return false;

    /* NOTE: binary_ab_promote_on_ready_env() deliberately does NOT fire
     * here — sd_watchdog starts 8th of 15 runtime services, so "reached
     * sd_watchdog" is not "booted successfully". The promotion/streak-reset
     * fires at the END of boot_start_runtime_and_catchup()
     * (boot_services.c), after every runtime service, EV_NODE_READY, and
     * the catchup/backfill spin-up. */
    if (!sd_notify_init()) {
        /* Not running under systemd notify supervision (e.g. invoked
         * from a CLI). Silent success — the unit is functionally
         * complete without WatchdogSec. */
        return true;
    }
    g_sd_watchdog_ctx = svc;
    boot_sd_watchdog_register_node_db(svc);

    /* Collect/status cadence: half the configured WatchdogSec, clamped to
     * at least 5s. When WATCHDOG_USEC is unset the unit didn't ask for a
     * watchdog — still emit periodic STATUS= lines on a 30s cadence so
     * operators see a live status in `systemctl status`. (The PET cadence
     * is computed independently in boot_sd_watchdog_pet_main.) */
    uint64_t wd_us = sd_notify_watchdog_usec();
    int period_secs;
    if (wd_us > 0) {
        int64_t half = (int64_t)(wd_us / 2 / 1000000);
        if (half < 5) half = 5;
        if (half > 3600) half = 3600;
        period_secs = (int)half;
    } else {
        period_secs = 30;
    }
    g_sd_watchdog_id = health_register_periodic("sd_watchdog", period_secs,
                                                boot_sd_watchdog_tick, svc);
    if (g_sd_watchdog_id == HEALTH_INVALID_ID)
        return false;
    /* Defense-in-depth: sd_notify_watchdog_ping() itself refuses to send
     * WATCHDOG=1 whenever the root supervisor sweep is stale, even if some
     * future call site forgets the explicit check above.
     *
     * It registers the SWEEP check, which is what the guarantee in this
     * file's header is about, and NOT boot_sd_watchdog_runtime_alive. That
     * distinction is load-bearing. The pet's policy is the disjunction
     * boot_sd_watchdog_keepalive_supervisor computes — runtime_alive OR
     * (recent_progress AND sweep_alive) — whose second half exists so that a
     * snapshot import, a block-by-block catchup or a UTXO replay is not
     * killed mid-write. Registering runtime_alive here made the effective
     * gate `A || B` on the outside and `A` on the inside, which is `A`: the
     * carve-out could never fire, and a node writing at full rate was killed
     * anyway. A backstop must be WEAKER than the policy it backs, or it
     * silently replaces it. */
    sd_notify_set_health_check(boot_sd_watchdog_supervisor_alive);
    atomic_store(&g_notify_ready_sent, false);
    /* Composed readiness: the call names every unconfirmed leg in the
     * status line and in node.log, and holds READY until all of them are
     * confirmed on their own evidence. */
    boot_sd_watchdog_maybe_notify_ready();

    /* Pet half: dedicated thread — see the heartbeat section header for why
     * it must not ride the health ring. */
    atomic_store(&g_pet_stop, false);
    // thread-supervision-ok:pets-systemd-from-atomics-only-a-supervised-child-could-be-starved-by-the-ring-contention-this-thread-exists-to-survive
    if (thread_registry_spawn("zcl_sd_watchdog_pet",
                              boot_sd_watchdog_pet_main, NULL,
                              &g_pet_tid) != 0) {
        /* No pet thread = no heartbeat once boot progress goes quiet. Fail
         * the service start: under WatchdogSec a silently un-petted unit is
         * a kill loop waiting for the first long collect stall. */
        LOG_FAIL("sd_watchdog", "could not start the background heartbeat for the system service manager; check available memory and system thread limits before restarting");
        return false;
    }
    atomic_store(&g_pet_handle_set, true);
    printf("[sd-watchdog] active, collect_period=%ds WATCHDOG_USEC=%llu\n",
           period_secs, (unsigned long long)wd_us);
    return true;
}

/* Stop the systemd watchdog heartbeat (runtime service kernel entry). */
void boot_sd_watchdog_stop(void *ctx)
{
    (void)ctx;
    atomic_store(&g_pet_stop, true);
    if (atomic_load(&g_pet_handle_set)) {
        pthread_join(g_pet_tid, NULL);
        atomic_store(&g_pet_handle_set, false);
    }
    if (g_sd_watchdog_id != HEALTH_INVALID_ID) {
        health_unregister(g_sd_watchdog_id);
        g_sd_watchdog_id = HEALTH_INVALID_ID;
    }
    if (sd_notify_is_active())
        sd_notify_stopping("shutdown");
    sd_notify_set_health_check(NULL);
    (void)boot_sd_watchdog_register_named_lock(BOOT_SD_NODE_DB_LOCK_NAME, NULL);
    atomic_store(&g_named_db, NULL);
    g_sd_watchdog_ctx = NULL;
}
