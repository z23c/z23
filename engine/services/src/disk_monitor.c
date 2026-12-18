/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Disk Monitor — see header for rationale.
 *
 * Uses the platform disk-space seam for free-space queries. Polls in a
 * background pthread with small sleep increments so stop()
 * returns promptly.
 *
 * State transitions are edge-triggered: we only emit an event
 * when the level *changes*. That keeps EV_DISK_LOW from flooding
 * the log every 60 seconds on a sustained low-disk situation.
 */
// one-result-type-ok:predicate-and-json-dump-bool — disk_monitor_is_critical
// is a lock-free hot-path predicate (an answer — "is the disk critical right
// now?" — not a failure) consumed as a raw bool gate by db_txn.c,
// disk_full_pause.c, and ibd_throttle.c; disk_monitor_dump_state_json is the
// mandated *_dump_state_json bool contract (CLAUDE.md "Adding state
// introspection"). Neither has a genuinely fallible surface to convert.

#include "platform/time_compat.h"
#include "platform/disk_space.h"
#include "services/disk_monitor.h"

#include "event/event.h"
#include "json/json.h"
#include "models/db_txn.h"  /* db_txn_set_disk_critical_probe wiring */
#include "supervisors/domains.h"
#include "util/supervisor.h"
#include "util/thread_registry.h"

#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "util/log_macros.h"

/* Supervisor deadline (sec). The loop polls every poll_seconds (default
 * 60) and heartbeats at the top of each sub-second wake, so 3x the
 * default poll gives ample slack before a genuine wedge fires. */
#define DISK_MONITOR_SUPERVISOR_DEADLINE_SEC 180

/* ── Module state ───────────────────────────────────────────── */

#define DISK_MONITOR_DATADIR_CAP 4096

struct disk_monitor_state {
    pthread_mutex_t lock;
    pthread_cond_t  lifecycle_cond;
    pthread_t       thread;
    bool            thread_running;
    bool            thread_joinable;
    bool            stop_requested;
    bool            starting;
    bool            stopping;

    struct disk_monitor_config cfg;
    char datadir[DISK_MONITOR_DATADIR_CAP];

    /* Resolved thresholds (after filling in defaults). */
    int64_t warn_free_bytes;
    int64_t refuse_free_bytes;
    int     poll_seconds;

    /* Last poll observation. */
    enum disk_monitor_level last_level;
    int64_t                 last_free_bytes;
    int64_t                 last_poll_unix;

    /* Hot-path lock-free flag mirroring last_level. */
    _Atomic int atomic_level;

    /* Supervisor liveness. loop_ticks advances once per
     * outer-loop wake so the supervisor sees forward progress even
     * between the 60 s poll boundaries. */
    _Atomic supervisor_child_id supervisor_id;
    _Atomic int64_t             loop_ticks;
};

static struct disk_monitor_state g_dm = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .lifecycle_cond = PTHREAD_COND_INITIALIZER,
    .last_free_bytes = -1,
    .atomic_level = DISK_MONITOR_OK,
    .supervisor_id = SUPERVISOR_INVALID_ID,
};

static struct liveness_contract g_dm_contract;
static _Atomic int64_t g_free_bytes_test_override = -1;

/* ── Supervisor liveness ────────────────────────────────────── */

static void dm_supervisor_heartbeat(void)
{
    supervisor_child_id id = atomic_load(&g_dm.supervisor_id);
    if (id == SUPERVISOR_INVALID_ID)
        return;
    supervisor_tick(id);
    supervisor_progress(id, atomic_load(&g_dm.loop_ticks));
}

static void dm_on_stall(struct liveness_contract *c)
{
    const char *reason = c
        ? supervisor_stall_reason_name(
              (enum supervisor_stall_reason)atomic_load(&c->stall_reason))
        : "unknown";
    LOG_WARN("disk_monitor",
             "[disk] supervisor stall reason=%s ticks=%lld level=%d",
             reason, (long long)atomic_load(&g_dm.loop_ticks),
             (int)atomic_load(&g_dm.atomic_level));
}

static struct zcl_result dm_register_supervisor(void)
{
    if (!supervisor_start())
        return ZCL_ERR(-5, "disk_monitor: supervisor_start failed");

    supervisor_child_id id = atomic_load(&g_dm.supervisor_id);
    if (id != SUPERVISOR_INVALID_ID) {
        supervisor_set_deadline(id, DISK_MONITOR_SUPERVISOR_DEADLINE_SEC);
        supervisor_progress(id, atomic_load(&g_dm.loop_ticks));
        supervisor_tick(id);
        return ZCL_OK;
    }

    liveness_contract_init(&g_dm_contract, "op.disk_monitor");
    atomic_store(&g_dm_contract.period_secs, 0);
    atomic_store(&g_dm_contract.deadline_secs,
                 DISK_MONITOR_SUPERVISOR_DEADLINE_SEC);
    atomic_store(&g_dm_contract.progress_max_quiet_us, 0);
    g_dm_contract.on_stall = dm_on_stall;

    supervisor_domains_init();
    id = supervisor_register_in_domain(g_op_sup, &g_dm_contract);
    if (id == SUPERVISOR_INVALID_ID)
        return ZCL_ERR(-6, "disk_monitor: supervisor_register failed");
    atomic_store(&g_dm.supervisor_id, id);
    supervisor_progress(id, atomic_load(&g_dm.loop_ticks));
    supervisor_tick(id);
    return ZCL_OK;
}

/* ── Defaults ───────────────────────────────────────────────── */

void disk_monitor_config_defaults(struct disk_monitor_config *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->warn_free_bytes   = DISK_MONITOR_DEFAULT_WARN_BYTES;
    cfg->refuse_free_bytes = DISK_MONITOR_DEFAULT_REFUSE_BYTES;
    cfg->poll_seconds      = DISK_MONITOR_DEFAULT_POLL_SECONDS;
}

/* ── Primitive ──────────────────────────────────────────────── */

int64_t disk_monitor_free_bytes(const char *path)
{
    int64_t override = atomic_load(&g_free_bytes_test_override);
    if (override >= 0) return override;
    if (!path || !*path) {
        fprintf(stderr, "[disk] %s: path is NULL or empty\n", __func__);
        return -1; // raw-return-ok:logged-above
    }
    uint64_t available = 0;
    if (!platform_disk_space_available(path, &available)) {
        fprintf(stderr, "[disk] %s: free-space query failed for '%s'\n",
                __func__, path);
        return -1; // raw-return-ok:logged-above
    }
    /* Thresholds are signed int64 values. Capacities beyond that range are
     * necessarily healthy for every representable threshold, so saturate
     * instead of allowing an unsigned-to-signed wrap to look critical. */
    return available > INT64_MAX ? INT64_MAX : (int64_t)available;
}

void disk_monitor_set_free_bytes_for_test(int64_t bytes)
{
    atomic_store(&g_free_bytes_test_override, bytes);
}

/* ── Classification ─────────────────────────────────────────── */

static enum disk_monitor_level
dm_classify(int64_t free_bytes, int64_t refuse, int64_t warn)
{
    if (free_bytes < 0)         return DISK_MONITOR_OK; /* unknown */
    if (free_bytes < refuse)    return DISK_MONITOR_CRITICAL;
    if (free_bytes < warn)      return DISK_MONITOR_LOW;
    return DISK_MONITOR_OK;
}

static const char *dm_level_name(enum disk_monitor_level lvl)
{
    switch (lvl) {
        case DISK_MONITOR_OK:       return "ok";
        case DISK_MONITOR_LOW:      return "low";
        case DISK_MONITOR_CRITICAL: return "critical";
        default:                    return "unknown";
    }
}

/* Assumes g_dm.lock is held. */
static void dm_run_one_locked(void)
{
    int64_t free_b = disk_monitor_free_bytes(g_dm.cfg.datadir);
    enum disk_monitor_level new_level =
        dm_classify(free_b, g_dm.refuse_free_bytes, g_dm.warn_free_bytes);

    g_dm.last_free_bytes = free_b;
    g_dm.last_poll_unix  = (int64_t)platform_time_wall_time_t();

    enum disk_monitor_level prev = g_dm.last_level;
    g_dm.last_level = new_level;
    atomic_store(&g_dm.atomic_level, (int)new_level);

    if (new_level == prev) return; /* edge-triggered only */

    char path[DISK_MONITOR_DATADIR_CAP];
    int64_t warn = g_dm.warn_free_bytes;
    int64_t refuse = g_dm.refuse_free_bytes;
    snprintf(path, sizeof(path), "%s", g_dm.cfg.datadir);
    pthread_mutex_unlock(&g_dm.lock);
    switch (new_level) {
        case DISK_MONITOR_OK:
            event_emitf(EV_DISK_OK, 0,
                        "path=%s free=%" PRId64 " prev=%s",
                        path, free_b, dm_level_name(prev));
            break;
        case DISK_MONITOR_LOW:
            event_emitf(EV_DISK_LOW, 0,
                        "path=%s free=%" PRId64 " warn=%" PRId64 " prev=%s",
                        path, free_b, warn, dm_level_name(prev));
            break;
        case DISK_MONITOR_CRITICAL:
            event_emitf(EV_DISK_CRITICAL, 0,
                        "path=%s free=%" PRId64 " refuse=%" PRId64 " prev=%s",
                        path, free_b, refuse, dm_level_name(prev));
            break;
    }
    pthread_mutex_lock(&g_dm.lock);
}

void disk_monitor_poll_now(void)
{
    pthread_mutex_lock(&g_dm.lock);
    dm_run_one_locked();
    pthread_mutex_unlock(&g_dm.lock);
}

/* ── Thread loop ────────────────────────────────────────────── */

static size_t dm_datadir_length(const char *path)
{
    if (!path) return SIZE_MAX;
    size_t len = 0;
    while (len < DISK_MONITOR_DATADIR_CAP && path[len]) len++;
    return len;
}

static bool dm_monotonic_ms(int64_t *out)
{
    struct timespec now;
    platform_time_monotonic_timespec(&now);
    if (now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L ||
        (uint64_t)now.tv_sec > (uint64_t)((INT64_MAX - 999) / 1000))
        return false;
    *out = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    return true;
}

static int64_t dm_next_poll_ms(int64_t now_ms, int poll_seconds)
{
    int64_t delay_ms = (int64_t)poll_seconds * 1000;
    return now_ms > INT64_MAX - delay_ms ? INT64_MAX : now_ms + delay_ms;
}

static void *dm_thread_fn(void *arg)
{
    (void)arg;
    int64_t now_ms = 0;
    int64_t last_at_ms = -1;
    int64_t next_at_ms = 0;
    if (dm_monotonic_ms(&now_ms)) {
        pthread_mutex_lock(&g_dm.lock);
        next_at_ms = dm_next_poll_ms(now_ms, g_dm.poll_seconds);
        pthread_mutex_unlock(&g_dm.lock);
        last_at_ms = now_ms;
    }

    while (true) {
        pthread_mutex_lock(&g_dm.lock);
        bool stop = g_dm.stop_requested;
        pthread_mutex_unlock(&g_dm.lock);
        if (stop) break;

        atomic_fetch_add(&g_dm.loop_ticks, 1);
        dm_supervisor_heartbeat();

        if (dm_monotonic_ms(&now_ms)) {
            if ((last_at_ms >= 0 && now_ms < last_at_ms) ||
                now_ms >= next_at_ms) {
                pthread_mutex_lock(&g_dm.lock);
                dm_run_one_locked();
                next_at_ms = dm_next_poll_ms(now_ms, g_dm.poll_seconds);
                pthread_mutex_unlock(&g_dm.lock);
            }
            last_at_ms = now_ms;
        }
        platform_sleep_ms(100);
    }
    return NULL;
}

/* ── Lifecycle ──────────────────────────────────────────────── */

static struct zcl_result dm_validate_config(
    const struct disk_monitor_config *cfg, size_t *datadir_len)
{
    if (!cfg || !cfg->datadir)
        return ZCL_ERR(-1, "start called with null config or datadir");
    *datadir_len = dm_datadir_length(cfg->datadir);
    if (*datadir_len == 0)
        return ZCL_ERR(-1, "start called with empty datadir");
    if (*datadir_len >= DISK_MONITOR_DATADIR_CAP)
        return ZCL_ERR(-7, "datadir exceeds %u bytes",
                       (unsigned)(DISK_MONITOR_DATADIR_CAP - 1));
    if (cfg->warn_free_bytes < 0 || cfg->refuse_free_bytes < 0)
        return ZCL_ERR(-8, "free-space thresholds cannot be negative");
    if (cfg->poll_seconds < 0)
        return ZCL_ERR(-9, "poll interval cannot be negative");

    int64_t warn = cfg->warn_free_bytes > 0
        ? cfg->warn_free_bytes : DISK_MONITOR_DEFAULT_WARN_BYTES;
    int64_t refuse = cfg->refuse_free_bytes > 0
        ? cfg->refuse_free_bytes : DISK_MONITOR_DEFAULT_REFUSE_BYTES;
    if (warn < refuse)
        return ZCL_ERR(-10, "warn threshold is below refuse threshold");
    return ZCL_OK;
}

struct zcl_result disk_monitor_start(const struct disk_monitor_config *cfg)
{
    /* Wire the models/db_txn.h hexagonal seam here (not in engine/composition/src/boot.c)
     * so engine/models/ never needs to #include engine/services/disk_monitor.h
     * directly (see check_shape_include_direction.sh) — the service arms its
     * own probe as part of its own start lifecycle, unconditionally, before
     * any of the validation below. db_txn_begin's probe call is a no-op
     * until this registration runs, matching the pre-seam behavior of a
     * direct disk_monitor_is_critical() call. */
    pthread_mutex_lock(&g_dm.lock);
    db_txn_set_disk_critical_probe(disk_monitor_is_critical);
    pthread_mutex_unlock(&g_dm.lock);

    size_t datadir_len = 0;
    struct zcl_result valid = dm_validate_config(cfg, &datadir_len);
    if (!valid.ok) return valid;

    int64_t warn = cfg->warn_free_bytes > 0
        ? cfg->warn_free_bytes : DISK_MONITOR_DEFAULT_WARN_BYTES;
    int64_t refuse = cfg->refuse_free_bytes > 0
        ? cfg->refuse_free_bytes : DISK_MONITOR_DEFAULT_REFUSE_BYTES;
    int poll_seconds = cfg->poll_seconds > 0
        ? cfg->poll_seconds : DISK_MONITOR_DEFAULT_POLL_SECONDS;

    /* Reject datadir we can't even stat — no point starting a
     * thread that will just emit -1 forever. */
    if (disk_monitor_free_bytes(cfg->datadir) < 0)
        return ZCL_ERR(-3, "cannot stat datadir %s", cfg->datadir);

    pthread_mutex_lock(&g_dm.lock);
    if (g_dm.thread_joinable || g_dm.starting || g_dm.stopping) {
        pthread_mutex_unlock(&g_dm.lock);
        return ZCL_ERR(-2, "start called but monitor thread already running");
    }
    g_dm.starting = true;

    g_dm.cfg = *cfg;
    memcpy(g_dm.datadir, cfg->datadir, datadir_len + 1);
    g_dm.cfg.datadir = g_dm.datadir;
    g_dm.warn_free_bytes = warn;
    g_dm.refuse_free_bytes = refuse;
    g_dm.poll_seconds = poll_seconds;

    /* Synchronous first poll so callers know the level before
     * this function returns (and so tests don't race the thread). */
    dm_run_one_locked();

    g_dm.stop_requested = false;
    int rc = thread_registry_spawn("zcl_disk_monitor", dm_thread_fn, NULL,
                                   &g_dm.thread);
    if (rc != 0) {
        g_dm.starting = false;
        pthread_cond_broadcast(&g_dm.lifecycle_cond);
        pthread_mutex_unlock(&g_dm.lock);
        return ZCL_ERR(-4, "thread_registry_spawn failed (%d)", rc);
    }
    g_dm.thread_joinable = true;

    struct zcl_result sup_r = dm_register_supervisor();
    if (!sup_r.ok) {
        g_dm.stop_requested = true;
        g_dm.stopping = true;
        pthread_t th = g_dm.thread;
        pthread_mutex_unlock(&g_dm.lock);
        int join_rc = pthread_join(th, NULL);
        pthread_mutex_lock(&g_dm.lock);
        if (join_rc == 0) {
            g_dm.thread_joinable = false;
            g_dm.stop_requested = false;
        } else {
            LOG_ERROR("disk_monitor", "pthread_join failed (%d)", join_rc);
        }
        g_dm.stopping = false;
        g_dm.starting = false;
        pthread_cond_broadcast(&g_dm.lifecycle_cond);
        pthread_mutex_unlock(&g_dm.lock);
        return sup_r;
    }
    g_dm.thread_running = true;
    g_dm.starting = false;
    pthread_cond_broadcast(&g_dm.lifecycle_cond);
    pthread_mutex_unlock(&g_dm.lock);
    return ZCL_OK;
}

void disk_monitor_stop(void)
{
    pthread_mutex_lock(&g_dm.lock);
    while (g_dm.starting)
        pthread_cond_wait(&g_dm.lifecycle_cond, &g_dm.lock);
    if (g_dm.stopping) {
        while (g_dm.stopping)
            pthread_cond_wait(&g_dm.lifecycle_cond, &g_dm.lock);
        pthread_mutex_unlock(&g_dm.lock);
        return;
    }
    if (!g_dm.thread_joinable) {
        pthread_mutex_unlock(&g_dm.lock);
        return;
    }

    g_dm.stop_requested = true;
    g_dm.stopping = true;
    pthread_t th = g_dm.thread;
    supervisor_child_id id = atomic_load(&g_dm.supervisor_id);
    if (id != SUPERVISOR_INVALID_ID)
        supervisor_set_deadline(id, 0);
    pthread_mutex_unlock(&g_dm.lock);

    int join_rc = pthread_join(th, NULL);
    if (join_rc != 0)
        LOG_ERROR("disk_monitor", "pthread_join failed (%d)", join_rc);

    pthread_mutex_lock(&g_dm.lock);
    if (join_rc == 0) {
        g_dm.thread_running = false;
        g_dm.thread_joinable = false;
        g_dm.stop_requested = false;
    }
#ifdef ZCL_TESTING
    if (join_rc == 0)
        id = atomic_exchange(&g_dm.supervisor_id, SUPERVISOR_INVALID_ID);
    else
        id = SUPERVISOR_INVALID_ID;
#else
    id = SUPERVISOR_INVALID_ID;
#endif
    g_dm.stopping = false;
    pthread_cond_broadcast(&g_dm.lifecycle_cond);
    pthread_mutex_unlock(&g_dm.lock);

    if (id != SUPERVISOR_INVALID_ID)
        supervisor_unregister(id);
}

/* ── Status / queries ───────────────────────────────────────── */

void disk_monitor_status_snapshot(struct disk_monitor_status *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_dm.lock);
    out->running          = g_dm.thread_running;
    out->level            = g_dm.last_level;
    out->last_free_bytes  = g_dm.last_free_bytes;
    out->last_poll_unix   = g_dm.last_poll_unix;
    out->warn_free_bytes  = g_dm.warn_free_bytes;
    out->refuse_free_bytes = g_dm.refuse_free_bytes;
    int written = snprintf(out->datadir, sizeof(out->datadir), "%s",
                           g_dm.cfg.datadir ? g_dm.cfg.datadir : "");
    if (written < 0 || (size_t)written >= sizeof(out->datadir))
        out->datadir[0] = '\0';
    pthread_mutex_unlock(&g_dm.lock);
}

bool disk_monitor_is_critical(void)
{
    return (enum disk_monitor_level)atomic_load(&g_dm.atomic_level) ==
           DISK_MONITOR_CRITICAL;
}

enum disk_monitor_level disk_monitor_level(void)
{
    return (enum disk_monitor_level)atomic_load(&g_dm.atomic_level);
}

/* `z23 dumpstate disk_monitor` — free-space watchdog state: running
 * flag, current level (ok/low/critical), last poll's free bytes + time, and
 * the resolved warn/refuse thresholds. See CLAUDE.md "Adding state
 * introspection". Reentrant-safe (the snapshot takes the brief poll lock). */
bool disk_monitor_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out)
        return false;
    json_set_object(out);

    struct disk_monitor_status st;
    disk_monitor_status_snapshot(&st);
    json_push_kv_bool(out, "running", st.running);
    json_push_kv_str (out, "level", dm_level_name(st.level));
    json_push_kv_int (out, "last_free_bytes", st.last_free_bytes);
    json_push_kv_int (out, "last_poll_unix", st.last_poll_unix);
    json_push_kv_int (out, "warn_free_bytes", st.warn_free_bytes);
    json_push_kv_int (out, "refuse_free_bytes", st.refuse_free_bytes);
    json_push_kv_str (out, "datadir", st.datadir);

    /* Reserved `_health` key (see docs/work "Adding state introspection" +
     * engine/controllers/src/diagnostics_health_rollup.c): { ok, reason }.
     * Maps the already-computed level above (DISK_MONITOR_OK vs LOW/
     * CRITICAL) — no new health logic. */
    {
        bool ok = st.level == DISK_MONITOR_OK;
        char reason_buf[192] = "";
        if (!ok) {
            int written = snprintf(
                reason_buf, sizeof(reason_buf),
                "level=%s last_free_bytes=%lld warn_free_bytes=%lld "
                "refuse_free_bytes=%lld",
                dm_level_name(st.level), (long long)st.last_free_bytes,
                (long long)st.warn_free_bytes,
                (long long)st.refuse_free_bytes);
            if (written < 0 || (size_t)written >= sizeof(reason_buf)) {
                static const char fallback[] =
                    "disk monitor status formatting failed";
                memcpy(reason_buf, fallback, sizeof(fallback));
            }
        }
        diag_push_health(out, ok, reason_buf);
    }
    return true;
}
