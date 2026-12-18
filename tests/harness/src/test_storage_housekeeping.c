/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Registered test group for the storage housekeeping service
 * (engine/services/src/storage_housekeeping.c) — the one periodic writer
 * that keeps a datadir bounded: progress.kv compaction, topology.db WAL
 * truncation, and Tor log rotation, paced by util/storage_pacing.h.
 *
 * The service is built so its whole behaviour is one synchronous function
 * (storage_housekeeping_sweep) that the background thread only calls on a
 * timer, so every bound is tested WITHOUT starting a thread or sleeping for
 * a tick. The pacing organ's test seams pin the solid-state class (no
 * maintenance-gap waits) and its documented environment overrides shrink
 * every bound to 1 MiB, so each bound is crossed with kilobyte-scale
 * fixtures rather than the real 128-256 MiB compiled-in defaults.
 *
 * Coverage:
 *   - start/stop round trip on an empty datadir (boot sweep runs, stop
 *     joins, second stop is a safe no-op)
 *   - start refuses a NULL, empty, or absent datadir with a named
 *     zcl_result — a sweeper with nothing to bound is a misconfiguration
 *   - storage_housekeeping_register_service() registers an OPTIONAL
 *     service whose start/stop wrappers call through to the singleton
 *   - one sweep performs each bound when the inputs cross it: an
 *     oversized fake tor.log is rotated, an over-bound topology.db WAL is
 *     truncated, and an over-bound progress.kv is compacted
 *   - a sweep with every input under its bound changes nothing
 *   - stop() while a tick's work is due returns (a deadlock here hangs the
 *     group and the runner's watchdog fails the run; no clock-graded
 *     assertion is used — see tools/lint/lintc/gate_no_wallclock_assertion.c)
 *   - the ops.storage.* storage leaves over isolated fixtures: storage
 *     summary, the asset vault, the asset vault health audit and its
 *     Command Center card (test_asset_health_cases.h), the upgraded card's
 *     holder table and remedies (test_asset_card_cases.h), and the audit's
 *     live peer probing (test_asset_probe_cases.h)
 */

#include "test/test_core.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_compat.h"

#include "kernel/service_kernel.h"
#include "net/netaddr.h"
#include "net/tor_integration.h"
#include "platform/time_compat.h"
#include "services/storage_housekeeping.h"
#include "storage/projection_store.h"
#include "storage/topology_store.h"
#include "util/storage_pacing.h"
#include "util/supervisor.h"

#include "test/setup_result.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SHK_CHECK(name, expr) do { \
    printf("storage_housekeeping: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

#define SHK_CHECK_RESULT(name, r) do { \
    printf("storage_housekeeping: %s... ", (name)); \
    if ((r).ok) printf("OK\n"); \
    else { printf("FAIL (%d: %s)\n", (r).code, (r).message); failures++; } \
} while (0)

#define SHK_CHECK_REFUSED(name, r) do { \
    printf("storage_housekeeping: %s... ", (name)); \
    if (!(r).ok && (r).code != 0 && (r).message[0]) \
        printf("OK (refused: %s)\n", (r).message); \
    else { printf("FAIL (expected a named refusal)\n"); failures++; } \
} while (0)

/* ── fixture helpers ───────────────────────────────────────────────── */

/* Shrink every bound to 1 MiB and pin the solid-state class, whose
 * maintenance token does not serialize (so a sweep never waits out a gap).
 * The overrides are the pacing organ's own documented test/operator seam. */
static void shk_small_bounds(void)
{
    setenv("ZCL_LOG_ROTATE_MB", "1", 1);
    setenv("ZCL_WAL_TRUNCATE_MB", "1", 1);
    setenv("ZCL_COMPACT_FLOOR_MB", "1", 1);
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
}

static void shk_restore_pacing(void)
{
    unsetenv("ZCL_LOG_ROTATE_MB");
    unsetenv("ZCL_WAL_TRUNCATE_MB");
    unsetenv("ZCL_COMPACT_FLOOR_MB");
    storage_pacing_reset_for_testing();
}

static int64_t shk_file_size(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return -1;
    return (int64_t)st.st_size;
}

/* Write `bytes` of filler without allocating: a fixed 4 KiB stack chunk. */
static bool shk_write_file(const char *path, int64_t bytes)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    char chunk[4096];
    memset(chunk, 'x', sizeof(chunk));
    while (bytes > 0) {
        size_t want = bytes > (int64_t)sizeof(chunk) ? sizeof(chunk)
                                                     : (size_t)bytes;
        if (fwrite(chunk, 1, want, f) != want) {
            fclose(f);
            return false;
        }
        bytes -= (int64_t)want;
    }
    fclose(f);
    return true;
}

static struct net_addr shk_ipv4(unsigned char a, unsigned char b,
                                unsigned char c, unsigned char d)
{
    struct net_addr addr;
    net_addr_init(&addr);
    unsigned char ip4[4] = { a, b, c, d };
    net_addr_set_ipv4(&addr, ip4);
    return addr;
}

/* One sweep of work, asserted from the outside: write an oversized fake
 * tor.log into `datadir`. Returns the log path by out-parameter. */
static bool shk_oversized_tor_log(const char *datadir, int64_t bound,
                                  char *path_out, size_t path_n)
{
    if (!tor_log_path(datadir, path_out, path_n))
        return false;
    return shk_write_file(path_out, bound + 4096);
}

/* The one wait in this group: the service runs on its own thread, so a case
 * polls `done(arg)` up to `tries` times, 20 ms apart. The try count only ends
 * a hung case; the predicate is what is checked, never the elapsed time. */
static bool shk_poll(bool (*done)(void *), void *arg, int tries)
{
    for (int i = 0; i < tries; i++) {
        if (done(arg))
            return true;
        platform_sleep_ms(20); /* real-clock: bounded wait on the service thread; the predicate is the check, the try count only ends a hung case */
    }
    return false;
}

static bool shk_sweeps_reached(void *arg)
{
    struct storage_housekeeping_stats s;
    storage_housekeeping_stats(&s);
    return s.sweeps >= *(const int64_t *)arg;
}

static bool shk_finished_reached(void *arg)
{
    struct storage_housekeeping_stats s;
    storage_housekeeping_stats(&s);
    return s.sweeps_finished >= *(const int64_t *)arg;
}

static bool shk_interrupted_above(void *arg)
{
    struct storage_housekeeping_stats s;
    storage_housekeeping_stats(&s);
    return s.sweeps_interrupted > *(const int64_t *)arg;
}

static bool shk_flag_set(void *arg)
{
    return atomic_load((atomic_bool *)arg);
}

static bool shk_thread_gone(void *arg)
{
    (void)arg;
    return !storage_housekeeping_test_thread_running();
}

/* Poll until the sweep counter reaches `want`. */
static bool shk_wait_sweeps(int64_t want)
{
    return shk_poll(shk_sweeps_reached, &want, 500);
}

/* Same poll, on sweeps that ran to their end (every step attempted); an
 * interrupted sweep never counts. */
static bool shk_wait_finished(int64_t want)
{
    return shk_poll(shk_finished_reached, &want, 500);
}

/* ── 1b. the boot service start must not wait on a held storage lock ── */
struct shk_boot_start_ctx {
    struct zcl_service_kernel kernel;
    atomic_bool start_returned;
};

static void *shk_boot_start_thread(void *arg)
{
    struct shk_boot_start_ctx *c = arg;
    (void)zcl_service_kernel_start_all(&c->kernel);
    atomic_store(&c->start_returned, true);
    return NULL;
}

/* The maintenance token is held by this thread, as a long writer would hold
 * it. The registered boot service's start must still return (its first sweep
 * is deferred to the service thread); the sweep itself only completes once
 * the token is released. Red when start runs its first sweep inline: start
 * then blocks on the token and never returns inside the poll budget. */
static int shk_case_boot_start_not_blocked_by_held_lock(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "bootstart");
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_ROTATIONAL);

    struct shk_boot_start_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    atomic_init(&ctx.start_returned, false);
    zcl_service_kernel_init(&ctx.kernel);
    SHK_CHECK("boot start: service registered",
              storage_housekeeping_register_service(&ctx.kernel, dir));

    struct storage_housekeeping_stats before;
    storage_housekeeping_stats(&before);
    SHK_CHECK("boot start: token taken", storage_pacing_maintenance_begin());

    pthread_t th;
    int rc = pthread_create(&th, NULL, shk_boot_start_thread, &ctx);
    SHK_CHECK("boot start: launcher thread spawned", rc == 0);
    if (rc != 0) {
        storage_pacing_maintenance_end();
        storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
        test_cleanup_tmpdir(dir);
        return failures;
    }
    bool returned = shk_poll(shk_flag_set, &ctx.start_returned, 250);
    SHK_CHECK("boot start returns while the maintenance token is held",
              returned);

    storage_pacing_maintenance_end();
    pthread_join(th, NULL);
    SHK_CHECK("the deferred boot sweep completes once the token is free",
              shk_wait_finished(before.sweeps_finished + 1));

    zcl_service_kernel_stop_all(&ctx.kernel);
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 1c. stop must end a first sweep that is blocked on the token ── */
static void *shk_stop_thread(void *arg)
{
    atomic_bool *done = arg;
    storage_housekeeping_stop();
    atomic_store(done, true);
    return NULL;
}

/* The token is held by this thread for the whole case, so the deferred first
 * sweep sits waiting for it. storage_housekeeping_stop() must still return
 * (the join cannot wait out a token held for minutes at boot). Red with the
 * plain blocking begin(): stop never returns while the token is held. */
static int shk_case_stop_ends_sweep_blocked_on_token(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "stopblocked");
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_ROTATIONAL);

    struct storage_housekeeping_stats before;
    storage_housekeeping_stats(&before);
    SHK_CHECK("stop blocked: token taken", storage_pacing_maintenance_begin());
    struct zcl_result r = storage_housekeeping_start(dir);
    SHK_CHECK("stop blocked: deferred start ok", r.ok);
    SHK_CHECK("stop blocked: first sweep entered",
              shk_wait_sweeps(before.sweeps + 1));

    atomic_bool done;
    atomic_init(&done, false);
    pthread_t th;
    int rc = pthread_create(&th, NULL, shk_stop_thread, &done);
    SHK_CHECK("stop blocked: stopper thread spawned", rc == 0);
    if (rc != 0) {
        storage_pacing_maintenance_end();
        storage_housekeeping_stop();
        storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
        test_cleanup_tmpdir(dir);
        return failures;
    }
    bool stopped = shk_poll(shk_flag_set, &done, 250);
    SHK_CHECK("stop returns while the first sweep waits on the token",
              stopped);

    storage_pacing_maintenance_end();
    pthread_join(th, NULL);

    struct storage_housekeeping_stats mid;
    storage_housekeeping_stats(&mid);
    SHK_CHECK("the abandoned first sweep is counted as interrupted",
              mid.sweeps_interrupted == before.sweeps_interrupted + 1);
    SHK_CHECK("the abandoned first sweep is not counted as finished",
              mid.sweeps_finished == before.sweeps_finished);
    SHK_CHECK("the abandoned first sweep was started",
              mid.sweeps == before.sweeps + 1);

    /* A direct sweep still finishes, and stays uncancelable although the
     * stop request is still latched (only the service thread honours it). */
    storage_housekeeping_sweep(dir);
    struct storage_housekeeping_stats after;
    storage_housekeeping_stats(&after);
    SHK_CHECK("a direct sweep counts as finished",
              after.sweeps_finished == mid.sweeps_finished + 1);
    SHK_CHECK("a direct sweep is not counted as interrupted",
              after.sweeps_interrupted == mid.sweeps_interrupted);
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 1d. a token won just after stop was requested must not start a step ── */
static void shk_hook_request_stop(void)
{
    storage_housekeeping_test_request_stop();
}

/* The token is held by this thread while the service thread waits for it.
 * The hook latches a stop request at the instant the thread wins the token
 * (after try_begin succeeded, before the re-check). The sweep must give the
 * token back and count as interrupted, and no store call may have started.
 * Red without the re-check: the step runs its store call anyway. */
static int shk_case_stop_after_token_won(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "stopafter");
    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_ROTATIONAL);

    struct storage_housekeeping_stats before;
    storage_housekeeping_stats(&before);
    uint64_t calls_before = storage_housekeeping_test_store_calls();

    bool held = storage_pacing_maintenance_begin();
    SHK_CHECK("after-token: token taken", held);
    if (!held) {
        storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
        test_cleanup_tmpdir(dir);
        return failures;
    }
    storage_housekeeping_test_set_after_token_hook(shk_hook_request_stop);
    struct zcl_result r = storage_housekeeping_start(dir);
    SHK_CHECK("after-token: deferred start ok", r.ok);
    SHK_CHECK("after-token: first sweep entered",
              shk_wait_sweeps(before.sweeps + 1));

    storage_pacing_maintenance_end();
    /* Do NOT call stop() yet: it would latch the flag itself and the thread
     * could see it before winning the token, hiding the race. Wait until the
     * hook-latched stop has ended the sweep, then join. */
    int64_t interrupted_before = before.sweeps_interrupted;
    bool ended = shk_poll(shk_interrupted_above, &interrupted_before, 500);
    SHK_CHECK("after-token: the sweep ended on the hook-latched stop", ended);
    /* The hook-stopped thread exits by itself. Wait for that, then stop()
     * must still join it exactly once (a stop that returned early would leave
     * the worker unjoined). */
    bool exited = shk_poll(shk_thread_gone, NULL, 500);
    SHK_CHECK("after-token: the thread exited by itself", exited);
    uint64_t joins_before = storage_housekeeping_test_joins();
    storage_housekeeping_stop();
    SHK_CHECK("after-token: stop() joined the self-exited thread once",
              storage_housekeeping_test_joins() == joins_before + 1);
    storage_housekeeping_stop();
    SHK_CHECK("after-token: a second stop() joins nothing",
              storage_housekeeping_test_joins() == joins_before + 1);
    storage_housekeeping_test_set_after_token_hook(NULL);

    struct storage_housekeeping_stats after;
    storage_housekeeping_stats(&after);
    SHK_CHECK("after-token: sweep counted as interrupted",
              after.sweeps_interrupted == before.sweeps_interrupted + 1);
    SHK_CHECK("after-token: sweep not counted as finished",
              after.sweeps_finished == before.sweeps_finished);
    SHK_CHECK("after-token: no store call started",
              storage_housekeeping_test_store_calls() == calls_before);
    bool regained = storage_pacing_maintenance_try_begin(0);
    SHK_CHECK("after-token: the token was handed back", regained);
    if (regained)
        storage_pacing_maintenance_end();
    /* After the join a fresh start/stop round trip works again. */
    struct zcl_result again = storage_housekeeping_start(dir);
    SHK_CHECK("after-token: restart after a self-exited thread", again.ok);
    storage_housekeeping_stop();

    storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_SOLID);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 1. start/stop round trip on an empty datadir ── */
static int shk_case_start_stop_round_trip(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "empty");

        struct storage_housekeeping_stats before, after;
        storage_housekeeping_stats(&before);

        struct zcl_result r = storage_housekeeping_start(dir);
        SHK_CHECK_RESULT("start succeeds on an empty datadir", r);

        SHK_CHECK("the first sweep finished on the service thread",
                  shk_wait_finished(before.sweeps_finished + 1));
        storage_housekeeping_stats(&after);
        SHK_CHECK("an unmeasured projection reports unavailable byte counts",
                  after.projection_file_bytes == -1 &&
                  after.projection_live_bytes == -1);

        storage_housekeeping_stop();
        SHK_CHECK("stop joins and returns on an empty datadir", true);
        storage_housekeeping_stop(); /* safe no-op, like db_maintenance */
        SHK_CHECK("second stop is a safe no-op", true);

        test_cleanup_tmpdir(dir);
    }

    return failures;
}

/* ── 2. start refuses NULL/empty/absent datadirs by name ── */
static int shk_case_start_refuses_bad_datadirs(void)
{
    int failures = 0;
    {
        struct zcl_result rnull = storage_housekeeping_start(NULL);
        SHK_CHECK_REFUSED("start refuses a NULL datadir", rnull);

        struct zcl_result rempty = storage_housekeeping_start("");
        SHK_CHECK_REFUSED("start refuses an empty datadir", rempty);

        char absent[256];
        test_fmt_tmpdir(absent, sizeof(absent), "storage_housekeeping",
                        "absent");
        struct zcl_result rmiss = storage_housekeeping_start(absent);
        SHK_CHECK_REFUSED("start refuses a datadir that does not exist",
                          rmiss);
    }

    return failures;
}

/* ── 3. service registration: OPTIONAL, wrappers call through ── */
static int shk_case_service_registration(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "kernel");

        struct zcl_service_kernel kernel;
        zcl_service_kernel_init(&kernel);
        SHK_CHECK("register_service returns true",
                  storage_housekeeping_register_service(&kernel, dir));

        const struct zcl_service_entry *entry =
            zcl_service_kernel_find(&kernel, "storage_housekeeping");
        SHK_CHECK("the service is findable by name", entry != NULL);
        SHK_CHECK("the service is OPTIONAL",
                  entry && (entry->spec.flags & ZCL_SERVICE_OPTIONAL));
        SHK_CHECK("start/stop wrappers are installed",
                  entry && entry->spec.start && entry->spec.stop);
        SHK_CHECK("a registered service starts in REGISTERED",
                  entry && entry->state == ZCL_SERVICE_REGISTERED);

        struct storage_housekeeping_stats before, after;
        storage_housekeeping_stats(&before);

        SHK_CHECK("start_all returns true",
                  zcl_service_kernel_start_all(&kernel));
        entry = zcl_service_kernel_find(&kernel, "storage_housekeeping");
        SHK_CHECK("entry is STARTED after start_all",
                  entry && entry->state == ZCL_SERVICE_STARTED);
        /* The boot start is deferred: the sweep runs on the service's own
         * thread, so wait (bounded by a poll count, not a clock) for it. */
        SHK_CHECK("the start wrapper called through (boot sweep ran)",
                  shk_wait_finished(before.sweeps_finished + 1));
        storage_housekeeping_stats(&after);

        zcl_service_kernel_stop_all(&kernel);
        entry = zcl_service_kernel_find(&kernel, "storage_housekeeping");
        SHK_CHECK("entry is STOPPED after stop_all",
                  entry && entry->state == ZCL_SERVICE_STOPPED);

        /* The stop wrapper must have stopped the real singleton: a direct
         * start now succeeds (it would refuse -1 if the thread lived). */
        struct zcl_result direct = storage_housekeeping_start(dir);
        SHK_CHECK_RESULT("direct restart after stop_all proves the "
                         "singleton stopped", direct);
        storage_housekeeping_stop();

        /* The OPTIONAL contract: a start failure is named on the entry and
         * does not fail start_all. */
        struct zcl_service_kernel bad_kernel;
        zcl_service_kernel_init(&bad_kernel);
        char absent[256];
        test_fmt_tmpdir(absent, sizeof(absent), "storage_housekeeping",
                        "kernel_absent");
        SHK_CHECK("register with an absent datadir still returns true",
                  storage_housekeeping_register_service(&bad_kernel, absent));
        SHK_CHECK("start_all tolerates the optional failure",
                  zcl_service_kernel_start_all(&bad_kernel));
        const struct zcl_service_entry *bad =
            zcl_service_kernel_find(&bad_kernel, "storage_housekeeping");
        SHK_CHECK("the failed optional entry is FAILED with a reason",
                  bad && bad->state == ZCL_SERVICE_FAILED &&
                  bad->failure_reason != NULL);

        test_cleanup_tmpdir(dir);
    }

    return failures;
}

/* ── 4. one sweep performs each bound when crossed ── */
struct shk_sweep_bound_ctx {
    char dir[256];
    int64_t wal_before;
    struct projection_store_usage usage;
    char log_path[512];
    char log_prev[520];
    int64_t log_before;
};

/* topology.db WAL over its bound: feed real edges through the store's own
 * API until the WAL file crosses the pacing bound. */
static int shk_drive_wal_over_bound(struct shk_sweep_bound_ctx *ctx,
                                    const struct storage_pacing *pacing)
{
    int failures = 0;
    SHK_CHECK("topology_store opens in the fixture datadir",
              topology_store_open(ctx->dir));
    int n = 0;
    while (topology_store_wal_bytes() <= pacing->wal_truncate_bytes &&
          n < 60000) {
        struct net_addr advertised =
            shk_ipv4(66, (unsigned char)((n >> 8) & 0xff),
                     (unsigned char)(n & 0xff), 7);
        if (!topology_store_record_self_edge(&advertised, 8233, n + 1, NULL))
            break;
        n++;
    }
    SHK_CHECK("fixture drove the WAL over its bound",
              topology_store_wal_bytes() > pacing->wal_truncate_bytes);
    ctx->wal_before = topology_store_wal_bytes();
    return failures;
}

/* progress.kv over floor AND ratio: 3 MiB of committed junk, all of it then
 * deleted, so the file keeps the high-water mark while the live set
 * collapses. */
static int shk_drive_progress_kv_over_bound(struct shk_sweep_bound_ctx *ctx,
                                            const struct storage_pacing *pacing)
{
    int failures = 0;
    SHK_CHECK("projection_store opens in the fixture datadir",
              projection_store_open(ctx->dir));
    sqlite3 *proj = projection_store_db();
    SHK_CHECK("projection handle is available", proj != NULL);
    if (proj) {
        projection_store_tx_lock();
        int rc = sqlite3_exec(proj,
                              "CREATE TABLE IF NOT EXISTS shk_junk("
                              "k INTEGER PRIMARY KEY, b BLOB)",
                              NULL, NULL, NULL);
        if (rc == SQLITE_OK)
            rc = sqlite3_exec(proj, "BEGIN", NULL, NULL, NULL);
        for (int k = 0; rc == SQLITE_OK && k < 192; k++) {
            char sql[128];
            snprintf(sql, sizeof(sql),
                     "INSERT INTO shk_junk(k, b) "
                     "VALUES(%d, zeroblob(16384))", k);
            rc = sqlite3_exec(proj, sql, NULL, NULL, NULL);
        }
        if (rc == SQLITE_OK)
            rc = sqlite3_exec(proj, "COMMIT", NULL, NULL, NULL);
        /* Land the committed junk in the main file so the bound sees
         * the file itself, not the WAL. */
        if (sqlite3_exec(proj, "PRAGMA wal_checkpoint(TRUNCATE)",
                         NULL, NULL, NULL) != SQLITE_OK)
            rc = SQLITE_BUSY;
        if (rc == SQLITE_OK)
            rc = sqlite3_exec(proj, "DELETE FROM shk_junk", NULL, NULL, NULL);
        projection_store_tx_unlock();
        SHK_CHECK("projection junk fixture built and deleted", rc == SQLITE_OK);
    }
    char kv_path[512];
    snprintf(kv_path, sizeof(kv_path), "%s/progress.kv", ctx->dir);
    int64_t kv_before = shk_file_size(kv_path);
    SHK_CHECK("progress.kv crossed the compaction floor",
              kv_before > pacing->compact_floor_bytes);
    SHK_CHECK("the over-bound predicate fires on the fixture",
              projection_store_usage(&ctx->usage) &&
              projection_store_over_bound(&ctx->usage,
                                          pacing->compact_floor_bytes,
                                          pacing->compact_ratio_pct));
    return failures;
}

/* tor.log over its bound. */
static int shk_drive_tor_log_over_bound(struct shk_sweep_bound_ctx *ctx,
                                        const struct storage_pacing *pacing)
{
    int failures = 0;
    SHK_CHECK("oversized fake tor.log written",
              shk_oversized_tor_log(ctx->dir, pacing->log_rotate_bytes,
                                    ctx->log_path, sizeof(ctx->log_path)));
    snprintf(ctx->log_prev, sizeof(ctx->log_prev), "%s.1", ctx->log_path);
    ctx->log_before = shk_file_size(ctx->log_path);
    return failures;
}

/* The tick under test, plus every postcondition it must satisfy. */
static int shk_sweep_tick_and_verify(struct shk_sweep_bound_ctx *ctx,
                                     const struct storage_pacing *pacing)
{
    int failures = 0;
    struct storage_housekeeping_stats before, after;
    storage_housekeeping_stats(&before);
    storage_housekeeping_sweep(ctx->dir);
    storage_housekeeping_stats(&after);

    SHK_CHECK("sweep counted exactly one sweep",
              after.sweeps == before.sweeps + 1);
    SHK_CHECK("oversized tor.log rotated",
              after.log_rotations == before.log_rotations + 1 &&
              shk_file_size(ctx->log_path) == 0 &&
              shk_file_size(ctx->log_prev) == ctx->log_before);
    SHK_CHECK("over-bound topology WAL truncated",
              after.topology_checkpoints == before.topology_checkpoints + 1 &&
              topology_store_wal_bytes() < ctx->wal_before &&
              topology_store_wal_bytes() <= pacing->wal_truncate_bytes);
    /* VACUUM shrinks the store's LOGICAL size (page_count, what the
     * bound measures and what ls shows once the WAL checkpoints back);
     * the physical file only catches up at the next checkpoint, so the
     * postcondition is read through the service's own measure. */
    struct projection_store_usage compacted_usage;
    SHK_CHECK("over-bound progress.kv compacted",
              after.projection_compactions == before.projection_compactions + 1 &&
              projection_store_usage(&compacted_usage) &&
              compacted_usage.file_bytes < ctx->usage.file_bytes &&
              compacted_usage.file_bytes <= pacing->compact_floor_bytes);
    return failures;
}

static int shk_case_sweep_performs_each_bound(const struct storage_pacing *pacing)
{
    struct shk_sweep_bound_ctx ctx = {0};
    test_make_tmpdir(ctx.dir, sizeof(ctx.dir), "storage_housekeeping", "over");

    int failures = shk_drive_wal_over_bound(&ctx, pacing);
    failures += shk_drive_progress_kv_over_bound(&ctx, pacing);
    failures += shk_drive_tor_log_over_bound(&ctx, pacing);
    failures += shk_sweep_tick_and_verify(&ctx, pacing);

    topology_store_close();
    projection_store_close();
    test_cleanup_tmpdir(ctx.dir);

    return failures;
}

/* ── 5. a sweep with every input under its bound changes nothing ── */
static int shk_case_sweep_under_bound_noop(const struct storage_pacing *pacing)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "under");

        SHK_CHECK("topology_store opens for the under-bound case",
                  topology_store_open(dir));
        struct net_addr a = shk_ipv4(66, 70, 182, 7);
        SHK_CHECK("a few real edges are recorded",
                  topology_store_record_self_edge(&a, 8233, 1, NULL));
        SHK_CHECK("the WAL is under its bound",
                  topology_store_wal_bytes() <= pacing->wal_truncate_bytes);
        int64_t wal_before = topology_store_wal_bytes();

        SHK_CHECK("projection_store opens for the under-bound case",
                  projection_store_open(dir));
        sqlite3 *proj = projection_store_db();
        if (proj) {
            projection_store_tx_lock();
            sqlite3_exec(proj,
                         "CREATE TABLE shk_small(k INTEGER PRIMARY KEY);"
                         "INSERT INTO shk_small VALUES(1);"
                         "PRAGMA wal_checkpoint(TRUNCATE)",
                         NULL, NULL, NULL);
            projection_store_tx_unlock();
        }
        char kv_path[512];
        snprintf(kv_path, sizeof(kv_path), "%s/progress.kv", dir);
        int64_t kv_before = shk_file_size(kv_path);
        SHK_CHECK("progress.kv is under its floor",
                  kv_before <= pacing->compact_floor_bytes);

        char log_path[512], log_prev[520];
        snprintf(log_path, sizeof(log_path), "%s/tor.log", dir);
        snprintf(log_prev, sizeof(log_prev), "%s.1", log_path);
        SHK_CHECK("small fake tor.log written",
                  shk_write_file(log_path, 64 * 1024));

        struct storage_housekeeping_stats before, after;
        storage_housekeeping_stats(&before);
        storage_housekeeping_sweep(dir);
        storage_housekeeping_stats(&after);

        SHK_CHECK("the tick ran (sweeps advanced)",
                  after.sweeps == before.sweeps + 1);
        SHK_CHECK("no rotation under the bound",
                  after.log_rotations == before.log_rotations &&
                  shk_file_size(log_path) == 64 * 1024 &&
                  shk_file_size(log_prev) < 0);
        SHK_CHECK("no WAL truncation under the bound",
                  after.topology_checkpoints ==
                          before.topology_checkpoints &&
                  topology_store_wal_bytes() == wal_before);
        SHK_CHECK("no compaction under the bound",
                  after.projection_compactions ==
                          before.projection_compactions &&
                  shk_file_size(kv_path) == kv_before);

        topology_store_close();
        projection_store_close();
        test_cleanup_tmpdir(dir);
    }

    return failures;
}

static int shk_case_rendezvous_log(const struct storage_pacing *pacing)
{
    int failures = 0;
    char dir[256], path[512], previous[520];
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "rend");
    snprintf(path, sizeof(path), "%s/tor-rend.log", dir);
    snprintf(previous, sizeof(previous), "%s.1", path);
    int64_t bytes = pacing->log_rotate_bytes + 1;
    SHK_CHECK("oversized rendezvous log written", shk_write_file(path, bytes));
    storage_housekeeping_sweep(dir);
    SHK_CHECK("rendezvous log rotated",
              shk_file_size(path) == 0 && shk_file_size(previous) == bytes);
    struct storage_housekeeping_stats before, after;
    storage_housekeeping_stats(&before);
    for (int i = 0; i < 3; i++)
        storage_housekeeping_sweep(dir);
    storage_housekeeping_stats(&after);
    SHK_CHECK("idle sweeps leave both rendezvous log generations alone",
              after.log_rotations == before.log_rotations &&
              shk_file_size(path) == 0 && shk_file_size(previous) == bytes);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── 6. stop while a tick's work is due does not deadlock ── */
static int shk_case_stop_with_tick_due(const struct storage_pacing *pacing)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping",
                         "stoptick");
        char log_path[512], log_prev[520];
        SHK_CHECK("oversized fake tor.log written for the stop test",
                  shk_oversized_tor_log(dir, pacing->log_rotate_bytes,
                                        log_path, sizeof(log_path)));
        snprintf(log_prev, sizeof(log_prev), "%s.1", log_path);

        struct storage_housekeeping_stats before, after;
        storage_housekeeping_stats(&before);

        struct zcl_result r = storage_housekeeping_start(dir);
        SHK_CHECK_RESULT("start succeeds", r);
        SHK_CHECK("the first sweep finished on the service thread",
                  shk_wait_finished(before.sweeps_finished + 1));
        storage_housekeeping_stats(&after);
        SHK_CHECK("the boot sweep rotated the oversized log",
                  after.log_rotations == before.log_rotations + 1);

        /* Make a tick's work due again, then stop at once. If stop()
         * deadlocked the group would hang here and the runner's watchdog
         * would fail the run; reaching the next line is the proof. The
         * elapsed time is printed for the transcript only — it is not
         * graded (gate_no_wallclock_assertion.c). */
        SHK_CHECK("tick work made due again before stop",
                  shk_write_file(log_path, pacing->log_rotate_bytes + 4096));
        int64_t t0 = platform_time_monotonic_ms();
        storage_housekeeping_stop();
        printf("storage_housekeeping: stop() with a tick due took %lld ms "
               "(transcript only)\n",
               (long long)(platform_time_monotonic_ms() - t0));

        struct zcl_result restart = storage_housekeeping_start(dir);
        SHK_CHECK_RESULT("restart after stop proves the thread exited",
                         restart);
        SHK_CHECK("the restart's first sweep finished on the service thread",
                  shk_wait_finished(before.sweeps_finished + 2));
        storage_housekeeping_stats(&after);
        SHK_CHECK("the restart boot sweep rotated the due tick's log",
                  after.log_rotations == before.log_rotations + 2);
        storage_housekeeping_stop();
        SHK_CHECK("tor.log is bounded and the previous copy is intact",
                  shk_file_size(log_path) == 0 &&
                  shk_file_size(log_prev) ==
                          pacing->log_rotate_bytes + 4096);

        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static bool storage_summary_file(const char *dir, const char *name, size_t size)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false;
    FILE *file = fopen(path, "wb");
    if (!file)
        return false;
    char contents[32] = {0};
    bool ok = size <= sizeof(contents) &&
              fwrite(contents, 1, size, file) == size;
    return fclose(file) == 0 && ok;
}

static bool storage_summary_fixture(const char *dir)
{
    static const struct {
        const char *name;
        size_t size;
    } files[] = {
        {"consensus.db", 3}, {"consensus.db-shm", 2},
        {"progress.kv", 5}, {"progress.kv-wal", 7}, {"node.db", 11},
        {"block_index_projection.db-wal", 13}, {".block_index.arena", 2},
        {".block_index.snapshot.1", 3}, {"block_index.bin", 4},
        {"event_log.dat.1", 17}, {"blocks/blk00000.dat", 19},
        {"bundles/bundle-wal", 23}, {"consensus-state-bundle-1.sqlite", 29},
        {"consensus.db.preinstall.1.2.3", 31}, {"unrelated-wal", 1},
        {"blocks/nested/ignored", 32},
    };
    const char *dirs[] = {"blocks", "bundles", "blocks/nested"};
    char path[512];
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, dirs[i]);
        if (platform_directory_create(path, 0700) != 0)
            return false;
    }
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        if (!storage_summary_file(dir, files[i].name, files[i].size))
            return false;
    }
#ifndef _WIN32
    snprintf(path, sizeof(path), "%s/linked-wal", dir);
    if (symlink("node.db", path) != 0)
        return false;
    snprintf(path, sizeof(path), "%s/blocks/linked-wal", dir);
    if (symlink("../node.db", path) != 0)
        return false;
    snprintf(path, sizeof(path), "%s/linked-root", dir);
    if (symlink(".", path) != 0)
        return false;
#endif
    return true;
}

static bool storage_summary_execute(const char *dir, struct json_value *doc)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, "ops.storage.summary", NULL);
    if (!spec)
        return false;
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    char wire[4096];
    enum zcl_command_exit exit_code;
    size_t n = json_push_kv_str(&input, "datadir", dir)
        ? zcl_command_registry_execute_json(reg, spec, NULL, &input, false,
            spec->path, NULL, 0, 0, NULL, wire, sizeof(wire), &exit_code)
        : 0;
    json_free(&input);
    return n > 0 && n < sizeof(wire) && json_read(doc, wire, n);
}

static int storage_summary_counts(const char *dir)
{
    int failures = 0;
    struct json_value doc;
    json_init(&doc);
    bool read = storage_summary_execute(dir, &doc);
    SHK_CHECK("ops.storage.summary succeeds",
              read && json_get_bool(json_get(&doc, "ok")));
    const struct json_value *data = json_get(&doc, "data");
    static const struct {
        const char *key;
        int64_t bytes;
    } expected[] = {
        {"consensus_db_bytes", 5}, {"progress_kv_bytes", 12},
        {"node_db_bytes", 11}, {"block_index_bytes", 22},
        {"event_log_bytes", 17}, {"blocks_dir_bytes", 19},
        {"bundles_dir_bytes", 52}, {"reclaimable_preinstall_bytes", 31},
        {"other_bytes", 1}, {"wal_total_bytes", 44}, {"total_bytes", 170},
    };
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        const struct json_value *value = json_get(data, expected[i].key);
        SHK_CHECK(expected[i].key, value && value->type == JSON_INT &&
                  json_get_int(value) == expected[i].bytes);
    }
    const char *screen = json_get_str(json_get(data, "screen"));
    SHK_CHECK("screen names the WAL subtotal",
              screen && strstr(screen, "WAL (included above)"));
    json_free(&doc);
    return failures;
}

static bool storage_summary_refused(const char *path)
{
    struct json_value doc;
    json_init(&doc);
    bool read = storage_summary_execute(path, &doc);
    const char *code = json_get_str(json_get(json_get(&doc, "error"), "code"));
    bool refused = read && !json_get_bool(json_get(&doc, "ok")) &&
                   code && strcmp(code, "STORAGE_SCAN_FAILED") == 0;
    json_free(&doc);
    return refused;
}

#ifndef _WIN32
static int storage_summary_linked_blocks(const char *dir)
{
    int failures = 0;
    char root[512], link[512];
    snprintf(root, sizeof(root), "%s/linked-child-fixture", dir);
    snprintf(link, sizeof(link), "%s/linked-child-fixture/blocks", dir);
    bool ready = platform_directory_create(root, 0700) == 0 &&
                 symlink("../blocks", link) == 0;
    struct json_value doc;
    json_init(&doc);
    bool read = ready && storage_summary_execute(root, &doc);
    const struct json_value *total = json_get(json_get(&doc, "data"), "total_bytes");
    SHK_CHECK("storage summary skips a linked blocks directory",
              read && json_get_bool(json_get(&doc, "ok")) &&
              total && total->type == JSON_INT && json_get_int(total) == 0);
    json_free(&doc);
    return failures;
}
#endif

static int shk_case_ops_storage_summary(void)
{
    char dir[256], path[512];
    int failures = 0;
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "summary");
    bool ready = storage_summary_fixture(dir);
    SHK_CHECK("set up storage summary fixture", ready);
    if (ready) {
        failures += storage_summary_counts(dir);
        snprintf(path, sizeof(path), "%s/absent", dir);
        SHK_CHECK("storage summary refuses an absent datadir",
                  storage_summary_refused(path));
#ifndef _WIN32
        snprintf(path, sizeof(path), "%s/linked-root/", dir);
        SHK_CHECK("storage summary refuses a linked datadir",
                  storage_summary_refused(path));
        snprintf(path, sizeof(path), "%s/linked-root/blocks", dir);
        SHK_CHECK("storage summary refuses a linked datadir ancestor",
                  storage_summary_refused(path));
        failures += storage_summary_linked_blocks(dir);
#endif
    }
    SHK_CHECK("remove storage summary fixture", test_rm_rf_recursive(dir) == 0);
    return failures;
}

static bool asset_vault_exec(const char *cmd, const struct json_value *input,
                             struct json_value *doc)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, cmd, NULL);
    if (!spec)
        return false;
    char wire[16384];
    enum zcl_command_exit exit_code;
    size_t n = zcl_command_registry_execute_json(
        reg, spec, NULL, input, false, spec->path, NULL, 0, 0, NULL, wire,
        sizeof(wire), &exit_code);
    return n > 0 && n < sizeof(wire) && json_read(doc, wire, n);
}

static bool asset_vault_write_file(const char *path, const char *data,
                                   size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = (len == 0 || fwrite(data, 1, len, f) == len);
    return fclose(f) == 0 && ok;
}

static int av_test_ingest_and_verify(const char *src, const char *vault)
{
    int failures = 0;
    struct json_value in, doc;
    json_init(&in); json_set_object(&in);
    json_init(&doc);
    (void)json_push_kv_str(&in, "collection", "snowplow-kit");
    (void)json_push_kv_str(&in, "source", src);
    (void)json_push_kv_str(&in, "vault", vault);
    bool ok = asset_vault_exec("ops.storage.assets.ingest", &in, &doc);
    const struct json_value *d = json_get(&doc, "data");
    const char *mr = json_get_str(json_get(d, "merkle_root"));
    SHK_CHECK("assets.ingest succeeds", ok && json_get_bool(json_get(&doc, "ok")));
    SHK_CHECK("assets.ingest deduplicates duplicate blob",
              json_get_int(json_get(d, "file_count")) == 3 &&
              json_get_int(json_get(d, "new_blobs")) == 2 &&
              json_get_int(json_get(d, "reused_blobs")) == 1);
    SHK_CHECK("assets.ingest emits 64-hex merkle_root", mr && strlen(mr) == 64);
    json_free(&in); json_free(&doc);

    json_init(&in); json_set_object(&in);
    json_init(&doc);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_bool(&in, "deep", true);
    ok = asset_vault_exec("ops.storage.assets.verify", &in, &doc);
    d = json_get(&doc, "data");
    SHK_CHECK("assets.verify deep passes",
              ok && json_get_bool(json_get(&doc, "ok")) &&
              json_get_bool(json_get(d, "verified")));
    SHK_CHECK("assets.verify checks all 3 blobs cleanly",
              json_get_int(json_get(d, "blobs_checked")) == 3 &&
              json_get_int(json_get(d, "corrupt_blobs")) == 0);
    json_free(&in); json_free(&doc);
    return failures;
}

static int av_test_peer_redundancy(const char *vault)
{
    int failures = 0;
    struct json_value in, doc;

    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "peer", "peer-a");
    (void)json_push_kv_str(&in, "host", "node-a.example");
    (void)json_push_kv_str(&in, "vault", vault);
    bool ok = asset_vault_exec("ops.storage.assets.record-peer", &in, &doc);
    SHK_CHECK("assets.record-peer peer-a succeeds",
              ok && json_get_bool(json_get(&doc, "ok")));
    json_free(&in); json_free(&doc);

    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_int(&in, "min_replicas", 2);
    ok = asset_vault_exec("ops.storage.assets.status", &in, &doc);
    const struct json_value *d = json_get(&doc, "data");
    SHK_CHECK("assets.status flags single-copy collection under_replicated",
              ok && json_get_bool(json_get(&doc, "ok")) &&
              !json_get_bool(json_get(d, "protected_by_host_gc")) &&
              json_get_int(json_get(d, "under_replicated_count")) == 1);
    json_free(&in); json_free(&doc);

    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "peer", "peer-b");
    (void)json_push_kv_str(&in, "host", "node-b.example");
    (void)json_push_kv_str(&in, "vault", vault);
    ok = asset_vault_exec("ops.storage.assets.record-peer", &in, &doc);
    SHK_CHECK("assets.record-peer peer-b succeeds",
              ok && json_get_bool(json_get(&doc, "ok")));
    json_free(&in); json_free(&doc);

    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_int(&in, "min_replicas", 2);
    ok = asset_vault_exec("ops.storage.assets.status", &in, &doc);
    d = json_get(&doc, "data");
    SHK_CHECK("assets.status reaches 2 replicas with zero under_replicated",
              ok && json_get_bool(json_get(&doc, "ok")) &&
              json_get_int(json_get(d, "peer_count")) == 2 &&
              json_get_int(json_get(d, "under_replicated_count")) == 0);
    json_free(&in); json_free(&doc);
    return failures;
}

static int av_test_materialize(const char *vault, const char *out)
{
    int failures = 0;
    struct json_value in, doc;
    char p[512];
    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "collection", "snowplow-kit");
    (void)json_push_kv_str(&in, "out", out);
    (void)json_push_kv_str(&in, "vault", vault);
    bool ok = asset_vault_exec("ops.storage.assets.materialize", &in, &doc);
    const struct json_value *d = json_get(&doc, "data");
    SHK_CHECK("assets.materialize succeeds",
              ok && json_get_bool(json_get(&doc, "ok")) &&
              json_get_int(json_get(d, "files_restored")) == 3 &&
              json_get_int(json_get(d, "bytes_restored")) == 46);
    json_free(&in); json_free(&doc);

    snprintf(p, sizeof(p), "%s/models/truck.glb", out);
    FILE *f = fopen(p, "rb");
    char got[32] = {0};
    size_t n = f ? fread(got, 1, sizeof(got), f) : 0;
    if (f) fclose(f);
    SHK_CHECK("materialized GLB bytes match source",
              n == 16 && memcmp(got, "glTF\x02\x00\x00\x00SNOWPLOW", 16) == 0);
    return failures;
}

static bool av_corrupt_manifest_blob(const char *vault, size_t row)
{
    char p[512], mbuf[4096] = {0};
    snprintf(p, sizeof(p), "%s/manifests/snowplow-kit.json", vault);
    FILE *mf = fopen(p, "rb");
    size_t mn = mf ? fread(mbuf, 1, sizeof(mbuf) - 1, mf) : 0;
    if (mf) fclose(mf);
    struct json_value mdoc;
    json_init(&mdoc);
    bool ok = mn > 0 && json_read(&mdoc, mbuf, mn);
    const struct json_value *files = ok ? json_get(&mdoc, "files") : NULL;
    const char *sha = json_get_str(json_get(json_at(files, row), "sha3"));
    bool flipped = false;
    if (sha && strlen(sha) == 64) {
        snprintf(p, sizeof(p), "%s/blobs/%c%c/%s", vault, sha[0], sha[1], sha);
        FILE *bf = fopen(p, "r+b");
        if (bf) {
            int ch = fgetc(bf);
            if (ch != EOF) {
                rewind(bf);
                flipped = fputc(ch ^ 0xff, bf) != EOF;
            }
            fclose(bf);
        }
    }
    json_free(&mdoc);
    return flipped;
}

static int av_test_adversarial(const char *src, const char *vault)
{
    int failures = 0;
    struct json_value in, doc;

    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "collection", "../escape");
    (void)json_push_kv_str(&in, "source", src);
    (void)json_push_kv_str(&in, "vault", vault);
    bool ok = asset_vault_exec("ops.storage.assets.ingest", &in, &doc);
    SHK_CHECK("assets.ingest rejects path-traversal collection",
              ok && !json_get_bool(json_get(&doc, "ok")));
    json_free(&in); json_free(&doc);

    SHK_CHECK("flip 1 byte inside stored blob", av_corrupt_manifest_blob(vault, 0));
    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "vault", vault);
    (void)json_push_kv_bool(&in, "deep", true);
    ok = asset_vault_exec("ops.storage.assets.verify", &in, &doc);
    const char *err_code =
        json_get_str(json_get(json_get(&doc, "error"), "code"));
    SHK_CHECK("assets.verify catches 1-bit blob corruption",
              ok && !json_get_bool(json_get(&doc, "ok")) &&
              err_code && strcmp(err_code, "ASSET_VAULT_CORRUPT") == 0);
    json_free(&in); json_free(&doc);

    char missing_vault[512];
    snprintf(missing_vault, sizeof(missing_vault), "%s-does-not-exist", vault);
    json_init(&in); json_set_object(&in); json_init(&doc);
    (void)json_push_kv_str(&in, "vault", missing_vault);
    ok = asset_vault_exec("ops.storage.assets.verify", &in, &doc);
    err_code = json_get_str(json_get(json_get(&doc, "error"), "code"));
    SHK_CHECK("assets.verify fails closed on missing vault",
              ok && !json_get_bool(json_get(&doc, "ok")) &&
              err_code && strcmp(err_code, "ASSET_VAULT_SCAN_FAILED") == 0);
    json_free(&in); json_free(&doc);
    return failures;
}

static int shk_case_ops_storage_assets(void)
{
    char dir[256], src[320], sub[384], vault[320], out[320], p[512];
    int failures = 0;
    test_make_tmpdir(dir, sizeof(dir), "storage_housekeeping", "assets");
    snprintf(src, sizeof(src), "%s/src", dir);
    snprintf(sub, sizeof(sub), "%s/src/models", dir);
    snprintf(vault, sizeof(vault), "%s/vault", dir);
    snprintf(out, sizeof(out), "%s/restored", dir);

    bool ready = platform_directory_create(src, 0700) == 0 &&
                 platform_directory_create(sub, 0700) == 0;
    snprintf(p, sizeof(p), "%s/truck.glb", sub);
    ready = ready && asset_vault_write_file(p, "glTF\x02\x00\x00\x00SNOWPLOW", 16);
    snprintf(p, sizeof(p), "%s/truck copy.glb", sub);
    ready = ready && asset_vault_write_file(p, "glTF\x02\x00\x00\x00SNOWPLOW", 16);
    snprintf(p, sizeof(p), "%s/readme.txt", src);
    ready = ready && asset_vault_write_file(p, "z23-assets-v1\n", 14);
    SHK_CHECK("set up asset vault fixture", ready);
    if (ready) {
        failures += av_test_ingest_and_verify(src, vault);
        failures += av_test_peer_redundancy(vault);
        failures += av_test_materialize(vault, out);
        failures += av_test_adversarial(src, vault);
    }
    SHK_CHECK("remove asset vault fixture", test_rm_rf_recursive(dir) == 0);
    return failures;
}

#include "test_asset_swarm_cases.h"
/* ops.storage.assets.health and the Command Center vault card. */
#include "test_asset_health_cases.h"
/* The upgraded card: holder table, swarm line, remedies, full-card capacity. */
#include "test_asset_card_cases.h"
/* ops.storage.assets.health --probe_peers=true against live loopback holders. */
#include "test_asset_probe_cases.h"

int test_storage_housekeeping(void)
{
    printf("\n=== storage_housekeeping tests ===\n");
    int failures = 0;

    shk_small_bounds();
    const struct storage_pacing *pacing = storage_pacing();
    SHK_CHECK("1 MiB test bounds are published",
              pacing->log_rotate_bytes == 1LL << 20 &&
              pacing->wal_truncate_bytes == 1LL << 20 &&
              pacing->compact_floor_bytes == 1LL << 20);

    failures += shk_case_start_stop_round_trip();
    failures += shk_case_start_refuses_bad_datadirs();
    failures += shk_case_service_registration();
    failures += shk_case_sweep_performs_each_bound(pacing);
    failures += shk_case_sweep_under_bound_noop(pacing);
    failures += shk_case_rendezvous_log(pacing);
    failures += shk_case_stop_with_tick_due(pacing);
    failures += shk_case_boot_start_not_blocked_by_held_lock();
    failures += shk_case_stop_ends_sweep_blocked_on_token();
    failures += shk_case_stop_after_token_won();
    failures += shk_case_ops_storage_summary();
    failures += shk_case_ops_storage_assets();
    failures += shk_case_asset_swarm();
    failures += shk_case_asset_service();
    failures += shk_case_asset_health();
    failures += shk_case_asset_card();
    failures += shk_case_asset_probe();

    supervisor_stop();
    shk_restore_pacing();
    if (failures == 0)
        printf("=== storage_housekeeping tests: ALL PASS ===\n");
    else
        printf("=== storage_housekeeping tests: %d FAILURES ===\n",
               failures);
    return failures + ZCL_TEST_SETUP_FAILURES();
}
