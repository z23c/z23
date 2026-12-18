/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Debug bundle — one-shot diagnostic capture for postmortems.
 *
 * One call (or one supervisor stall) writes ONE JSON document to
 * <datadir>/debug-bundle-<utc>.json containing:
 *
 *   - format / captured_at / captured_at_utc / trigger metadata;
 *   - build: the binary identity block (version, subversion,
 *     source_id_sha256, build_commit) shared with the other agent
 *     surfaces (node_binary_identity_json.c);
 *   - supervisor_stalls: every liveness child with stall_fires > 0 or a
 *     non-NONE stall_reason (name, reason, fires, tick age, progress);
 *   - subsystems: EVERY registered g_dumpers[] entry's state, keyed by
 *     subsystem name (the same bodies `dumpstate <name>` returns).
 *
 * Two entry points share debug_bundle_write():
 *
 *   1. The `debugbundle` RPC (ops.debug.bundle native command) — trigger
 *      "manual".
 *   2. The supervisor-stall auto-capture — debug_bundle_on_stall is
 *      registered as the process-wide supervisor stall observer at boot
 *      (diagnostics_controller_set_state). It runs on the DETECTING
 *      thread (for sweep stalls: the supervisor thread that drives every
 *      child's on_tick), so it never writes the bundle inline: it
 *      rate-limits (one capture per DEBUG_BUNDLE_AUTO_MIN_INTERVAL_SECS,
 *      one in flight at a time) and hands off to one owned worker
 *      thread. Shutdown disables new captures and joins that worker before
 *      any dumper dependency is released. Every failure on that path is
 *      logged and swallowed —
 *      auto-capture can never crash, wedge, or spam the supervisor.
 *
 * Lives here (not diagnostics_registry.c) so that file stays a routing
 * table — same precedent as diagnostics_registry_bundle.c and
 * diagnostics_health_rollup.c, whose "unhealthy" rollup already walks
 * every dumper with a NULL key on RPC threads; this walk has the same
 * reentrancy profile (dumpers are required to be reentrant-safe, see
 * AGENTS.md "Adding state introspection"). No log scraping, no DB writes;
 * state dumpers only. */

#include "controllers/diagnostics_internal.h"

#include "controllers/node_binary_identity_json.h"
#include "controllers/strong_params.h"
#include "json/json.h"
#include "platform/directory_compat.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DBB_SUBSYS "debug_bundle"

/* Auto-capture rate limit (monotonic clock): at most one supervisor-stall
 * bundle per interval, so a flapping child cannot fill the datadir.
 * Manual ops.debug.bundle calls are never rate-limited. */
#define DEBUG_BUNDLE_AUTO_MIN_INTERVAL_SECS 300

/* Bounded shutdown drain (see debug_bundle_shutdown in
 * controllers/diagnostics_internal.h). A capture is only cancellable at a
 * dumper boundary, so one dumper that blocks makes the drain unbounded; this
 * budget converts "wait forever, then get force-killed before durability"
 * into "report truthfully, retain ownership, and let shutdown reach its
 * coins flush and WAL checkpoint". Comfortably above the ~25 s a full
 * 160-dumper walk costs on a loaded node, far below the stage deadline. */
#define DEBUG_BUNDLE_DRAIN_BUDGET_MS 20000

/* Owned auto-capture worker.  A previous detached one-shot helper could still
 * be walking dumpers after connman/node.db teardown; the debug path then
 * crashed the process it was meant to diagnose.  One persistent joinable
 * worker gives shutdown an exact ownership boundary. */
// supervisor-ok:owned-diagnostics-worker — event-driven and idle between
// captures; shutdown joins it before releasing every dependency it reads.
static pthread_mutex_t g_bundle_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_bundle_cond = PTHREAD_COND_INITIALIZER;
static pthread_t       g_auto_thread;
static bool            g_auto_started = false;
static bool            g_auto_stop = false;
static bool            g_auto_pending = false;
static bool            g_auto_running = false;
/* Published by the worker under g_bundle_lock immediately before it returns,
 * so the drain can wait for its exit with a DEADLINE (pthread_join has none)
 * and only join a thread that has already finished. */
static bool            g_auto_exited = false;
/* Every bundle walk, including synchronous RPC captures, holds one lease.
 * Shutdown revokes new leases and waits for this count to reach zero before
 * any dumper dependency may be released. */
static size_t           g_active_captures = 0;
static _Atomic bool    g_auto_accepting = false;
static _Atomic bool    g_auto_shutdown = false;
static _Atomic int     g_drain_budget_ms = DEBUG_BUNDLE_DRAIN_BUDGET_MS;
static int64_t         g_last_auto_us = 0;
static char            g_pending_child[SUPERVISOR_NAME_MAX];
static int             g_pending_reason;

/* ── Bundle document sections ──────────────────────────────────────── */

static void debug_bundle_push_supervisor_stalls(struct json_value *root)
{
    struct supervisor_snapshot snap[SUPERVISOR_CAP];
    int n = supervisor_snapshot_all(snap, SUPERVISOR_CAP);

    struct json_value summary;
    json_init(&summary);
    json_set_object(&summary);
    json_push_kv_int(&summary, "child_count", n);

    struct json_value children;
    json_init(&children);
    json_set_array(&children);
    int fired = 0;
    for (int i = 0; i < n; i++) {
        if (snap[i].stall_fires == 0 &&
            snap[i].stall_reason == SUPERVISOR_STALL_NONE)
            continue;   /* quiet child: no stall history, not stalled now */
        fired++;
        struct json_value child;
        json_init(&child);
        json_set_object(&child);
        json_push_kv_str(&child, "name", snap[i].name);
        json_push_kv_str(&child, "stall_reason",
                         supervisor_stall_reason_name(
                             (enum supervisor_stall_reason)
                             snap[i].stall_reason));
        json_push_kv_int(&child, "stall_fires", (int64_t)snap[i].stall_fires);
        json_push_kv_int(&child, "last_tick_age_us",
                         snap[i].last_tick_age_us);
        json_push_kv_int(&child, "progress_marker", snap[i].progress_marker);
        json_push_back(&children, &child);
        json_free(&child);
    }
    json_push_kv_int(&summary, "stalled_or_fired_count", fired);
    json_push_kv(&summary, "children", &children);
    json_free(&children);
    json_push_kv(root, "supervisor_stalls", &summary);
    json_free(&summary);
}

static void debug_bundle_push_subsystems(struct json_value *root,
                                         struct debug_bundle_result *res)
{
    struct json_value subs;
    json_init(&subs);
    json_set_object(&subs);

    size_t total = diagnostics_dumper_count();
    for (size_t i = 0; i < total; i++) {
        if (atomic_load_explicit(&g_auto_shutdown, memory_order_acquire)) {
            json_push_kv_bool(root, "capture_incomplete_shutdown", true);
            LOG_INFO(DBB_SUBSYS,
                     "bundle capture truncated at dumper %zu/%zu because "
                     "shutdown owns the remaining dependencies",
                     i, total);
            break;
        }
        const struct diagnostics_dump_entry *e = diagnostics_dumper_at(i);
        if (!e || !e->name || !e->fn)
            continue;

        struct json_value scratch;
        json_init(&scratch);
        json_set_object(&scratch);
        if (e->fn(&scratch, NULL)) {
            json_push_kv(&subs, e->name, &scratch);
            res->subsystems_captured++;
        } else {
            /* A failing dump is diagnostic signal, not a bundle failure:
             * degrade that one entry to an error marker and continue. */
            json_free(&scratch);
            json_init(&scratch);
            json_set_object(&scratch);
            json_push_kv_str(&scratch, "error",
                             "dump function returned false");
            json_push_kv(&subs, e->name, &scratch);
            res->subsystems_failed++;
        }
        json_free(&scratch);
    }

    json_push_kv(root, "subsystems", &subs);
    json_free(&subs);
}

/* Document header: format version, the wall-clock capture time (raw and
 * ISO-8601 UTC) and the trigger identification, with the stall child and
 * reason pair only when the supervisor observer triggered the capture. */
static void debug_bundle_push_capture_metadata(struct json_value *root,
                                               int64_t wall,
                                               const char *utc_iso,
                                               const char *trigger,
                                               const char *trigger_child,
                                               int trigger_reason)
{
    json_push_kv_str(root, "format", "zcl.debug_bundle.v1");
    json_push_kv_int(root, "captured_at", wall);
    json_push_kv_str(root, "captured_at_utc", utc_iso);
    json_push_kv_str(root, "trigger",
                     trigger && trigger[0] ? trigger : "manual");
    if (trigger_child && trigger_child[0]) {
        json_push_kv_str(root, "trigger_child", trigger_child);
        json_push_kv_str(root, "trigger_stall_reason",
                         supervisor_stall_reason_name(
                             (enum supervisor_stall_reason)trigger_reason));
    }
}

/* ── The writer (shared by manual RPC + stall auto-capture) ────────── */

static bool debug_bundle_capture_enter(void)
{
    pthread_mutex_lock(&g_bundle_lock);
    if (atomic_load_explicit(&g_auto_shutdown, memory_order_acquire)) {
        pthread_mutex_unlock(&g_bundle_lock);
        return false;
    }
    g_active_captures++;
    pthread_mutex_unlock(&g_bundle_lock);
    return true;
}

static void debug_bundle_capture_leave(void)
{
    pthread_mutex_lock(&g_bundle_lock);
    if (g_active_captures > 0)
        g_active_captures--;
    pthread_cond_broadcast(&g_bundle_cond);
    pthread_mutex_unlock(&g_bundle_lock);
}

void debug_bundle_set_drain_budget_ms_for_test(int ms)
{
    atomic_store_explicit(&g_drain_budget_ms,
                          ms > 0 ? ms : DEBUG_BUNDLE_DRAIN_BUDGET_MS,
                          memory_order_release);
}

bool debug_bundle_capture_lease_acquire_for_test(void)
{
    return debug_bundle_capture_enter();
}

void debug_bundle_capture_lease_release_for_test(void)
{
    debug_bundle_capture_leave();
}

/* A bundle needs a non-empty datadir to land in; anything else fails the
 * write before any capture work starts. */
static bool debug_bundle_datadir_valid(const char *datadir)
{
    return datadir && datadir[0];
}

/* Both UTC timestamp strings for one wall-clock reading: the ISO-8601 value
 * embedded in the document and the filename-safe variant used to name
 * debug-bundle-<utc>.json. One combined success check — the caller logs
 * the single "UTC timestamp formatting failed" failure. */
static bool debug_bundle_format_utc_timestamps(int64_t wall,
                                               char *utc_iso,
                                               size_t utc_iso_size,
                                               char *utc_name,
                                               size_t utc_name_size)
{
    time_t wall_t = (time_t)wall;
    struct tm tm_utc;
#ifdef _WIN32
    bool split_ok = gmtime_s(&tm_utc, &wall_t) == 0;
#else
    bool split_ok = gmtime_r(&wall_t, &tm_utc) != NULL;
#endif
    return split_ok &&
           strftime(utc_iso, utc_iso_size,
                    "%Y-%m-%dT%H:%M:%SZ", &tm_utc) > 0 &&
           strftime(utc_name, utc_name_size,
                    "%Y%m%dT%H%M%SZ", &tm_utc) > 0;
}

/* Result of the exclusive-name scan in debug_bundle_create_exclusive();
 * the caller maps each failure mode to its own log line. */
enum debug_bundle_create_status {
    DEBUG_BUNDLE_CREATE_OK = 0,
    DEBUG_BUNDLE_CREATE_PATH_ABSENT,
    DEBUG_BUNDLE_CREATE_NO_FREE_NAME,
};

/* Create <datadir>/debug-bundle-<utc>.json (O_EXCL; -N suffix on
 * collision, same convention as self_backtrace's backtrace-<ts>.log). */
static int debug_bundle_create_exclusive(const char *datadir,
                                         const char *utc_name,
                                         struct debug_bundle_result *res,
                                         struct platform_private_file *file)
{
    for (int k = 0; k < 1000; k++) {
        if (k == 0)
            snprintf(res->path, sizeof(res->path),
                     "%s/debug-bundle-%s.json", datadir, utc_name);
        else
            snprintf(res->path, sizeof(res->path),
                     "%s/debug-bundle-%s-%d.json", datadir, utc_name, k);
        if (platform_private_file_create(res->path, file))
            return DEBUG_BUNDLE_CREATE_OK;
        /* A false absent result includes both an existing collision and an
         * inaccessible path. Continue choosing a fresh exclusive name; if
         * the parent is inaccessible every candidate fails closed. */
        if (platform_private_path_absent(res->path))
            return DEBUG_BUNDLE_CREATE_PATH_ABSENT;
    }
    return DEBUG_BUNDLE_CREATE_NO_FREE_NAME;
}

/* Bundles kept in the datadir. Older debug-bundle-*.json files are deleted
 * after each successful write so repeated stalls cannot fill the disk. */
#define DEBUG_BUNDLE_KEEP 3

static bool debug_bundle_name_is_bundle(const char *name)
{
    static const char prefix[] = "debug-bundle-";
    static const char suffix[] = ".json";
    size_t n = strlen(name);
    return n > sizeof(prefix) - 1 + sizeof(suffix) - 1 &&
           strncmp(name, prefix, sizeof(prefix) - 1) == 0 &&
           strcmp(name + n - (sizeof(suffix) - 1), suffix) == 0;
}

/* Split "debug-bundle-<utc>[-<n>].json" into the stem length (through the
 * timestamp) and the numeric collision suffix (0 when absent). */
static bool debug_bundle_name_split(const char *name, size_t *stem_out,
                                     unsigned long *seq)
{
    size_t total = strlen(name) - 5;   /* without ".json" */
    size_t stem = sizeof("debug-bundle-") - 1;
    while (stem < total && name[stem] != '-')
        stem++;
    *stem_out = stem;
    *seq = 0;
    if (stem == total) return true;
    /* Parse only the sequence, excluding the already checked extension. */
    size_t len = total - stem - 1;
    char digits[32];
    if (len == 0 || len >= sizeof(digits)) return false;
    memcpy(digits, name + stem + 1, len);
    digits[len] = '\0';
    if (digits[0] < '0' || digits[0] > '9') return false;
    char *end = NULL;
    errno = 0;
    unsigned long parsed = strtoul(digits, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') return false;
    *seq = parsed;
    return true;
}

/* Order by timestamp, then by the collision suffix compared numerically, so
 * "<utc>" < "<utc>-2" < "<utc>-10". */
static int debug_bundle_name_cmp(const void *a, const void *b)
{
    const char *x = *(const char *const *)a;
    const char *y = *(const char *const *)b;
    unsigned long sx, sy;
    size_t lx, ly;
    (void)debug_bundle_name_split(x, &lx, &sx);
    (void)debug_bundle_name_split(y, &ly, &sy);
    int c = strncmp(x, y, lx < ly ? lx : ly);
    if (c != 0) return c;
    if (lx != ly) return lx < ly ? -1 : 1;
    return sx < sy ? -1 : (sx > sy ? 1 : 0);
}

void debug_bundle_prune(const char *datadir, size_t keep)
{
    debug_bundle_prune_keeping(datadir, keep, NULL);
}

static const char *debug_bundle_basename(const char *path)
{
    const char *slash = path ? strrchr(path, '/') : NULL;
    return slash ? slash + 1 : path;
}

/* Delete the oldest `count` sorted names, never the one named `protect`. */
static void debug_bundle_unlink_oldest(const char *datadir,
                                       const char *const *names, size_t n,
                                       size_t count, const char *protect)
{
    for (size_t i = 0; i < n && count > 0; i++) {
        if (protect && strcmp(names[i], protect) == 0)
            continue;
        count--;
        char path[1100];
        int len = snprintf(path, sizeof(path), "%s/%s", datadir, names[i]);
        if (len > 0 && (size_t)len < sizeof(path) &&
            !platform_private_file_unlink_missing_ok(path))
            LOG_WARN(DBB_SUBSYS, "could not remove old bundle %s", names[i]);
    }
}

void debug_bundle_prune_keeping(const char *datadir, size_t keep,
                                const char *protect_path)
{
    /* Wall-clock steps make name order disagree with write order, so the
     * bundle just written is excluded by name, never ranked for deletion. */
    const char *protect = debug_bundle_basename(protect_path);
    struct platform_directory_list list;
    if (!platform_directory_list_regular_sorted(datadir, &list))
        return;
    const char **names = list.count
        ? zcl_malloc(list.count * sizeof(*names), "debug_bundle_prune") : NULL;
    size_t n = 0;
    for (size_t i = 0; names && i < list.count; i++) {
        size_t stem;
        unsigned long seq;
        if (debug_bundle_name_is_bundle(list.entries[i].name) &&
            debug_bundle_name_split(list.entries[i].name, &stem, &seq))
            names[n++] = list.entries[i].name;
    }
    if (n > 1)
        qsort(names, n, sizeof(*names), debug_bundle_name_cmp);
    debug_bundle_unlink_oldest(datadir, names, n, n > keep ? n - keep : 0,
                               protect);
    free(names);
    platform_directory_list_free(&list);
}

static bool debug_bundle_write_leased(const char *trigger,
                                      const char *trigger_child,
                                      int trigger_reason,
                                      struct debug_bundle_result *res)
{
    if (!res)
        LOG_FAIL(DBB_SUBSYS, "result out-param is NULL");
    memset(res, 0, sizeof(*res));

    const char *datadir = diag_datadir();
    if (!debug_bundle_datadir_valid(datadir))
        LOG_FAIL(DBB_SUBSYS, "cannot write debug bundle: datadir not set");

    int64_t wall = (int64_t)platform_time_wall_time_t();
    char utc_iso[24] = {0};
    char utc_name[24] = {0};
    if (!debug_bundle_format_utc_timestamps(wall, utc_iso, sizeof(utc_iso),
                                            utc_name, sizeof(utc_name)))
        LOG_FAIL(DBB_SUBSYS, "UTC timestamp formatting failed");

    struct json_value root;
    json_init(&root);
    json_set_object(&root);
    debug_bundle_push_capture_metadata(&root, wall, utc_iso, trigger,
                                       trigger_child, trigger_reason);
    node_binary_identity_push_json(&root, "build", true);
    debug_bundle_push_supervisor_stalls(&root);
    debug_bundle_push_subsystems(&root, res);
    json_push_kv_int(&root, "subsystems_captured",
                     res->subsystems_captured);
    json_push_kv_int(&root, "subsystems_failed", res->subsystems_failed);

    /* Serialize (sizing probe, then exact buffer). */
    size_t need = json_write(&root, NULL, 0);
    char *buf = zcl_malloc(need + 1, "debug_bundle_json");
    if (!buf) {
        json_free(&root);
        LOG_FAIL(DBB_SUBSYS, "allocating %zu bytes for bundle JSON failed",
                 need + 1);
    }
    size_t wrote = json_write(&root, buf, need + 1);
    json_free(&root);
    if (wrote >= need + 1) {   /* truncated — unreachable with exact sizing */
        free(buf);
        LOG_FAIL(DBB_SUBSYS, "bundle JSON truncated (%zu >= %zu)",
                 wrote, need + 1);
    }

    struct platform_private_file file;
    platform_private_file_init(&file);
    int created = debug_bundle_create_exclusive(datadir, utc_name,
                                                res, &file);
    if (created == DEBUG_BUNDLE_CREATE_PATH_ABSENT) {
        free(buf);
        LOG_FAIL(DBB_SUBSYS, "creating private bundle %s failed",
                 res->path);
    }
    if (created != DEBUG_BUNDLE_CREATE_OK) {
        free(buf);
        LOG_FAIL(DBB_SUBSYS, "no free debug-bundle filename under %s",
                 datadir);
    }

    bool io_ok = platform_private_file_write_at(&file, buf, wrote, 0) &&
                 platform_private_file_flush(&file);
    free(buf);
    if (!io_ok) {
        /* Retire by the still-open identity so a path replacement cannot
         * trick cleanup into deleting an attacker's file. */
        (void)platform_private_file_retire(&file, res->path);
        platform_private_file_close(&file);
        res->path[0] = '\0';
        LOG_FAIL(DBB_SUBSYS, "writing durable private bundle file failed");
    }
    platform_private_file_close(&file);

    /* Match file durability with a parent-directory recovery barrier where
     * the host supports one. The Windows seam revalidates a non-reparse
     * parent because Windows exposes no directory fsync operation. */
    if (!platform_private_parent_flush(datadir)) {
        /* The fully flushed file is intentionally retained. Once its handle
         * is closed, deleting by pathname could race a replacement and
         * remove an object we did not create. */
        res->path[0] = '\0';
        LOG_FAIL(DBB_SUBSYS, "debug bundle parent durability check failed");
    }

    debug_bundle_prune_keeping(datadir, DEBUG_BUNDLE_KEEP, res->path);
    res->bytes = (int64_t)wrote;
    return true;
}

bool debug_bundle_write(const char *trigger, const char *trigger_child,
                        int trigger_reason,
                        struct debug_bundle_result *res)
{
    if (!debug_bundle_capture_enter()) {
        if (res)
            memset(res, 0, sizeof(*res));
        LOG_WARN(DBB_SUBSYS,
                 "bundle capture refused: diagnostics are shutting down");
        return false;
    }
    bool ok = debug_bundle_write_leased(trigger, trigger_child,
                                        trigger_reason, res);
    debug_bundle_capture_leave();
    return ok;
}

/* ── RPC: debugbundle ────────────────────────────────────────────────
 *
 * Backs the `ops.debug.bundle` native command: capture everything the node
 * knows about its own state into one JSON file and return the path. The
 * typed answer to "collect complete node state for a postmortem". */
bool diag_rpc_debugbundle(const struct json_value *params, bool help,
                          struct json_value *result)
{
    (void)params;
    RPC_HELP(help, result,
        "debugbundle\n"
        "\nWrite a one-shot debug bundle (every registered state dumper, the\n"
        "build identity, and the supervisor stall summary) as ONE JSON\n"
        "document to <datadir>/debug-bundle-<utc>.json. Also written\n"
        "automatically (rate-limited) when the supervisor detects a stall.\n"
        "\nResult: { path, bytes, subsystems_captured, subsystems_failed, "
        "trigger }.");

    struct debug_bundle_result res;
    if (!debug_bundle_write("manual", NULL, SUPERVISOR_STALL_NONE, &res)) {
        json_set_object(result);
        json_push_kv_str(result, "error",
                         "The node could not save the diagnostic report. "
                         "Check node.log in the node's data directory for "
                         "details before trying again.");
        return false;
    }
    json_set_object(result);
    json_push_kv_str(result, "path", res.path);
    json_push_kv_int(result, "bytes", res.bytes);
    json_push_kv_int(result, "subsystems_captured",
                     (int64_t)res.subsystems_captured);
    json_push_kv_int(result, "subsystems_failed",
                     (int64_t)res.subsystems_failed);
    json_push_kv_str(result, "trigger", "manual");
    return true;
}

/* ── Supervisor-stall auto-capture ─────────────────────────────────── */

static void *debug_bundle_auto_thread(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&g_bundle_lock);
    while (!g_auto_stop) {
        while (!g_auto_pending && !g_auto_stop)
            pthread_cond_wait(&g_bundle_cond, &g_bundle_lock);
        if (g_auto_stop)
            break;

        char child[SUPERVISOR_NAME_MAX];
        memcpy(child, g_pending_child, sizeof(child));
        int reason = g_pending_reason;
        g_auto_pending = false;
        g_auto_running = true;
        pthread_mutex_unlock(&g_bundle_lock);

        struct debug_bundle_result res;
        if (debug_bundle_write("supervisor_stall", child, reason, &res)) {
            LOG_INFO(DBB_SUBSYS,
                     "stall auto-capture wrote %s (child=%s reason=%s "
                     "bytes=%lld failed_dumpers=%d)",
                     res.path, child,
                     supervisor_stall_reason_name(
                         (enum supervisor_stall_reason)reason),
                     (long long)res.bytes, res.subsystems_failed);
        }
        /* The failure path already logged with context inside
         * debug_bundle_write — swallowed here: best-effort by contract. */
        pthread_mutex_lock(&g_bundle_lock);
        g_auto_running = false;
        pthread_cond_broadcast(&g_bundle_cond);
    }
    g_auto_running = false;
    /* Publish the exit BEFORE returning: debug_bundle_shutdown waits on this
     * with a deadline instead of blocking in pthread_join, which has none. */
    g_auto_exited = true;
    pthread_cond_broadcast(&g_bundle_cond);
    pthread_mutex_unlock(&g_bundle_lock);
    return NULL;
}

void debug_bundle_on_stall(const char *child_name,
                           enum supervisor_stall_reason reason)
{
    /* Runs on the detecting thread.  Queueing is bounded O(1): one pending or
     * running capture globally, serviced by the owned worker. */
    if (!atomic_load_explicit(&g_auto_accepting, memory_order_acquire))
        return;

    pthread_mutex_lock(&g_bundle_lock);
    if (g_auto_stop || g_auto_pending || g_auto_running) {
        pthread_mutex_unlock(&g_bundle_lock);
        return;
    }

    int64_t now = platform_time_monotonic_us();
    int64_t last = g_last_auto_us;
    if (last != 0 &&
        now - last <
            (int64_t)DEBUG_BUNDLE_AUTO_MIN_INTERVAL_SECS * 1000000) {
        pthread_mutex_unlock(&g_bundle_lock);
        return;   /* rate-limited */
    }

    const char *datadir = diag_datadir();
    if (!datadir || !datadir[0]) {
        pthread_mutex_unlock(&g_bundle_lock);
        LOG_WARN(DBB_SUBSYS,
                 "stall auto-capture skipped: datadir not set (child=%s)",
                 child_name ? child_name : "?");
        return;
    }

    snprintf(g_pending_child, sizeof(g_pending_child), "%s",
             child_name ? child_name : "");
    g_pending_reason = (int)reason;
    g_auto_pending = true;
    g_last_auto_us = now;
    pthread_cond_signal(&g_bundle_cond);
    pthread_mutex_unlock(&g_bundle_lock);
}

void debug_bundle_register_stall_observer(void)
{
    pthread_mutex_lock(&g_bundle_lock);
    if (!g_auto_started) {
        g_auto_stop = false;
        g_auto_pending = false;
        g_auto_running = false;
        g_auto_exited = false;
        atomic_store_explicit(&g_auto_shutdown, false, memory_order_release);
        /* Persistent diagnostics worker is owned and joined by
         * debug_bundle_shutdown before any dumper dependency is freed. */
        /* raw-pthread-ok: locally owned worker with mandatory shutdown join */
        int rc = pthread_create(&g_auto_thread, NULL,
                                debug_bundle_auto_thread, NULL);
        if (rc != 0) {
            pthread_mutex_unlock(&g_bundle_lock);
            LOG_WARN(DBB_SUBSYS,
                     "stall auto-capture worker start failed: %s; automatic "
                     "bundles disabled", strerror(rc));
            supervisor_set_stall_observer(NULL);
            return;
        }
        g_auto_started = true;
    }
    atomic_store_explicit(&g_auto_accepting, true, memory_order_release);
    pthread_mutex_unlock(&g_bundle_lock);
    supervisor_set_stall_observer(debug_bundle_on_stall);
}

/* Caller holds g_bundle_lock. Wait until the worker has published its exit
 * (when `need_worker_exit`) and every capture lease is dropped, or until
 * `budget_ms` elapses. Returns whether the drain completed. */
static bool debug_bundle_drain_wait_locked(bool need_worker_exit,
                                           int budget_ms)
{
    struct timespec deadline;
    platform_time_realtime_timespec(&deadline);
    deadline.tv_sec  += budget_ms / 1000;
    deadline.tv_nsec += (long)(budget_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    while ((need_worker_exit && !g_auto_exited) || g_active_captures > 0) {
        if (pthread_cond_timedwait(&g_bundle_cond, &g_bundle_lock,
                                   &deadline) == ETIMEDOUT)
            break;
    }
    return !((need_worker_exit && !g_auto_exited) || g_active_captures > 0);
}

const char *debug_bundle_drain_verdict_name(
    enum debug_bundle_drain_verdict verdict)
{
    switch (verdict) {
    case DEBUG_BUNDLE_DRAIN_CLEAN:
        return "clean";
    case DEBUG_BUNDLE_DRAIN_CAPTURES_LIVE:
        return "captures-live";
    case DEBUG_BUNDLE_DRAIN_WORKER_LIVE:
        return "worker-live";
    }
    return "unknown";
}

bool debug_bundle_shutdown_report(struct debug_bundle_drain_report *out)
{
    /* Revoke every capture entrypoint first: after this point neither the
     * observer nor a late RPC can begin walking dumpers, and a capture that
     * is mid-walk truncates at its next dumper boundary.  Then cancel pending
     * automatic work and wait — WITH A DEADLINE — for the sole worker to exit
     * and for any capture that already held a lease to drop it. */
    supervisor_set_stall_observer(NULL);
    atomic_store_explicit(&g_auto_accepting, false, memory_order_release);
    atomic_store_explicit(&g_auto_shutdown, true, memory_order_release);

    int budget_ms = atomic_load_explicit(&g_drain_budget_ms,
                                         memory_order_acquire);

    pthread_mutex_lock(&g_bundle_lock);
    bool started = g_auto_started;
    if (started) {
        g_auto_stop = true;
        g_auto_pending = false;
        pthread_cond_broadcast(&g_bundle_cond);
    }
    bool drained = debug_bundle_drain_wait_locked(started, budget_ms);
    bool worker_exited = g_auto_exited;
    size_t in_flight = g_active_captures;
    pthread_mutex_unlock(&g_bundle_lock);

    struct debug_bundle_drain_report rep = {
        .drained = drained,
        .verdict = DEBUG_BUNDLE_DRAIN_CLEAN,
        .worker_exited = worker_exited,
        .captures_abandoned = 0,
        .budget_ms = budget_ms,
    };
    if (!drained) {
        /* WHAT was abandoned and WHY: live leases first (a capture stuck
         * inside a dumper past the budget), otherwise the worker itself.
         * Never detached, never freed either way: the caller keeps
         * ownership of every dumper dependency. Loud and truthful — and
         * bounded, so shutdown still reaches its durability stages instead
         * of being force-killed before them. */
        rep.captures_abandoned = in_flight;
        rep.verdict = in_flight > 0 ? DEBUG_BUNDLE_DRAIN_CAPTURES_LIVE
                                    : DEBUG_BUNDLE_DRAIN_WORKER_LIVE;
        LOG_ERROR(DBB_SUBSYS,
                  "drain %s after %dms budget "
                  "(worker_exited=%d captures_abandoned=%zu); dumper "
                  "dependencies retained, not released",
                  debug_bundle_drain_verdict_name(rep.verdict),
                  budget_ms, worker_exited ? 1 : 0, in_flight);
        if (out)
            *out = rep;
        return false;
    }

    if (started) {
        /* The worker already published its exit above, so this join is a
         * formality that cannot block. */
        int rc = pthread_join(g_auto_thread, NULL);
        if (rc != 0) {
            LOG_ERROR(DBB_SUBSYS,
                      "auto-capture worker join failed: %s; refusing to "
                      "release dumper dependencies", strerror(rc));
            rep.drained = false;
            rep.verdict = DEBUG_BUNDLE_DRAIN_WORKER_LIVE;
            if (out)
                *out = rep;
            return false;
        }
    }

    pthread_mutex_lock(&g_bundle_lock);
    g_auto_started = false;
    g_auto_running = false;
    g_auto_pending = false;
    g_auto_exited = false;
    pthread_mutex_unlock(&g_bundle_lock);
    LOG_INFO(DBB_SUBSYS,
             "drain clean after %dms budget (worker_exited=%d); dumper "
             "dependencies may be released",
             budget_ms, worker_exited ? 1 : 0);
    if (out)
        *out = rep;
    return true;
}

bool debug_bundle_shutdown(void)
{
    return debug_bundle_shutdown_report(NULL);
}
