/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for the debug bundle (engine/controllers/src/
 * diagnostics_debug_bundle.c): the one-shot diagnostic capture behind the
 * `debugbundle` RPC / ops.debug.bundle native command and the
 * supervisor-stall auto-capture.
 *
 * (a) debugbundle RPC end-to-end: returned path exists, is `bytes` long,
 *     parses as JSON, carries the top-level contract.
 * (b) supervisor-stall trigger metadata lands in the document.
 * (c) no datadir: debug_bundle_write fails cleanly.
 * (d)-(f) bounded, typed shutdown drain and the clean-marker gate.
 * (g)-(h) offline-worker-drain deadline.
 *
 * The auto-capture writer is an owned persistent worker; only its
 * deterministic lifecycle (start, stop/join, revocation, restart) is tested.
 * Dumpers run under the test_health_rollup fixture (unbooted process). */

#include "test/test_core.h"
#include "config/boot_internal.h"
#include "controllers/diagnostics_controller.h"
#include "controllers/diagnostics_internal.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "rpc/server.h"
#include "util/safe_alloc.h"
#include "util/shutdown_stagewatch.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DBB_CHECK(name, expr) do { \
    printf("debug_bundle: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

/* Read a whole file into a fresh NUL-terminated buffer (zcl_malloc'd;
 * caller frees). NULL on any failure. */
static char *dbb_read_file(const char *path, long *size_out)
{
    if (size_out) *size_out = 0;
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    char *buf = zcl_malloc((size_t)sz + 1, "debug_bundle_test_read");
    if (!buf) { fclose(fp); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    if (got != (size_t)sz) { free(buf); return NULL; }
    buf[sz] = '\0';
    if (size_out) *size_out = sz;
    return buf;
}

/* ── (d) bounded-drain harness ───────────────────────────────────────
 *
 * Runs diagnostics_controller_shutdown() on its own thread so the test can
 * put a deadline on a call that could otherwise wait forever on a capture
 * lease. */
struct dbb_drain_probe {
    pthread_mutex_t lock;
    pthread_cond_t  cond;
    bool            done;
    bool            result;
};

static void *dbb_drain_thread(void *arg)
{
    struct dbb_drain_probe *p = arg;
    bool r = diagnostics_controller_shutdown();
    pthread_mutex_lock(&p->lock);
    p->result = r;
    p->done = true;
    pthread_cond_broadcast(&p->cond);
    pthread_mutex_unlock(&p->lock);
    return NULL;
}

/* Wait up to `budget_ms` for the probe to finish. Returns whether it did. */
static bool dbb_drain_wait(struct dbb_drain_probe *p, int budget_ms)
{
    struct timespec deadline;
    platform_time_realtime_timespec(&deadline);
    deadline.tv_sec  += budget_ms / 1000;
    deadline.tv_nsec += (long)(budget_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&p->lock);
    while (!p->done) {
        if (pthread_cond_timedwait(&p->cond, &p->lock, &deadline) == ETIMEDOUT)
            break;
    }
    bool done = p->done;
    pthread_mutex_unlock(&p->lock);
    return done;
}

/* Parse the bundle file at `path` into `doc` (caller json_free's). */
static bool dbb_parse_bundle(const char *path, struct json_value *doc,
                             long *size_out)
{
    char *raw = dbb_read_file(path, size_out);
    if (!raw) return false;
    bool ok = json_read(doc, raw, strlen(raw)) && doc->type == JSON_OBJ;
    free(raw);
    return ok;
}

/* (g)+(h) offline-worker-drain deadline handling.
 *
 * The offline-worker-drain deadline stays armed unconditionally; a completed
 * one-shot (-mint-anchor / -full-fold) records a per-stage durable override
 * (reset by every enter()) so a fired deadline decides EXIT_CLEAN, while the
 * ordinary offline path leaves it unset and stays EXIT_UNCLEAN.
 *
 * (g) checks the pure gate + the override mechanism (the alarm handler
 * _exit()s, so it cannot be driven in-process).
 * (h) extends shutdown_deadline_decide's truth table with the override. */
static int debug_bundle_check_offline_drain_gate(const char *dir)
{
    int failures = 0;

    DBB_CHECK("offline-drain gate: completed one-shot is durable-already",
              boot_offline_shutdown_durable_already(true));
    DBB_CHECK("offline-drain gate: ordinary offline path is not",
              !boot_offline_shutdown_durable_already(false));

    shutdown_stagewatch_reset_for_test();
    shutdown_stagewatch_begin(dir);
    shutdown_stagewatch_enter("offline-worker-drain", 15, false, true);
    DBB_CHECK("stage override starts unset on a fresh stage",
              !shutdown_stagewatch_stage_durable_override_for_test());
    shutdown_stagewatch_set_stage_durable_override(
        boot_offline_shutdown_durable_already(true));
    DBB_CHECK("stage override records a completed one-shot's durability",
              shutdown_stagewatch_stage_durable_override_for_test());
    shutdown_stagewatch_enter("offline-persist", 45, true, true);
    DBB_CHECK("the next stage's override never inherits the prior one",
              !shutdown_stagewatch_stage_durable_override_for_test());
    shutdown_stagewatch_reset_for_test();

    enum shutdown_deadline_action durable_verdict =
        shutdown_deadline_decide(/*durable_secured=*/true,
                                 /*durability_critical=*/false,
                                 /*graces_used=*/0, /*grace_max=*/2);
    enum shutdown_deadline_action ordinary_verdict =
        shutdown_deadline_decide(/*durable_secured=*/false,
                                 /*durability_critical=*/false,
                                 /*graces_used=*/0, /*grace_max=*/2);
    DBB_CHECK("a fired deadline with the override's effective input decides "
              "EXIT_CLEAN",
              durable_verdict == SHUTDOWN_DEADLINE_EXIT_CLEAN &&
              shutdown_stagewatch_exit_code(SHUTDOWN_OUTCOME_FORCED_AFTER_DURABLE)
                  == 0);
    DBB_CHECK("the ordinary offline path (no override) still refuses clean "
              "pre-durability",
              ordinary_verdict == SHUTDOWN_DEADLINE_EXIT_UNCLEAN &&
              shutdown_stagewatch_exit_code(SHUTDOWN_OUTCOME_FORCED_UNCLEAN)
                  == 1);
    return failures;
}

static int debug_bundle_check_rpc_capture(char (*bundle_path)[1200])
{
    int failures = 0;
    {
        struct json_value params;
        json_init(&params);
        json_set_array(&params);
        struct json_value result;
        json_init(&result);

        struct rpc_table tbl;
        rpc_table_init(&tbl);
        register_diagnostics_rpc_commands(&tbl);
        bool ok = rpc_table_execute(&tbl, "debugbundle", &params, &result);

        DBB_CHECK("rpc: execute returns true", ok);
        const char *path = json_get_str(json_get(&result, "path"));
        DBB_CHECK("rpc: path names a debug-bundle file",
                  path && strstr(path, "debug-bundle-") != NULL);
        DBB_CHECK("rpc: trigger is manual",
                  strcmp(json_get_str(json_get(&result, "trigger")),
                         "manual") == 0);
        size_t count = diagnostics_dumper_count();
        int64_t captured =
            json_get_int(json_get(&result, "subsystems_captured"));
        int64_t failed =
            json_get_int(json_get(&result, "subsystems_failed"));
        DBB_CHECK("rpc: captured + failed covers every registered dumper",
                  captured >= 1 && failed >= 0 &&
                  captured + failed == (int64_t)count);
        int64_t bytes = json_get_int(json_get(&result, "bytes"));
        DBB_CHECK("rpc: bytes > 0", bytes > 0);
        if (path) snprintf(*bundle_path, sizeof(*bundle_path), "%s", path);

        struct json_value doc;
        json_init(&doc);
        long fsize = 0;
        ok = dbb_parse_bundle(*bundle_path, &doc, &fsize);
        DBB_CHECK("file: exists and parses as a JSON object", ok);
        if (ok) {
            DBB_CHECK("file: size matches the reported bytes",
                      fsize == (long)bytes);
            DBB_CHECK("file: format tag",
                      strcmp(json_get_str(json_get(&doc, "format")),
                             "zcl.debug_bundle.v1") == 0);
            DBB_CHECK("file: captured_at_utc present",
                      json_get(&doc, "captured_at_utc") != NULL);
            DBB_CHECK("file: trigger is manual",
                      strcmp(json_get_str(json_get(&doc, "trigger")),
                             "manual") == 0);
            const struct json_value *build = json_get(&doc, "build");
            DBB_CHECK("file: build block carries build_commit",
                      build && build->type == JSON_OBJ &&
                      json_get(build, "build_commit") != NULL);
            const struct json_value *stalls =
                json_get(&doc, "supervisor_stalls");
            DBB_CHECK("file: supervisor_stalls summary present",
                      stalls && stalls->type == JSON_OBJ &&
                      json_get(stalls, "children") != NULL);
            const struct json_value *subs = json_get(&doc, "subsystems");
            DBB_CHECK("file: subsystems object present",
                      subs && subs->type == JSON_OBJ);
            DBB_CHECK("file: supervisor dumper captured by name",
                      subs && json_get(subs, "supervisor") != NULL);
            json_free(&doc);
        }
        json_free(&params);
        json_free(&result);
    }
    return failures;
}

/* After a backward wall-clock step the bundle just written sorts oldest by
 * name; it must survive, and collision suffixes rank numerically. */
static int debug_bundle_check_prune_protect(void)
{
    int failures = 0;
    char pdir[256];
    test_fmt_tmpdir(pdir, sizeof(pdir), "debug_bundle", "prune_protect");
    mkdir("./test-tmp", 0755);
    mkdir(pdir, 0755);
    static const char *const names[] = {
        "debug-bundle-20260101T000000Z.json",      /* just written */
        "debug-bundle-20260102T000000Z.json",
        "debug-bundle-20260102T000100Z.json",
        "debug-bundle-20260102T000200Z.json",
        "debug-bundle-20260102T000300Z.json",
    };
    for (size_t i = 0; i < 5; i++) {
        char p[320];
        snprintf(p, sizeof(p), "%s/%s", pdir, names[i]);
        FILE *fp = fopen(p, "wb");
        if (fp) { fputs("{}", fp); fclose(fp); }
    }
    char protect[320];
    snprintf(protect, sizeof(protect), "%s/%s", pdir, names[0]);
    debug_bundle_prune_keeping(pdir, 3, protect);
    struct stat sb;
    bool present[5];
    for (size_t i = 0; i < 5; i++) {
        char p[320];
        snprintf(p, sizeof(p), "%s/%s", pdir, names[i]);
        present[i] = stat(p, &sb) == 0;
    }
    DBB_CHECK("prune protect: the just-written bundle survives", present[0]);
    DBB_CHECK("prune protect: exactly 3 bundles remain",
              present[0] + present[1] + present[2] + present[3] +
              present[4] == 3);
    DBB_CHECK("prune protect: oldest unprotected bundles go first",
              !present[1] && !present[2]);
    DBB_CHECK("prune protect: the newest bundles are kept",
              present[3] && present[4]);
    test_rm_rf(pdir);
    return failures;
}

/* Collision suffixes rank numerically: -2 is older than -10. */
static int debug_bundle_check_prune_suffix_order(void)
{
    int failures = 0;
    char pdir[256];
    test_fmt_tmpdir(pdir, sizeof(pdir), "debug_bundle", "prune_suffix");
    mkdir("./test-tmp", 0755);
    mkdir(pdir, 0755);
    static const char *const names[] = {
        "debug-bundle-20260102T000100Z-2.json",
        "debug-bundle-20260102T000100Z-10.json",
    };
    for (size_t i = 0; i < 2; i++) {
        char p[320];
        snprintf(p, sizeof(p), "%s/%s", pdir, names[i]);
        FILE *fp = fopen(p, "wb");
        if (fp) { fputs("{}", fp); fclose(fp); }
    }
    debug_bundle_prune_keeping(pdir, 1, NULL);
    struct stat sb;
    bool present[2];
    for (size_t i = 0; i < 2; i++) {
        char p[320];
        snprintf(p, sizeof(p), "%s/%s", pdir, names[i]);
        present[i] = stat(p, &sb) == 0;
    }
    DBB_CHECK("prune suffix: -2 is older than -10 and goes first",
              !present[0]);
    DBB_CHECK("prune suffix: -10 is kept as the newer bundle", present[1]);
    test_rm_rf(pdir);
    return failures;
}

/* Malformed collision suffixes are not retention candidates. */
static int debug_bundle_check_prune_invalid_suffix(void)
{
    int failures = 0;
    char pdir[256];
    test_fmt_tmpdir(pdir, sizeof(pdir), "debug_bundle", "invalid_suffix");
    mkdir("./test-tmp", 0755);
    mkdir(pdir, 0755);
    static const char *const suffixes[] = {
        "abc", "5junk", "+5", " 5", "99999999999999999999999",
        "-5", "", "5 ", "18446744073709551616"
    };
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        char path[384];
        snprintf(path, sizeof(path), "%s/debug-bundle-20260102T000100Z-%s.json",
                 pdir, suffixes[i]);
        FILE *fp = fopen(path, "wb");
        if (fp) fclose(fp);
        else failures++;
    }
    debug_bundle_prune(pdir, 0);
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        char path[384];
        snprintf(path, sizeof(path), "%s/debug-bundle-20260102T000100Z-%s.json",
                 pdir, suffixes[i]);
        struct stat sb;
        DBB_CHECK("prune: malformed suffix remains untouched", stat(path, &sb) == 0);
    }
    test_rm_rf(pdir);
    return failures;
}

/* Retention: only the newest 3 bundles survive. */
static int debug_bundle_check_prune(void)
{
    int failures = 0;
    {
        char pdir[256];
        test_fmt_tmpdir(pdir, sizeof(pdir), "debug_bundle", "prune");
        mkdir("./test-tmp", 0755);
        mkdir(pdir, 0755);
        static const char *const names[] = {
            "debug-bundle-20260101T000000Z.json",
            "debug-bundle-20260101T000100Z.json",
            "debug-bundle-20260101T000100Z-1.json",
            "debug-bundle-20260101T000200Z.json",
            "debug-bundle-20260101T000300Z.json",
        };
        bool made = true;
        for (size_t i = 0; i < 5; i++) {
            char p[320];
            snprintf(p, sizeof(p), "%s/%s", pdir, names[i]);
            FILE *fp = fopen(p, "wb");
            made = made && fp && fputs("{}", fp) >= 0;
            if (fp) fclose(fp);
        }
        char other[320];
        snprintf(other, sizeof(other), "%s/node.log", pdir);
        FILE *ofp = fopen(other, "wb");
        if (ofp) fclose(ofp);
        debug_bundle_prune(pdir, 3);
        struct stat sb;
        bool gone = true, kept = true;
        for (size_t i = 0; i < 5; i++) {
            char p[320];
            snprintf(p, sizeof(p), "%s/%s", pdir, names[i]);
            bool present = stat(p, &sb) == 0;
            if (i < 2) gone = gone && !present;
            else kept = kept && present;
        }
        DBB_CHECK("prune: fixture of 5 bundles created", made);
        DBB_CHECK("prune: the 2 oldest bundles are deleted", gone);
        DBB_CHECK("prune: the newest 3 bundles remain", kept);
        DBB_CHECK("prune: other files are untouched", stat(other, &sb) == 0);
        test_rm_rf(pdir);
    }
    failures += debug_bundle_check_prune_protect();
    failures += debug_bundle_check_prune_suffix_order();
    failures += debug_bundle_check_prune_invalid_suffix();
    return failures;
}

int test_debug_bundle(void)
{
    printf("\n=== debug_bundle tests ===\n");
    int failures = 0;

    char dir[256];
    test_fmt_tmpdir(dir, sizeof(dir), "debug_bundle", "1");
    mkdir("./test-tmp", 0755);
    mkdir(dir, 0755);
    diagnostics_controller_set_state(NULL, dir);
    /* rpc_table_execute refuses while the process is in warmup, which is
     * the default state in a bare test process (test_rpc.c gets past it in
     * an earlier warmup test). */
    set_rpc_warmup_finished();

    /* ── (a) debugbundle RPC end-to-end ──────────────────────────── */
    char bundle_path[1200] = {0};
    failures += debug_bundle_check_rpc_capture(&bundle_path);

    /* ── (b) supervisor-stall trigger metadata ───────────────────── */
    char stall_path[1200] = {0};
    {
        struct debug_bundle_result res;
        bool ok = debug_bundle_write("supervisor_stall", "test.child",
                                     (int)SUPERVISOR_STALL_TIME_DEADLINE,
                                     &res);
        DBB_CHECK("stall write: returns true", ok);
        snprintf(stall_path, sizeof(stall_path), "%s", res.path);

        struct json_value doc;
        json_init(&doc);
        ok = dbb_parse_bundle(stall_path, &doc, NULL);
        DBB_CHECK("stall write: file parses", ok);
        if (ok) {
            DBB_CHECK("stall write: trigger is supervisor_stall",
                      strcmp(json_get_str(json_get(&doc, "trigger")),
                             "supervisor_stall") == 0);
            DBB_CHECK("stall write: trigger_child recorded",
                      strcmp(json_get_str(json_get(&doc, "trigger_child")),
                             "test.child") == 0);
            DBB_CHECK("stall write: trigger_stall_reason recorded",
                      strcmp(json_get_str(
                                 json_get(&doc, "trigger_stall_reason")),
                             "time_deadline") == 0);
            json_free(&doc);
        }
    }

    failures += debug_bundle_check_prune();

    /* ── (c) no datadir: clean failure, no surprise write ────────── */
    {
        diagnostics_controller_set_state(NULL, "");
        struct debug_bundle_result res;
        bool ok = debug_bundle_write("manual", NULL,
                                     (int)SUPERVISOR_STALL_NONE, &res);
        DBB_CHECK("no datadir: write fails cleanly", !ok);
        DBB_CHECK("no datadir: no path returned", res.path[0] == '\0');
    }

    if (bundle_path[0]) unlink(bundle_path);
    if (stall_path[0]) unlink(stall_path);
    DBB_CHECK("shutdown: owned worker joins",
              diagnostics_controller_shutdown());
    {
        struct debug_bundle_result res;
        DBB_CHECK("shutdown: new manual capture is refused",
                  !debug_bundle_write("manual", NULL,
                                      (int)SUPERVISOR_STALL_NONE, &res));
        DBB_CHECK("shutdown: refused capture returns no path",
                  res.path[0] == '\0');
    }
    DBB_CHECK("shutdown: repeated call is idempotent",
              diagnostics_controller_shutdown());
    diagnostics_controller_set_state(NULL, dir); /* restart is supported */
    {
        struct debug_bundle_result res;
        bool ok = debug_bundle_write("manual", NULL,
                                     (int)SUPERVISOR_STALL_NONE, &res);
        DBB_CHECK("restart: manual capture is accepted again", ok);
        if (ok && res.path[0])
            unlink(res.path);
    }
    DBB_CHECK("restart: owned worker joins",
              diagnostics_controller_shutdown());

    /* ── (d) the shutdown drain is BOUNDED ───────────────────────── */
    {
        diagnostics_controller_set_state(NULL, dir);   /* worker live again */

        /* One held capture lease: a capture blocked in a single dumper,
         * cancellable only at the next dumper boundary. */
        DBB_CHECK("drain: a capture lease can be taken before shutdown",
                  debug_bundle_capture_lease_acquire_for_test());
        debug_bundle_set_drain_budget_ms_for_test(200);

        struct dbb_drain_probe probe = {
            .lock = PTHREAD_MUTEX_INITIALIZER,
            .cond = PTHREAD_COND_INITIALIZER,
            .done = false,
            .result = false,
        };
        pthread_t th;
        bool spawned = pthread_create(&th, NULL, dbb_drain_thread,
                                      &probe) == 0;
        DBB_CHECK("drain: probe thread starts", spawned);

        bool returned = spawned && dbb_drain_wait(&probe, 5000);
        DBB_CHECK("drain: returns inside its budget with a capture live",
                  returned);
        DBB_CHECK("drain: an undrained capture reports false (never a "
                  "silent clean pass)",
                  returned && !probe.result);

        /* Release the lease: the drain must report a true, complete drain. */
        debug_bundle_capture_lease_release_for_test();
        if (spawned)
            pthread_join(th, NULL);
        DBB_CHECK("drain: reports true once the capture is gone",
                  diagnostics_controller_shutdown());

        debug_bundle_set_drain_budget_ms_for_test(0);   /* restore default */
    }

    /* ── (e) the abandoned drain is TYPED ────────────────────────
     *
     * Report form: what was abandoned (one capture lease), why (200 ms budget
     * expired), and a clean verdict once the lease is gone. */
    {
        diagnostics_controller_set_state(NULL, dir);   /* worker live again */
        DBB_CHECK("typed: a capture lease can be taken before shutdown",
                  debug_bundle_capture_lease_acquire_for_test());
        debug_bundle_set_drain_budget_ms_for_test(200);

        struct debug_bundle_drain_report rep;
        memset(&rep, 0, sizeof(rep));
        bool abandoned = debug_bundle_shutdown_report(&rep);
        DBB_CHECK("typed: abandoned drain still returns false", !abandoned);
        DBB_CHECK("typed: report says not drained", !rep.drained);
        DBB_CHECK("typed: verdict names live captures",
                  rep.verdict == DEBUG_BUNDLE_DRAIN_CAPTURES_LIVE);
        DBB_CHECK("typed: verdict name is captures-live",
                  strcmp(debug_bundle_drain_verdict_name(rep.verdict),
                         "captures-live") == 0);
        DBB_CHECK("typed: exactly one capture abandoned",
                  rep.captures_abandoned == 1);
        DBB_CHECK("typed: report carries the budget it waited",
                  rep.budget_ms == 200);

        debug_bundle_capture_lease_release_for_test();
        memset(&rep, 0, sizeof(rep));
        bool released = debug_bundle_shutdown_report(&rep);
        DBB_CHECK("typed: released drain reports true", released);
        DBB_CHECK("typed: released drain verdict is clean",
                  rep.drained &&
                  rep.verdict == DEBUG_BUNDLE_DRAIN_CLEAN);
        DBB_CHECK("typed: nothing abandoned after release",
                  rep.captures_abandoned == 0);

        debug_bundle_set_drain_budget_ms_for_test(0); /* restore default */
        diagnostics_controller_set_state(NULL, dir);  /* worker live again */
        memset(&rep, 0, sizeof(rep));
        DBB_CHECK("typed: default budget restored and drain clean",
                  debug_bundle_shutdown_report(&rep) &&
                  rep.drained && rep.budget_ms > 1000);
        DBB_CHECK("typed: shutdown stays idempotent",
                  diagnostics_controller_shutdown());
    }

    /* ── (f) abandoned diagnostics never blocks the clean marker ─
     *
     * shutdown_clean_marker_permitted: abandoning only diagnostics with
     * durability_ok=true still permits the marker. */
    {
        DBB_CHECK("marker: durability alone permits",
                  shutdown_clean_marker_permitted(true, true));
        DBB_CHECK("marker: abandoned diagnostics still permits",
                  shutdown_clean_marker_permitted(true, false));
        DBB_CHECK("marker: failed durability forbids despite clean drain",
                  !shutdown_clean_marker_permitted(false, true));
        DBB_CHECK("marker: failed durability forbids with abandoned drain",
                  !shutdown_clean_marker_permitted(false, false));
    }

    failures += debug_bundle_check_offline_drain_gate(dir);

    rmdir(dir);
    return failures;
}
