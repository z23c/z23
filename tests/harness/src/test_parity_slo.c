/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for the standing consensus-parity SLO:
 *
 *   1. parity_slo_breach condition detector, fed synthetic mirror stats via
 *      legacy_mirror_sync_test_set_stats + a controllable clock
 *      (parity_slo_breach_test_set_now):
 *        - a clean agreeing sample never arms either signal;
 *        - a transient same-height hash disagreement (window not yet
 *          elapsed) does not fire;
 *        - a SUSTAINED hash disagreement (window elapsed) fires signal A;
 *        - a SUSTAINED oracle-unreachable window fires signal B;
 *        - the mirror not being configured (enabled=false) never fires and
 *          resets tracking;
 *        - a later clean sample re-arms (resets) the tracking so a fresh
 *          episode starts clean.
 *   2. remedy raises the typed named blocker "consensus.parity_slo_breach"
 *      (non-destructive) and witness clears it on one clean agreeing sample.
 *   3. registration + the rearm-forever cooldown posture (peer_floor's
 *      shape).
 *   4. the parity_samples model: insert + bounded-retention prune (the
 *      ring buffer the mirror's comparator writes one row to per tick).
 */

#include "test/windows_compat.h"
#include "test/test_core.h"
#include "test/fixture_environment.h"

#include "conditions/parity_slo_breach.h"
#include "framework/condition.h"
#include "services/legacy_mirror_sync_service.h"
#include "models/parity_sample.h"
#include "models/database.h"
#include "util/blocker.h"
#include "config/db_service.h"
#include "config/runtime.h"
#include "../../../engine/services/src/legacy_mirror_sync_internal.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#define PS_CHECK(name, expr) do { \
    printf("  parity_slo: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

static struct legacy_mirror_sync_stats ps_stats(bool enabled, bool reachable,
                                                bool comparison_known,
                                                bool comparison_hashes_agree,
                                                int comparison_height,
                                                int local_height,
                                                int legacy_height)
{
    struct legacy_mirror_sync_stats s;
    memset(&s, 0, sizeof(s));
    s.enabled = enabled;
    s.reachable = reachable;
    s.comparison_known = comparison_known;
    s.comparison_hashes_agree = comparison_hashes_agree;
    s.comparison_height = comparison_height;
    s.local_height = local_height;
    s.legacy_height = legacy_height;
    return s;
}

static int test_detector(void)
{
    int failures = 0;
    printf("parity_slo_breach: detector on synthetic sample sequences...\n");

    legacy_mirror_sync_reset_for_test();
    parity_slo_breach_test_reset();

    /* ── agree: never arms ──────────────────────────────────────────── */
    parity_slo_breach_test_set_now(1000);
    for (int i = 0; i < 5; i++) {
        struct legacy_mirror_sync_stats s =
            ps_stats(true, true, true, true, 100 + i, 100 + i, 100 + i);
        legacy_mirror_sync_test_set_stats(&s, NULL);
        parity_slo_breach_test_set_now(1000 + i * 400);
        PS_CHECK("agree: never fires", !parity_slo_breach_test_detect());
    }

    /* ── disagree-transient: window not yet elapsed ───────────────────── */
    parity_slo_breach_test_reset();
    parity_slo_breach_test_set_now(5000);
    {
        struct legacy_mirror_sync_stats s =
            ps_stats(true, true, true, false, 200, 200, 205);
        legacy_mirror_sync_test_set_stats(&s, NULL);
        PS_CHECK("disagree: arms but does not fire immediately",
                 !parity_slo_breach_test_detect());
        parity_slo_breach_test_set_now(5000 + 1799);
        PS_CHECK("disagree: 1 second short of window still does not fire",
                 !parity_slo_breach_test_detect());
    }

    /* ── disagree-sustained: window elapsed -> fires signal A ─────────── */
    parity_slo_breach_test_set_now(5000 + 1800);
    {
        struct legacy_mirror_sync_stats s =
            ps_stats(true, true, true, false, 200, 200, 205);
        legacy_mirror_sync_test_set_stats(&s, NULL);
        PS_CHECK("disagree: sustained 30min fires", parity_slo_breach_test_detect());
    }

    /* ── unreachable-sustained: fires signal B ─────────────────────────── */
    parity_slo_breach_test_reset();
    parity_slo_breach_test_set_now(9000);
    {
        struct legacy_mirror_sync_stats s =
            ps_stats(true, false, false, false, -1, 300, -1);
        legacy_mirror_sync_test_set_stats(&s, NULL);
        PS_CHECK("unreachable: arms but does not fire immediately",
                 !parity_slo_breach_test_detect());
        parity_slo_breach_test_set_now(9000 + 1800);
        PS_CHECK("unreachable: sustained 30min fires",
                 parity_slo_breach_test_detect());
    }

    /* ── not configured: never fires, resets tracking ──────────────────── */
    parity_slo_breach_test_reset();
    parity_slo_breach_test_set_now(20000);
    {
        struct legacy_mirror_sync_stats s =
            ps_stats(false, false, false, false, -1, 400, -1);
        legacy_mirror_sync_test_set_stats(&s, NULL);
        PS_CHECK("disabled: pass 1 no fire", !parity_slo_breach_test_detect());
        parity_slo_breach_test_set_now(20000 + 5000);
        PS_CHECK("disabled: pass 2 (well past any window) still no fire",
                 !parity_slo_breach_test_detect());
    }

    /* ── a later clean sample re-arms tracking for a fresh episode ─────── */
    parity_slo_breach_test_reset();
    parity_slo_breach_test_set_now(30000);
    {
        struct legacy_mirror_sync_stats bad =
            ps_stats(true, true, true, false, 500, 500, 505);
        legacy_mirror_sync_test_set_stats(&bad, NULL);
        (void)parity_slo_breach_test_detect(); /* arm */
        parity_slo_breach_test_set_now(30000 + 500);
        struct legacy_mirror_sync_stats clean =
            ps_stats(true, true, true, true, 510, 510, 510);
        legacy_mirror_sync_test_set_stats(&clean, NULL);
        PS_CHECK("clean sample resets tracking (no fire)",
                 !parity_slo_breach_test_detect());
        /* Even after the ORIGINAL window would have elapsed, no fire —
         * the disagreement episode was reset, not just paused. */
        parity_slo_breach_test_set_now(30000 + 1900);
        struct legacy_mirror_sync_stats still_bad =
            ps_stats(true, true, true, false, 600, 600, 605);
        legacy_mirror_sync_test_set_stats(&still_bad, NULL);
        PS_CHECK("fresh disagreement must accumulate its own window",
                 !parity_slo_breach_test_detect());
    }

    parity_slo_breach_test_reset();
    legacy_mirror_sync_reset_for_test();
    printf("parity_slo_breach detector: %d failures\n", failures);
    return failures;
}

static int test_remedy_witness_registration(void)
{
    int failures = 0;
    printf("parity_slo_breach: remedy + witness + registration...\n");

    blocker_module_init();
    blocker_reset_for_testing();
    legacy_mirror_sync_reset_for_test();
    parity_slo_breach_test_reset();

    /* Force a sustained hash disagreement, then detect + remedy. */
    parity_slo_breach_test_set_now(1000);
    struct legacy_mirror_sync_stats bad =
        ps_stats(true, true, true, false, 700, 700, 705);
    legacy_mirror_sync_test_set_stats(&bad, NULL);
    (void)parity_slo_breach_test_detect();
    parity_slo_breach_test_set_now(1000 + 1800);
    legacy_mirror_sync_test_set_stats(&bad, NULL);
    PS_CHECK("sustained disagreement fires", parity_slo_breach_test_detect());

    condition_engine_reset_for_testing();
    register_parity_slo_breach();
    PS_CHECK("registered in condition engine",
             condition_engine_has_registered("parity_slo_breach"));
    {
        struct condition_runtime_snapshot snap;
        if (condition_engine_get_registered_snapshot("parity_slo_breach",
                                                      &snap)) {
            PS_CHECK("severity == COND_WARN", snap.severity == COND_WARN);
            PS_CHECK("cooldown rearm-forever (600s, unbounded rearms)",
                     snap.cooldown_secs == 600 && snap.cooldown_max_rearms == 0);
            PS_CHECK("finite max_attempts before paging", snap.max_attempts == 1);
        } else {
            PS_CHECK("registered snapshot retrievable", false);
        }
    }

    /* Drive detect/remedy/witness via the engine tick; only detect is test-exported. */
    condition_engine_tick();
    PS_CHECK("engine remedy raised the named blocker",
             blocker_exists("consensus.parity_slo_breach"));

    /* Clean sample resolves it: witness clears the blocker on next tick. */
    struct legacy_mirror_sync_stats clean =
        ps_stats(true, true, true, true, 710, 710, 710);
    legacy_mirror_sync_test_set_stats(&clean, NULL);
    condition_engine_tick();
    PS_CHECK("clean sample clears the blocker",
             !blocker_exists("consensus.parity_slo_breach"));

    blocker_reset_for_testing();
    condition_engine_reset_for_testing();
    parity_slo_breach_test_reset();
    legacy_mirror_sync_reset_for_test();
    printf("parity_slo_breach remedy/witness/registration: %d failures\n",
           failures);
    return failures;
}

static struct db_parity_sample ps_sample(int64_t ts, int64_t our_h,
                                         int64_t oracle_h, int64_t eq_at,
                                         int hash_eq, int reachable)
{
    struct db_parity_sample s;
    memset(&s, 0, sizeof(s));
    s.ts = ts;
    s.our_height = our_h;
    s.oracle_height = oracle_h;
    s.heights_equal_at = eq_at;
    s.hash_equal = hash_eq;
    s.oracle_reachable = reachable;
    return s;
}

static int test_ring_buffer_cap(void)
{
    int failures = 0;
    printf("parity_sample: ring-buffer bounded retention...\n");

    char dbdir[256];
    char dbpath[320];
    struct node_db ndb;
    test_make_tmpdir(dbdir, sizeof(dbdir), "paritysample", "ring");
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dbdir);
    memset(&ndb, 0, sizeof(ndb));

    if (node_db_open(&ndb, dbpath)) {
        for (int i = 0; i < 30; i++) {
            struct db_parity_sample s =
                ps_sample(1000 + i, 100 + i, 100 + i, 100 + i, 1, 1);
            PS_CHECK("save", db_parity_sample_save(&ndb, &s));
        }
        PS_CHECK("count == 30 before prune",
                 db_parity_sample_count(&ndb) == 30);

        PS_CHECK("prune to newest 10", db_parity_sample_prune(&ndb, 10));
        PS_CHECK("count == 10 after prune",
                 db_parity_sample_count(&ndb) == 10);

        struct db_parity_sample out[10];
        int n = db_parity_sample_recent(&ndb, out, 10);
        PS_CHECK("recent returns 10 rows", n == 10);
        PS_CHECK("newest-first: ts == 1029 (row 29)", out[0].ts == 1029);
        PS_CHECK("newest-first: our_height == 129", out[0].our_height == 129);

        /* pruning to a larger N than present is a no-op success */
        PS_CHECK("prune above count is a no-op success",
                 db_parity_sample_prune(&ndb, 1000));
        PS_CHECK("count unchanged at 10",
                 db_parity_sample_count(&ndb) == 10);

        node_db_close(&ndb);
    } else {
        printf("  FAIL: node_db_open\n");
        failures++;
    }

    test_cleanup_tmpdir(dbdir);
    printf("parity_sample ring buffer: %d failures\n", failures);
    return failures;
}

/* The comparison tick must not touch node.db: lms_record_parity_sample hands
 * the row to the db worker (fire and forget) and the retention prune runs once
 * per N saved samples, not per sample. */
static bool ps_barrier_write(struct node_db *ndb, void *ctx)
{
    (void)ndb;
    (void)ctx;
    return true;
}

static int test_off_tick_write_and_prune_cadence(void)
{
    int failures = 0;
    printf("parity_sample: off-tick write, prune once per N...\n");

    char dir[256], path[320];
    struct db_service svc;
    struct app_runtime_context rt = {.db_service = &svc};
    struct node_db ndb;
    test_make_tmpdir(dir, sizeof(dir), "paritysample", "offtick");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    memset(&ndb, 0, sizeof(ndb));
    db_service_init(&svc);

    /* No runtime db service wired: silent no-op, nothing counted. */
    app_runtime_set_current(NULL);
    lms_parity_sample_test_reset(10, 5);
    lms_record_parity_sample(1, true, true);
    struct lms_parity_sample_stats st;
    lms_parity_sample_get_stats(&st);
    PS_CHECK("no db service: nothing enqueued or dropped",
             st.enqueued == 0 && st.dropped == 0);

    bool up = node_db_open(&ndb, path) && db_service_attach(&svc, &ndb) &&
              db_service_start_test_worker(&svc);
    PS_CHECK("db service up", up);
    if (up) {
        app_runtime_set_current(&rt);
        for (int i = 0; i < 25; i++)
            lms_record_parity_sample(100 + i, true, true);
        /* The worker drains its queue in order, so a synchronous write queued
         * after the samples returns only once every sample has run: a
         * barrier, not a clock. */
        PS_CHECK("barrier write ran after the samples",
                 db_service_run_write(&svc, ps_barrier_write, NULL));
        lms_parity_sample_get_stats(&st);
        PS_CHECK("every sample accounted for (saved or counted drop)",
                 st.saved + st.dropped == 25 && st.enqueued == st.saved);
        PS_CHECK("write ran on the db worker, not the calling thread",
                 st.saved > 0 &&
                 !lms_parity_sample_last_write_on_thread(pthread_self()));
        PS_CHECK("prune ran once per 10 saved samples, not per sample",
                 st.pruned == st.saved / 10 && st.pruned < st.saved);
        if (st.dropped == 0) {
            /* 25 saved, prune after #10 and #20 (keep 5): 5 + 5 rows remain. */
            PS_CHECK("retention bound applied at the prune points",
                     db_parity_sample_count(&ndb) == 10);
        }
        app_runtime_set_current(NULL);
        db_service_stop(&svc);
    }
    /* db_service_stop() detaches node_db but does not close it: the handle
     * opened above is owned by this test and must be closed here, after the
     * worker that uses it has joined. node_db_close() tolerates a handle that
     * never opened. */
    node_db_close(&ndb);
    lms_parity_sample_test_reset(0, 0);
    printf("parity_sample off-tick: %d failures\n", failures);
    return failures;
}

static int ps_check_env_window(int window, bool reachable)
{
    int failures = 0;
    legacy_mirror_sync_reset_for_test();
    parity_slo_breach_test_reset();
    struct legacy_mirror_sync_stats bad =
        ps_stats(true, reachable, reachable, false, 200, 200, 205);
    legacy_mirror_sync_test_set_stats(&bad, NULL);
    parity_slo_breach_test_set_now(1000);
    PS_CHECK("override arms without firing", !parity_slo_breach_test_detect());
    parity_slo_breach_test_set_now(INT64_C(1000) + window - 1);
    PS_CHECK("override window not elapsed", !parity_slo_breach_test_detect());
    parity_slo_breach_test_set_now(INT64_C(1000) + window);
    PS_CHECK("override window elapsed", parity_slo_breach_test_detect());
    parity_slo_breach_test_reset();
    legacy_mirror_sync_reset_for_test();
    return failures;
}

static int ps_test_env_windows(void)
{
    int failures = 0;
    struct fixture_env disagree = {0}, unreachable = {0};
    if (!fixture_env_save(&disagree, "ZCL_PARITY_SLO_DISAGREE_SECS") ||
        !fixture_env_save(&unreachable, "ZCL_PARITY_SLO_UNREACHABLE_SECS")) {
        (void)fixture_env_restore(&disagree);
        return 1;
    }
    static const struct { const char *text; int window; } cases[] = {
        { "1", 1 }, { "+2", 2 }, { "1800", 1800 },
        { "1junk", 1800 }, { " 1", 1800 }, { "1 ", 1800 },
        { "4294967297", 1800 }, { "9223372036854775808", 1800 },
        { "0", 1800 }, { "-1", 1800 }, { "", 1800 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PS_CHECK("set disagreement override", setenv(disagree.name, cases[i].text, 1) == 0);
        PS_CHECK("set unreachable override", setenv(unreachable.name, cases[i].text, 1) == 0);
        failures += ps_check_env_window(cases[i].window, true);
        failures += ps_check_env_window(cases[i].window, false);
    }
    PS_CHECK("restore disagreement environment", fixture_env_restore(&disagree));
    PS_CHECK("restore unreachable environment", fixture_env_restore(&unreachable));
    return failures;
}

int test_parity_slo(void)
{
    printf("\n=== parity_slo tests ===\n");
    int failures = 0;
    failures += test_detector();
    failures += ps_test_env_windows();
    failures += test_remedy_witness_registration();
    failures += test_ring_buffer_cap();
    failures += test_off_tick_write_and_prune_cadence();
    printf("parity_slo: %d total failures\n", failures);
    return failures;
}
