/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for nullifier_kv — the reducer's consensus shielded-nullifier
 * set as a `nullifiers` table IN progress.kv (C-3). The load-bearing
 * assertions are the (nf,pool) NAMESPACE SEPARATION (zclassicd keeps
 * distinct Sprout/Sapling maps, coins.cpp:166-180 — a single-column nf key
 * would reject legal cross-pool byte-reuse, an opposite-direction fork) and
 * the exact bounds of delete_range, the rewind primitive every cursor
 * rewind relies on (see the rewind invariant in storage/nullifier_kv.h). */

#include "test/test_core.h"

#include "storage/anchor_kv.h"
#include "storage/nullifier_kv.h"
#include "storage/progress_store.h"

#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

#define NK_CHECK(name, expr) do {                                        \
    if (expr) { printf("  nullifier_kv: %s... OK\n", (name)); }          \
    else { printf("  nullifier_kv: %s... FAIL\n", (name)); failures++; } \
} while (0)

static void nk_nf(uint8_t out[32], uint8_t tag)
{
    memset(out, 0, 32);
    out[0] = tag;
    out[1] = 0x4E;
    out[31] = 0x77;
}

static int64_t nk_count(sqlite3 *db)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM nullifiers",
                           -1, &s, NULL) != SQLITE_OK)
        return -1;
    int64_t n = -1;
    if (sqlite3_step(s) == SQLITE_ROW)
        n = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    return n;
}

static bool nk_marker_is(sqlite3 *db, const char *want)
{
    char buf[24] = {0};
    size_t len = 0;
    bool found = false;
    size_t want_len = strlen(want);
    return progress_meta_get(db, "nullifier_kv.activation_cursor",
                             buf, sizeof(buf), &len, &found) &&
           found && len == want_len && memcmp(buf, want, want_len) == 0;
}

static bool ak_both_anchor_cursors_are(sqlite3 *db, int64_t want)
{
    int64_t sprout = -1, sapling = -1;
    bool sprout_found = false, sapling_found = false;
    return anchor_kv_activation_cursor(
               db, ANCHOR_POOL_SPROUT, &sprout, &sprout_found) &&
           anchor_kv_activation_cursor(
               db, ANCHOR_POOL_SAPLING, &sapling, &sapling_found) &&
           sprout_found && sapling_found &&
           sprout == want && sapling == want;
}

static bool nk_all_history_markers_are(sqlite3 *db, int64_t want)
{
    int64_t sprout = -1, sapling = -1, nf = -1;
    bool sprout_found = false, sapling_found = false, nf_found = false;
    return anchor_kv_activation_cursor(
               db, ANCHOR_POOL_SPROUT, &sprout, &sprout_found) &&
           anchor_kv_activation_cursor(
               db, ANCHOR_POOL_SAPLING, &sapling, &sapling_found) &&
           nullifier_kv_activation_cursor(db, &nf, &nf_found) &&
           sprout_found && sapling_found && nf_found &&
           sprout == want && sapling == want && nf == want;
}

/* The reset primitives require the caller's open transaction; run each in its
 * own BEGIN IMMEDIATE..COMMIT. A refusal inside the txn rolls back and
 * returns false. */
static bool nk_reset_complete_tx(sqlite3 *db)
{
    char *err = NULL;
    bool ok = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, &err) ==
                  SQLITE_OK &&
              nullifier_kv_reset_mark_complete_in_tx(db) &&
              sqlite3_exec(db, "COMMIT", NULL, NULL, &err) == SQLITE_OK;
    if (!ok)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    if (err) sqlite3_free(err);
    return ok;
}

static bool nk_reset_empty_below_tx(sqlite3 *db, int64_t below_height)
{
    char *err = NULL;
    bool ok = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, &err) ==
                  SQLITE_OK &&
              nullifier_kv_reset_mark_empty_below_in_tx(db, below_height) &&
              sqlite3_exec(db, "COMMIT", NULL, NULL, &err) == SQLITE_OK;
    if (!ok)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    if (err) sqlite3_free(err);
    return ok;
}

static bool nk_replay_advance(sqlite3 *db, int64_t height, int64_t target)
{
    char *err = NULL;
    bool ok = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, &err) ==
                  SQLITE_OK &&
              shielded_history_full_replay_advance_in_tx(
                  db, height, target) &&
              sqlite3_exec(db, "COMMIT", NULL, NULL, &err) == SQLITE_OK;
    if (!ok)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    if (err) sqlite3_free(err);
    return ok;
}

static int nk_replay_status_lifecycle(sqlite3 *db)
{
    int failures = 0;
    struct shielded_replay_session session;
    bool pending = true;
    NK_CHECK("absent replay session is read-only absent",
        shielded_history_read_full_replay(db, &session, &pending) && !pending);
    NK_CHECK("create bounded replay status fixture", shielded_history_begin_full_replay(db, 10));
    NK_CHECK("initial replay session is pending",
        shielded_history_read_full_replay(db, &session, &pending) && pending &&
        session.target == 10 && session.next == 0 && session.sprout_started == 0 && session.sapling_started == 0);
    NK_CHECK("interior replay session is pending",
        progress_meta_set(db, SHIELDED_REPLAY_NEXT_KEY, "5", 1) &&
        shielded_history_read_full_replay(db, &session, &pending) && pending && session.next == 5);
    NK_CHECK("restore initial replay cursor", progress_meta_set(db, SHIELDED_REPLAY_NEXT_KEY, "0", 1));
    return failures;
}

static int nk_replay_status_cases(sqlite3 *db)
{
    int failures = nk_replay_status_lifecycle(db);
    struct shielded_replay_session session;
    bool pending = false;
    const char *keys[] = {SHIELDED_REPLAY_TARGET_KEY, SHIELDED_REPLAY_NEXT_KEY,
        SHIELDED_REPLAY_SPROUT_STARTED_KEY, SHIELDED_REPLAY_SAPLING_STARTED_KEY};
    for (unsigned i = 0; i < 4; i++) {
        const char *valid = i == 0 ? "10" : "0";
        NK_CHECK("remove one replay field", progress_meta_delete(db, keys[i]));
        NK_CHECK("partial replay session refuses", !shielded_history_read_full_replay(db, &session, &pending));
        const char *bad[] = {"", "00", "-1", "1x", "9223372036854775808"};
        for (unsigned j = 0; j < sizeof(bad) / sizeof(bad[0]); j++) {
            NK_CHECK("write malformed replay field", progress_meta_set(db, keys[i], bad[j], strlen(bad[j])));
            NK_CHECK("malformed replay session refuses", !shielded_history_read_full_replay(db, &session, &pending));
        }
        NK_CHECK("restore canonical replay field", progress_meta_set(db, keys[i], valid, strlen(valid)));
    }
    NK_CHECK("replay endpoint remains pending",
        progress_meta_set(db, SHIELDED_REPLAY_NEXT_KEY, "11", 2) &&
        shielded_history_read_full_replay(db, &session, &pending) && pending && session.next == 11);
    NK_CHECK("next beyond endpoint refuses", progress_meta_set(db, SHIELDED_REPLAY_NEXT_KEY, "12", 2) &&
        !shielded_history_read_full_replay(db, &session, &pending));
    NK_CHECK("restore next", progress_meta_set(db, SHIELDED_REPLAY_NEXT_KEY, "0", 1));
    NK_CHECK("target outside int range refuses", progress_meta_set(db, SHIELDED_REPLAY_TARGET_KEY, "2147483647", 10) &&
        !shielded_history_read_full_replay(db, &session, &pending));
    NK_CHECK("restore target", progress_meta_set(db, SHIELDED_REPLAY_TARGET_KEY, "10", 2));
    NK_CHECK("started flag outside boolean range refuses",
        progress_meta_set(db, SHIELDED_REPLAY_SPROUT_STARTED_KEY, "2", 1) &&
        !shielded_history_read_full_replay(db, &session, &pending));
    NK_CHECK("cancel replay fixture", sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK &&
        shielded_history_cancel_full_replay_in_tx(db) && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("retired replay session reads absent again",
        shielded_history_read_full_replay(db, &session, &pending) && !pending);
    return failures;
}

static int nk_first_adoption_is_atomic(sqlite3 *db)
{
    int failures = 0;
    /* First adoption is atomic: a failed marker insert rolls schema creation back. */
    NK_CHECK("table absent before ensure", !nullifier_kv_table_exists(db));
    NK_CHECK("failure trigger installs",
             sqlite3_exec(db,
                 "CREATE TRIGGER fail_nf_marker BEFORE INSERT ON progress_meta "
                 "WHEN NEW.key='nullifier_kv.activation_cursor' BEGIN "
                 "SELECT RAISE(ABORT,'marker refused'); END",
                 NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("marker failure rejects first adoption",
             !nullifier_kv_initialize_history(db, 42));
    NK_CHECK("failed adoption rolled schema back",
             !nullifier_kv_table_exists(db));
    NK_CHECK("failure trigger drops",
             sqlite3_exec(db, "DROP TRIGGER fail_nf_marker", NULL, NULL,
                          NULL) == SQLITE_OK);
    return failures;
}

static int nk_precreated_table_adoption_is_conservative(sqlite3 *db)
{
    int failures = 0;
    /* A precreated empty table with no marker at a nonzero reducer cursor
     * must stamp the unknown prefix, never infer completeness. */
    NK_CHECK("ensure_schema", nullifier_kv_ensure_schema(db));
    NK_CHECK("table present after ensure", nullifier_kv_table_exists(db));
    NK_CHECK("precreated table initializes conservative cursor",
             nullifier_kv_initialize_history(db, 42));
    NK_CHECK("nonzero adoption marker is explicit", nk_marker_is(db, "42"));
    NK_CHECK("existing marker is never overwritten",
             nullifier_kv_initialize_history(db, 99) &&
             nk_marker_is(db, "42"));
    NK_CHECK("test removes marker",
             progress_meta_delete(db, "nullifier_kv.activation_cursor"));
    {
        int64_t cursor = -1;
        bool found = true;
        NK_CHECK("strict cursor reports missing as unknown",
                 nullifier_kv_activation_cursor(db, &cursor, &found) &&
                 !found);
    }
    NK_CHECK("from-genesis adoption writes explicit zero",
             nullifier_kv_initialize_history(db, 0) && nk_marker_is(db, "0"));
    {
        int64_t cursor = -1;
        bool found = false;
        NK_CHECK("strict cursor reads explicit zero",
                 nullifier_kv_activation_cursor(db, &cursor, &found) &&
                 found && cursor == 0);
    }
    NK_CHECK("ensure_schema idempotent", nullifier_kv_ensure_schema(db));
    NK_CHECK("count empty == 0", nk_count(db) == 0);
    return failures;
}

static int nk_add_get_roundtrip_and_pool_separation(sqlite3 *db, uint8_t n1[32])
{
    int failures = 0;
    /* add/get round-trip: presence + revealing height. */
    NK_CHECK("add n1 sprout h=100",
             nullifier_kv_add(db, n1, NULLIFIER_POOL_SPROUT, 100));
    {
        bool found = false;
        int64_t h = -1;
        NK_CHECK("get n1 sprout ok",
                 nullifier_kv_get(db, n1, NULLIFIER_POOL_SPROUT, &found, &h));
        NK_CHECK("get n1 sprout found at h=100", found && h == 100);
    }

    /* Miss: a clean found=false, NOT a store error. */
    {
        uint8_t miss[32];
        nk_nf(miss, 0xEE);
        bool found = true;
        NK_CHECK("get miss ok (no error)",
                 nullifier_kv_get(db, miss, NULLIFIER_POOL_SPROUT,
                                  &found, NULL));
        NK_CHECK("get miss found=false", !found);
    }

    /* (nf,pool) NAMESPACE SEPARATION: the SAME 32 bytes live independently
     * in each pool — one row per pool, neither read sees the other. */
    NK_CHECK("add n1 sapling h=200",
             nullifier_kv_add(db, n1, NULLIFIER_POOL_SAPLING, 200));
    NK_CHECK("count == 2 (one row per pool)", nk_count(db) == 2);
    {
        bool fs = false, fz = false;
        int64_t hs = -1, hz = -1;
        NK_CHECK("get n1 sprout still ok",
                 nullifier_kv_get(db, n1, NULLIFIER_POOL_SPROUT, &fs, &hs));
        NK_CHECK("get n1 sapling ok",
                 nullifier_kv_get(db, n1, NULLIFIER_POOL_SAPLING, &fz, &hz));
        NK_CHECK("pools keep separate heights",
                 fs && hs == 100 && fz && hz == 200);
    }
    return failures;
}

static int nk_row_count_reports_each_pool(sqlite3 *db)
{
    int failures = 0;
    /* nullifier_kv_row_count: the per-pool diagnostic count backing
     * `dumpstate rom_compile`'s shielded_import.nullifier.*_imported —
     * agrees with the combined nk_count() and reports each pool
     * independently (the same (nf,pool) namespace separation above). */
    {
        int64_t sprout_n = -1, sapling_n = -1;
        NK_CHECK("row_count sprout ok",
                 nullifier_kv_row_count(db, NULLIFIER_POOL_SPROUT, &sprout_n));
        NK_CHECK("row_count sapling ok",
                 nullifier_kv_row_count(db, NULLIFIER_POOL_SAPLING,
                                        &sapling_n));
        NK_CHECK("row_count per-pool == 1 each", sprout_n == 1 &&
                 sapling_n == 1);
        NK_CHECK("row_count sum agrees with combined nk_count",
                 sprout_n + sapling_n == nk_count(db));
        NK_CHECK("row_count rejects an invalid pool",
                 !nullifier_kv_row_count(db, 3, &sprout_n));
    }
    return failures;
}

static bool nk_ironwood_absent(sqlite3 *db, const uint8_t nf[32], bool *found)
{
    return nullifier_kv_get(db, nf, NULLIFIER_POOL_IRONWOOD, found, NULL) &&
        !*found;
}

static bool nk_ironwood_at_height(sqlite3 *db, const uint8_t nf[32],
                                  bool *found, int64_t *height)
{
    return nullifier_kv_get(db, nf, NULLIFIER_POOL_IRONWOOD, found, height) &&
        *found && *height == 250;
}

static bool nk_other_pool_rows(sqlite3 *db, const uint8_t nf[32],
                               bool *sprout, bool *sapling)
{
    return nullifier_kv_get(db, nf, NULLIFIER_POOL_SPROUT, sprout, NULL) &&
        *sprout &&
        nullifier_kv_get(db, nf, NULLIFIER_POOL_SAPLING, sapling, NULL) &&
        *sapling;
}

static bool nk_ironwood_count_one(sqlite3 *db, int64_t *count)
{
    return nullifier_kv_row_count(db, NULLIFIER_POOL_IRONWOOD, count) &&
        *count == 1;
}

static bool nk_ironwood_range_removed(sqlite3 *db, const uint8_t nf[32],
                                      bool *found)
{
    return nullifier_kv_delete_range(db, 250, 250) &&
        nk_ironwood_absent(db, nf, found);
}

static bool nk_ironwood_rollback_restored(sqlite3 *db, const uint8_t nf[32],
                                          bool *found, int64_t *height,
                                          bool *sprout, bool *sapling)
{
    return sqlite3_exec(db,
        "ROLLBACK TO ironwood_rewind; RELEASE ironwood_rewind",
        NULL, NULL, NULL) == SQLITE_OK &&
        nk_ironwood_at_height(db, nf, found, height) &&
        nk_other_pool_rows(db, nf, sprout, sapling);
}

static bool nk_other_pools_without_ironwood(sqlite3 *db, const uint8_t nf[32],
                                            bool *found, bool *sprout,
                                            bool *sapling)
{
    return nk_other_pool_rows(db, nf, sprout, sapling) &&
        nk_ironwood_absent(db, nf, found);
}

static int nk_ironwood_namespace(sqlite3 *db, const uint8_t nf[32])
{
    int failures = 0;
    bool found = true, sprout = false, sapling = false;
    int64_t count = -1, height = -1;
    NK_CHECK("ironwood namespace starts absent",
             nk_ironwood_absent(db, nf, &found));
    NK_CHECK("ironwood savepoint begins", sqlite3_exec(
        db, "SAVEPOINT ironwood_namespace", NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("same nullifier may occur independently in ironwood", nullifier_kv_add(
        db, nf, NULLIFIER_POOL_IRONWOOD, 250));
    NK_CHECK("ironwood row persists with its height",
             nk_ironwood_at_height(db, nf, &found, &height));
    NK_CHECK("ironwood count is separate", nk_ironwood_count_one(db, &count));
    NK_CHECK("other pool rows remain",
             nk_other_pool_rows(db, nf, &sprout, &sapling));
    NK_CHECK("rewind savepoint begins", sqlite3_exec(
        db, "SAVEPOINT ironwood_rewind", NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("height rewind removes ironwood row",
             nk_ironwood_range_removed(db, nf, &found));
    NK_CHECK("other pools survive rewind",
             nk_other_pool_rows(db, nf, &sprout, &sapling));
    NK_CHECK("rewind rollback restores ironwood row",
             nk_ironwood_rollback_restored(db, nf, &found, &height,
                                           &sprout, &sapling));
    NK_CHECK("ironwood savepoint rolls back", sqlite3_exec(db,
        "ROLLBACK TO ironwood_namespace; RELEASE ironwood_namespace",
        NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("other pool rows survive rewind rollback",
             nk_other_pools_without_ironwood(db, nf, &found,
                                             &sprout, &sapling));
    return failures;
}

static int nk_readd_replaces_height(sqlite3 *db, uint8_t n1[32])
{
    int failures = 0;
    /* INSERT OR REPLACE idempotence: re-adding the same (nf,pool) keeps ONE
     * row and takes the latest height. */
    NK_CHECK("re-add n1 sprout h=150",
             nullifier_kv_add(db, n1, NULLIFIER_POOL_SPROUT, 150));
    NK_CHECK("count still 2 after re-add", nk_count(db) == 2);
    {
        bool found = false;
        int64_t h = -1;
        NK_CHECK("re-add read ok",
                 nullifier_kv_get(db, n1, NULLIFIER_POOL_SPROUT, &found, &h));
        NK_CHECK("re-add replaced height", found && h == 150);
    }
    return failures;
}

static int nk_delete_range_bounds_are_inclusive(sqlite3 *db)
{
    int failures = 0;
    /* delete_range EXACT BOUNDS: rows at 5/6/7; deleting [6,6] removes only
     * the middle; deleting [5,7] removes the rest. Both bounds INCLUSIVE. */
    {
        uint8_t a[32], b[32], c[32];
        nk_nf(a, 0xA5);
        nk_nf(b, 0xB6);
        nk_nf(c, 0xC7);
        NK_CHECK("seed h=5", nullifier_kv_add(db, a, NULLIFIER_POOL_SAPLING, 5));
        NK_CHECK("seed h=6", nullifier_kv_add(db, b, NULLIFIER_POOL_SAPLING, 6));
        NK_CHECK("seed h=7", nullifier_kv_add(db, c, NULLIFIER_POOL_SAPLING, 7));
        NK_CHECK("delete [6,6]", nullifier_kv_delete_range(db, 6, 6));
        bool fa = false, fb = true, fc = false;
        NK_CHECK("h=5 survives [6,6]",
                 nullifier_kv_get(db, a, NULLIFIER_POOL_SAPLING, &fa, NULL) &&
                 fa);
        NK_CHECK("h=6 deleted by [6,6]",
                 nullifier_kv_get(db, b, NULLIFIER_POOL_SAPLING, &fb, NULL) &&
                 !fb);
        NK_CHECK("h=7 survives [6,6]",
                 nullifier_kv_get(db, c, NULLIFIER_POOL_SAPLING, &fc, NULL) &&
                 fc);
        NK_CHECK("delete [5,7]", nullifier_kv_delete_range(db, 5, 7));
        fa = fc = true;
        NK_CHECK("h=5 deleted by [5,7]",
                 nullifier_kv_get(db, a, NULLIFIER_POOL_SAPLING, &fa, NULL) &&
                 !fa);
        NK_CHECK("h=7 deleted by [5,7]",
                 nullifier_kv_get(db, c, NULLIFIER_POOL_SAPLING, &fc, NULL) &&
                 !fc);
        /* The h=100/150/200 rows from earlier sections are out of range. */
        NK_CHECK("out-of-range rows untouched", nk_count(db) == 2);
    }
    return failures;
}

static int nk_combined_reset_boundary_rolls_back(sqlite3 *db, uint8_t n1[32])
{
    int failures = 0;
    /* Assisted snapshot/reset boundary is one transaction across BOTH pools.
     * A forced marker failure must restore prior anchors, marker, and rows. */
    NK_CHECK("bounded genesis replay seeds explicit complete control",
             test_complete_genesis_shielded_replay(db));
    NK_CHECK("general reset cannot publish marker zero",
             !shielded_history_reset_to_boundary(db, 0) &&
             nk_all_history_markers_are(db, 0));
    NK_CHECK("combined reset control row added",
             nullifier_kv_add(db, n1, NULLIFIER_POOL_SAPLING, 7));
    NK_CHECK("combined reset failure trigger installs",
             sqlite3_exec(db,
                 "CREATE TRIGGER fail_nf_reset_marker BEFORE INSERT ON progress_meta "
                 "WHEN NEW.key='nullifier_kv.activation_cursor' BEGIN "
                 "SELECT RAISE(ABORT,'reset marker refused'); END",
                 NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("combined reset marker failure rolls back",
             !shielded_history_reset_to_boundary(db, 42));
    bool retained = false;
    NK_CHECK("combined reset rollback retains nullifier row",
             nullifier_kv_get(db, n1, NULLIFIER_POOL_SAPLING,
                              &retained, NULL) && retained);
    int64_t sprout_cursor = -1, sapling_cursor = -1;
    bool sprout_found = false, sapling_found = false;
    NK_CHECK("combined reset rollback retains anchor cursors",
             anchor_kv_activation_cursor(db, ANCHOR_POOL_SPROUT,
                                         &sprout_cursor, &sprout_found) &&
             anchor_kv_activation_cursor(db, ANCHOR_POOL_SAPLING,
                                         &sapling_cursor, &sapling_found) &&
             sprout_found && sapling_found &&
             sprout_cursor == 0 && sapling_cursor == 0 &&
             nk_marker_is(db, "0"));
    NK_CHECK("combined reset failure trigger drops",
             sqlite3_exec(db, "DROP TRIGGER fail_nf_reset_marker",
                          NULL, NULL, NULL) == SQLITE_OK);
    return failures;
}

static int nk_full_replay_publishes_atomically(sqlite3 *db, uint8_t n1[32])
{
    int failures = 0;
    const int64_t replay_target = 2;
    const int64_t replay_boundary = replay_target + 1;
    NK_CHECK("full replay starts all components positive/incomplete",
             shielded_history_begin_full_replay(db, replay_target) &&
             nk_all_history_markers_are(db, replay_boundary));
    NK_CHECK("full replay row inserted while marker remains positive",
             nullifier_kv_add(db, n1, NULLIFIER_POOL_SAPLING, 7));
    NK_CHECK("premature completion before genesis-to-target refuses",
             !shielded_history_publish_full_replay_complete(
                 db, replay_target) &&
             nk_all_history_markers_are(db, replay_boundary));
    NK_CHECK("partial replay advances genesis only",
             nk_replay_advance(db, 0, replay_target));
    NK_CHECK("partial replay still reports every component incomplete",
             nk_all_history_markers_are(db, replay_boundary));
    NK_CHECK("out-of-order replay advance refuses",
             !nk_replay_advance(db, 2, replay_target) &&
             nk_all_history_markers_are(db, replay_boundary));
    NK_CHECK("bounded replay reaches target in exact order",
             nk_replay_advance(db, 1, replay_target) &&
             nk_replay_advance(db, 2, replay_target));
    NK_CHECK("completion failure trigger installs",
             sqlite3_exec(db,
                 "CREATE TRIGGER fail_nf_complete BEFORE INSERT ON progress_meta "
                 "WHEN NEW.key='nullifier_kv.activation_cursor' BEGIN "
                 "SELECT RAISE(ABORT,'completion refused'); END",
                 NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("failed completion keeps history incomplete",
             !shielded_history_publish_full_replay_complete(
                 db, replay_target) &&
             nk_all_history_markers_are(db, replay_boundary));
    bool retained = false;
    NK_CHECK("failed completion preserves rebuilt rows",
             nullifier_kv_get(db, n1, NULLIFIER_POOL_SAPLING,
                              &retained, NULL) && retained);
    NK_CHECK("completion failure trigger drops",
             sqlite3_exec(db, "DROP TRIGGER fail_nf_complete",
                          NULL, NULL, NULL) == SQLITE_OK);
    NK_CHECK("successful full replay atomically publishes all three zeros",
             shielded_history_publish_full_replay_complete(
                 db, replay_target) &&
             nk_all_history_markers_are(db, 0));
    retained = false;
    NK_CHECK("completion publication does not clear rebuilt rows",
             nullifier_kv_get(db, n1, NULLIFIER_POOL_SAPLING,
                              &retained, NULL) && retained);
    NK_CHECK("malformed activation marker installs",
             progress_meta_set(db, "nullifier_kv.activation_cursor",
                               "junk", 4));
    {
        int64_t cursor = 0;
        bool found = true;
        NK_CHECK("malformed activation marker fails closed",
                 !nullifier_kv_activation_cursor(db, &cursor, &found) &&
                 !found);
    }
    return failures;
}

static int nk_anchor_reset_primitives_pin_cursors(sqlite3 *db)
{
    int failures = 0;
    /* anchor_kv reset primitives: two typed entry points, same tables and
     * rows cleared, differing only in the adoption cursor and so in how a
     * later missing root is classified. Pins cursor value and classification. */
    NK_CHECK("mark_complete stamps both anchor cursors zero",
             anchor_kv_reset_mark_complete_in_tx(db) &&
             ak_both_anchor_cursors_are(db, 0));
    {
        /* Complete (from-genesis) history: the empty sapling table resolves to
         * the protocol-empty frontier as FOUND, so an output-only fold proceeds. */
        struct incremental_merkle_tree t;
        NK_CHECK("complete history: empty sapling table folds forward (FOUND)",
                 anchor_kv_latest_tree(db, ANCHOR_POOL_SAPLING, &t, NULL, NULL)
                     == ANCHOR_KV_FOUND);
    }
    NK_CHECK("mark_empty_below stamps both anchor cursors at N",
             anchor_kv_reset_mark_empty_below_in_tx(db, 4242) &&
             ak_both_anchor_cursors_are(db, 4242));
    {
        /* Empty-below-N history: the same empty sapling table now fails closed
         * as HISTORY_INCOMPLETE (the wedge blocker), never a false empty root. */
        struct incremental_merkle_tree t;
        NK_CHECK("empty-below history: empty sapling table fails closed "
                 "(HISTORY_INCOMPLETE)",
                 anchor_kv_latest_tree(db, ANCHOR_POOL_SAPLING, &t, NULL, NULL)
                     == ANCHOR_KV_HISTORY_INCOMPLETE);
    }
    /* A negative below-height is refused; zero is accepted and behaves as
     * mark_complete. */
    NK_CHECK("mark_empty_below refuses a negative height",
             !anchor_kv_reset_mark_empty_below_in_tx(db, -1));
    NK_CHECK("mark_empty_below(0) is equivalent to mark_complete",
             anchor_kv_reset_mark_empty_below_in_tx(db, 0) &&
             ak_both_anchor_cursors_are(db, 0));
    return failures;
}

static int nk_nullifier_reset_mark_complete_pins_cursor(sqlite3 *db)
{
    int failures = 0;
    /* nullifier_kv reset primitives: two typed entry points that differ only
     * in the adoption cursor stamped, and so in whether a pre-activation
     * nullifier can be proven fresh. Pins the DELETE, the cursor value, and
     * the classification it drives. */
    uint8_t rc[32];
    nk_nf(rc, 0x5E);
    NK_CHECK("reset control row present",
             nullifier_kv_add(db, rc, NULLIFIER_POOL_SAPLING, 9) &&
             nk_count(db) > 0);
    NK_CHECK("mark_complete clears the set and stamps cursor zero",
             nk_reset_complete_tx(db) && nk_count(db) == 0 &&
             nk_marker_is(db, "0"));
    {
        /* Complete (from-genesis) history: the durable cursor reads explicit
         * zero, so no pre-activation nullifier prefix is claimed unknown. */
        int64_t cursor = -1;
        bool found = false;
        NK_CHECK("complete history: activation cursor reads explicit zero",
                 nullifier_kv_activation_cursor(db, &cursor, &found) &&
                 found && cursor == 0);
    }
    return failures;
}

static int nk_nullifier_reset_mark_empty_below_pins_cursor(sqlite3 *db)
{
    int failures = 0;
    uint8_t rc[32];
    nk_nf(rc, 0x5E);
    NK_CHECK("mark_empty_below clears the set and stamps cursor N",
             nullifier_kv_add(db, rc, NULLIFIER_POOL_SAPLING, 9) &&
             nk_reset_empty_below_tx(db, 4242) && nk_count(db) == 0 &&
             nk_marker_is(db, "4242"));
    {
        /* Empty-below-N history: the durable cursor reads the positive gap
         * boundary — the marker class the reducer fails closed on until a
         * body replay backfills [0, N). */
        int64_t cursor = -1;
        bool found = false;
        NK_CHECK("empty-below history: activation cursor reads positive N",
                 nullifier_kv_activation_cursor(db, &cursor, &found) &&
                 found && cursor == 4242);
    }
    /* A negative below-height is refused; zero is accepted and behaves as
     * mark_complete. */
    NK_CHECK("mark_empty_below refuses a negative height",
             !nk_reset_empty_below_tx(db, -1));
    NK_CHECK("mark_empty_below(0) is equivalent to mark_complete",
             nk_reset_empty_below_tx(db, 0) && nk_marker_is(db, "0"));
    return failures;
}

static bool nk_coverage_read(sqlite3 *db, const uint8_t genesis[32],
    const uint8_t block[32], int height, bool expected)
{
    bool matches = false;
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK)
        return false;
    bool ok = nullifier_kv_ironwood_coverage_matches(db, genesis, height,
        block, &matches);
    return sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK &&
        ok && matches == expected;
}

/* The arbitrary hashes are isolated storage vectors, not chain authority. */
static int nk_coverage_cold_reopen(const char *dir)
{
    int failures = 0;
    uint8_t genesis[32] = {0xa1}, wrong_genesis[32] = {0xa2};
    uint8_t block[32] = {0xb2}, nf[32] = {0xc3};
    sqlite3 *db = progress_store_db();
    NK_CHECK("coverage record committed", sqlite3_exec(db, "BEGIN IMMEDIATE",
        NULL, NULL, NULL) == SQLITE_OK &&
        nullifier_kv_ironwood_coverage_write_in_tx(db, genesis, 3, block) &&
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK);
    progress_store_close();
    NK_CHECK("coverage store reopens", progress_store_open(dir));
    db = progress_store_db();
    NK_CHECK("coverage survives cold reopen", nk_coverage_read(db, genesis,
        block, 3, true));
    NK_CHECK("coverage rejects wrong height", nk_coverage_read(db, genesis,
        block, 4, false));
    NK_CHECK("coverage rejects wrong genesis", nk_coverage_read(db, wrong_genesis,
        block, 3, false));
    int old_limit = sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 16);
    bool refused = !nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, 4);
    (void)sqlite3_limit(db, SQLITE_LIMIT_LENGTH, old_limit);
    bool absent = true;
    NK_CHECK("failed standalone insertion preserves coverage and set", refused &&
        nk_coverage_read(db, genesis, block, 3, true) &&
        nullifier_kv_get(db, nf, NULLIFIER_POOL_IRONWOOD, &absent, NULL) && !absent);
    NK_CHECK("standalone Ironwood insertion commits", nullifier_kv_add(db, nf,
        NULLIFIER_POOL_IRONWOOD, 4));
    progress_store_close();
    NK_CHECK("mutated store reopens", progress_store_open(dir));
    db = progress_store_db();
    bool found = false;
    NK_CHECK("standalone mutation durably invalidates coverage",
        nk_coverage_read(db, genesis, block, 3, false) &&
        nullifier_kv_get(db, nf, NULLIFIER_POOL_IRONWOOD, &found, NULL) && found);
    return failures;
}

int test_nullifier_kv(void);
int test_nullifier_kv(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "nullifier_kv", "main");

    NK_CHECK("progress_store opens", progress_store_open(dir));
    sqlite3 *db = progress_store_db();
    NK_CHECK("db handle", db != NULL);

    failures += nk_first_adoption_is_atomic(db);
    failures += nk_precreated_table_adoption_is_conservative(db);

    uint8_t n1[32];
    nk_nf(n1, 0x11);

    failures += nk_add_get_roundtrip_and_pool_separation(db, n1);
    failures += nk_row_count_reports_each_pool(db);
    failures += nk_ironwood_namespace(db, n1);
    failures += nk_readd_replaces_height(db, n1);
    failures += nk_delete_range_bounds_are_inclusive(db);
    failures += nk_combined_reset_boundary_rolls_back(db, n1);
    failures += nk_full_replay_publishes_atomically(db, n1);
    failures += nk_anchor_reset_primitives_pin_cursors(db);
    failures += nk_nullifier_reset_mark_complete_pins_cursor(db);
    failures += nk_nullifier_reset_mark_empty_below_pins_cursor(db);

    failures += nk_replay_status_cases(db);
    failures += nk_coverage_cold_reopen(dir);
    progress_store_close();
    test_cleanup_tmpdir(dir);
    return failures;
}
