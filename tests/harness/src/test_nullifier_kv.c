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

#include "chain/chainparams.h"
#include "jobs/utxo_apply_delta.h"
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

static bool nk_exec(sqlite3 *db, const char *sql)
{
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static void nk_delta_hash(struct uint256 *hash, uint8_t tag)
{
    memset(hash, 0, sizeof(*hash));
    hash->data[0] = tag;
}

static bool nk_delta_persist(sqlite3 *db, int height, uint8_t tag)
{
    struct uint256 hash;
    struct delta_summary summary = {0};
    nk_delta_hash(&hash, tag);
    return utxo_apply_delta_persist(db, height, &hash, &summary);
}

static bool nk_delta_coverage_is(sqlite3 *db, int height, int expected)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT ironwood_nf_covered FROM utxo_apply_delta WHERE height=?",
            -1, &s, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(s, 1, height);
    bool ok = sqlite3_step(s) == SQLITE_ROW;
    if (ok) {
        int type = sqlite3_column_type(s, 0);
        ok = expected < 0 ? type == SQLITE_NULL
            : type == SQLITE_INTEGER && sqlite3_column_int64(s, 0) == expected;
    }
    sqlite3_finalize(s);
    return ok;
}

static bool nk_delta_cover_tx(sqlite3 *db, const uint8_t genesis[32],
                              int height, uint8_t tag)
{
    struct uint256 hash;
    nk_delta_hash(&hash, tag);
    bool ok = nk_exec(db, "BEGIN IMMEDIATE") &&
        utxo_apply_delta_ironwood_cover_in_tx(db, genesis, height, &hash) &&
        nk_exec(db, "COMMIT");
    if (!sqlite3_get_autocommit(db))
        (void)nk_exec(db, "ROLLBACK");
    return ok;
}

static bool nk_coverage_write_tx(sqlite3 *db, const uint8_t genesis[32],
                                 int height, uint8_t tag)
{
    struct uint256 hash;
    nk_delta_hash(&hash, tag);
    bool ok = nk_exec(db, "BEGIN IMMEDIATE") &&
        nullifier_kv_ironwood_coverage_write_in_tx(db, genesis, height,
                                                   hash.data) &&
        nk_exec(db, "COMMIT");
    if (!sqlite3_get_autocommit(db))
        (void)nk_exec(db, "ROLLBACK");
    return ok;
}

static bool nk_delta_fixture(sqlite3 *db)
{
    return nk_exec(db, "DROP TABLE IF EXISTS utxo_apply_log;"
                       "DROP TABLE IF EXISTS utxo_apply_delta;"
                       "DELETE FROM nullifiers;"
                       "CREATE TABLE utxo_apply_log("
                       "height INTEGER PRIMARY KEY,ok INTEGER);") &&
        progress_meta_delete(db, "nullifier_kv.ironwood_coverage") &&
        utxo_apply_ensure_delta_schema(db);
}

static bool nk_delta_fixture_open(sqlite3 **db)
{
    *db = NULL;
    return sqlite3_open(":memory:", db) == SQLITE_OK &&
        progress_meta_table_ensure(*db) && nullifier_kv_ensure_schema(*db) &&
        nk_delta_fixture(*db);
}

static int nk_delta_migration_and_replacement(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    uint8_t genesis[32] = {0x61};
    struct uint256 zero = {0}, wrong;
    nk_delta_hash(&wrong, 0x62);
    NK_CHECK("delta coverage fixture opens", sqlite3_open(":memory:", &db) ==
        SQLITE_OK && progress_meta_table_ensure(db) &&
        nullifier_kv_ensure_schema(db));
    NK_CHECK("old delta schema installs", nk_exec(db,
        "CREATE TABLE utxo_apply_delta(height INTEGER PRIMARY KEY,"
        "branch_hash BLOB NOT NULL,spent_blob BLOB NOT NULL,"
        "added_blob BLOB NOT NULL);"
        "INSERT INTO utxo_apply_delta VALUES(10,zeroblob(32),x'',x'');"));
    NK_CHECK("delta migration is idempotent",
        utxo_apply_ensure_delta_schema(db) &&
        utxo_apply_ensure_delta_schema(db));
    NK_CHECK("old delta row gains no authorization",
        nk_delta_coverage_is(db, 10, -1));
    NK_CHECK("replacement control gains coverage", nk_exec(db,
        "UPDATE utxo_apply_delta SET ironwood_nf_covered=1 WHERE height=10"));
    NK_CHECK("replacement delta persists", nk_delta_persist(db, 10, 0));
    NK_CHECK("replacement explicitly clears inherited coverage",
        nk_delta_coverage_is(db, 10, -1));
    NK_CHECK("wrong branch cannot acquire coverage",
        nk_exec(db, "BEGIN IMMEDIATE") &&
        !utxo_apply_delta_ironwood_cover_in_tx(db, genesis, 10, &wrong) &&
        nk_exec(db, "ROLLBACK") &&
        nk_coverage_read(db, genesis, zero.data, 10, false));
    NK_CHECK("missing delta cannot acquire coverage",
        !nk_delta_cover_tx(db, genesis, 11, 0) &&
        nk_delta_coverage_is(db, 10, -1));
    NK_CHECK("exact delta acquires per-height and global coverage",
        nk_delta_cover_tx(db, genesis, 10, 0) &&
        nk_delta_coverage_is(db, 10, 1) &&
        nk_coverage_read(db, genesis, zero.data, 10, true));
    NK_CHECK("clear coverage before injected failure", nk_exec(db,
        "UPDATE utxo_apply_delta SET ironwood_nf_covered=NULL WHERE height=10") &&
        progress_meta_delete(db, "nullifier_kv.ironwood_coverage"));
    NK_CHECK("coverage failure trigger installs", nk_exec(db,
        "CREATE TRIGGER fail_delta_coverage BEFORE INSERT ON progress_meta "
        "WHEN NEW.key='nullifier_kv.ironwood_coverage' BEGIN "
        "SELECT RAISE(ABORT,'coverage refused'); END"));
    NK_CHECK("marker failure is rolled back with per-height coverage",
        nk_exec(db, "BEGIN IMMEDIATE") &&
        !utxo_apply_delta_ironwood_cover_in_tx(db, genesis, 10, &zero) &&
        nk_exec(db, "ROLLBACK") && nk_delta_coverage_is(db, 10, -1) &&
        nk_coverage_read(db, genesis, zero.data, 10, false));
    NK_CHECK("coverage failure trigger drops",
        nk_exec(db, "DROP TRIGGER fail_delta_coverage"));
    NK_CHECK("delta migration fixture closes", sqlite3_close(db) == SQLITE_OK);
    return failures;
}

static int nk_delta_legacy_mutation(sqlite3 *db)
{
    int failures = 0;
    uint8_t nf[32];
    nk_nf(nf, 0x72);
    NK_CHECK("drop delta history for legacy mutation", nk_exec(db,
        "DROP TABLE utxo_apply_delta"));
    NK_CHECK("missing delta table does not fail Ironwood add",
        nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, 4));
    NK_CHECK("missing delta table does not fail range delete",
        nullifier_kv_delete_range(db, 4, 4));
    NK_CHECK("missing delta table does not fail reset",
        nk_reset_complete_tx(db));
    NK_CHECK("old delta schema installs for direct mutation", nk_exec(db,
        "CREATE TABLE utxo_apply_delta(height INTEGER PRIMARY KEY,"
        "branch_hash BLOB NOT NULL,spent_blob BLOB NOT NULL,"
        "added_blob BLOB NOT NULL)"));
    NK_CHECK("old delta column absence does not fail Ironwood add",
        nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, 5));
    NK_CHECK("old delta column absence does not fail range delete",
        nullifier_kv_delete_range(db, 5, 5));
    NK_CHECK("old delta column absence does not fail reset",
        nk_reset_complete_tx(db));
    return failures;
}

static int nk_delta_full_reset(sqlite3 *db, const uint8_t genesis[32])
{
    int failures = 0;
    NK_CHECK("reset coverage reseeds",
        nk_delta_cover_tx(db, genesis, 9, 9) &&
        nk_delta_cover_tx(db, genesis, 10, 10) &&
        nk_delta_cover_tx(db, genesis, 12, 12));
    NK_CHECK("full reset clears every per-height authorization",
        nk_reset_complete_tx(db) && nk_delta_coverage_is(db, 9, -1) &&
        nk_delta_coverage_is(db, 10, -1) &&
        nk_delta_coverage_is(db, 12, -1));
    return failures;
}

static int nk_delta_direct_mutation(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    uint8_t genesis[32] = {0x71}, nf[32];
    NK_CHECK("direct mutation fixture opens", nk_delta_fixture_open(&db));
    for (int h = 9; h <= 12; h += h == 10 ? 2 : 1)
        NK_CHECK("direct mutation delta persists", nk_delta_persist(db, h,
            (uint8_t)h));
    NK_CHECK("direct mutation coverage seeds",
        nk_delta_cover_tx(db, genesis, 9, 9) &&
        nk_delta_cover_tx(db, genesis, 10, 10) &&
        nk_delta_cover_tx(db, genesis, 12, 12));
    nk_nf(nf, 0x72);
    NK_CHECK("direct add invalidates at and above its height",
        nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, 10) &&
        nk_delta_coverage_is(db, 9, 1) &&
        nk_delta_coverage_is(db, 10, -1) &&
        nk_delta_coverage_is(db, 12, -1) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){12}, 12, false));
    NK_CHECK("delete-range coverage reseeds",
        nk_delta_cover_tx(db, genesis, 10, 10) &&
        nk_delta_cover_tx(db, genesis, 12, 12));
    NK_CHECK("delete range invalidates at and above first height",
        nullifier_kv_delete_range(db, 10, 10) &&
        nk_delta_coverage_is(db, 9, 1) &&
        nk_delta_coverage_is(db, 10, -1) &&
        nk_delta_coverage_is(db, 12, -1));
    failures += nk_delta_full_reset(db, genesis);
    failures += nk_delta_legacy_mutation(db);
    NK_CHECK("direct mutation fixture closes", sqlite3_close(db) == SQLITE_OK);
    return failures;
}

static bool nk_rewind_seed(sqlite3 *db, int last, bool cover_suffix,
                           const uint8_t genesis[32])
{
    for (int h = 10; h <= last; h++) {
        if (!nk_delta_persist(db, h, (uint8_t)h))
            return false;
        if (h > 10) {
            uint8_t nf[32];
            nk_nf(nf, (uint8_t)(0x80 + h));
            if (!nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, h))
                return false;
        }
    }
    if (!nk_delta_cover_tx(db, genesis, 10, 10))
        return false;
    if (cover_suffix) {
        for (int h = 11; h <= last; h++)
            if (!nk_delta_cover_tx(db, genesis, h, (uint8_t)h))
                return false;
    }
    return true;
}

static bool nk_ironwood_tag_absent(sqlite3 *db, uint8_t tag)
{
    uint8_t nf[32];
    bool found = true;
    nk_nf(nf, tag);
    return nullifier_kv_get(db, nf, NULLIFIER_POOL_IRONWOOD, &found, NULL) &&
        !found;
}

static bool nk_ironwood_tag_present(sqlite3 *db, uint8_t tag)
{
    uint8_t nf[32];
    bool found = false;
    nk_nf(nf, tag);
    return nullifier_kv_get(db, nf, NULLIFIER_POOL_IRONWOOD, &found, NULL) &&
        found;
}

static int nk_rewind_parent_and_mutation(sqlite3 *db,
    const uint8_t genesis[32])
{
    int failures = 0;
    uint8_t nf[32];
    NK_CHECK("exact parent rewind fixture seeds",
        nk_rewind_seed(db, 11, true, genesis));
    NK_CHECK("nonempty rewind restores immediate retained parent",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, true) &&
        nk_ironwood_tag_absent(db, 0x8b));
    NK_CHECK("abandoned-tip fixture resets", nk_delta_fixture(db) &&
        nk_rewind_seed(db, 11, true, genesis) && nk_exec(db,
        "UPDATE utxo_apply_delta SET ironwood_nf_covered=NULL WHERE height=10"));
    NK_CHECK("abandoned tip alone does not authorize parent",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){11}, 11, false));
    for (int mutation_h = 9; mutation_h <= 10; mutation_h++) {
        NK_CHECK("direct-parent mutation fixture resets", nk_delta_fixture(db) &&
            nk_rewind_seed(db, 11, false, genesis));
        nk_nf(nf, (uint8_t)(0x90 + mutation_h));
        NK_CHECK("direct mutation at or below parent commits",
            nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, mutation_h));
        NK_CHECK("direct mutation at or below parent prevents restore",
            utxo_apply_delete_rows_above(db, 11, 11) &&
            nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, false));
    }
    return failures;
}

static int nk_rewind_future_and_reset(sqlite3 *db, const uint8_t genesis[32])
{
    int failures = 0;
    NK_CHECK("surviving-future fixture resets", nk_delta_fixture(db) &&
        nk_rewind_seed(db, 12, false, genesis));
    NK_CHECK("surviving future Ironwood row prevents restore",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_ironwood_tag_present(db, 0x8c) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, false));
    NK_CHECK("fully deleted suffix fixture resets", nk_delta_fixture(db) &&
        nk_rewind_seed(db, 12, false, genesis));
    NK_CHECK("raw rewind deleting all future rows permits parent restore",
        utxo_apply_delete_rows_above(db, 11, 12) &&
        nk_ironwood_tag_absent(db, 0x8b) &&
        nk_ironwood_tag_absent(db, 0x8c) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, true));
    NK_CHECK("inverted-range fixture resets", nk_delta_fixture(db) &&
        nk_rewind_seed(db, 11, false, genesis));
    NK_CHECK("inverted range refuses without deletion or new restoration",
        !utxo_apply_delete_rows_above(db, 12, 11) &&
        nk_ironwood_tag_present(db, 0x8b) &&
        nk_delta_coverage_is(db, 10, 1) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, true));
    NK_CHECK("reset-refusal fixture resets", nk_delta_fixture(db) &&
        nk_rewind_seed(db, 11, false, genesis) && nk_reset_complete_tx(db));
    NK_CHECK("full reset prevents later rewind restoration",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, false));
    return failures;
}

static int nk_rewind_rollback(sqlite3 *db, const uint8_t genesis[32])
{
    int failures = 0;
    NK_CHECK("rewind rollback fixture resets",
        chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD) &&
        nk_delta_fixture(db) && nk_rewind_seed(db, 11, true, genesis) && nk_exec(db,
        "CREATE TRIGGER fail_rewind_coverage BEFORE INSERT ON progress_meta "
        "WHEN NEW.key='nullifier_kv.ironwood_coverage' BEGIN "
        "SELECT RAISE(ABORT,'rewind coverage refused'); END"));
    NK_CHECK("failed marker restoration rolls back the entire raw rewind",
        !utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_ironwood_tag_present(db, 0x8b) &&
        nk_delta_coverage_is(db, 11, 1) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){11}, 11, true));
    NK_CHECK("rewind failure trigger drops",
        nk_exec(db, "DROP TRIGGER fail_rewind_coverage"));
    return failures;
}

static int nk_deny_pragma(void *user, int action, const char *arg1,
    const char *arg2, const char *arg3, const char *arg4)
{
    (void)user;
    (void)arg1;
    (void)arg2;
    (void)arg3;
    (void)arg4;
    return action == SQLITE_PRAGMA ? SQLITE_DENY : SQLITE_OK;
}

static int nk_rewind_schema_probe_failure(sqlite3 *db,
    const uint8_t genesis[32])
{
    int failures = 0;
    uint8_t nf[32];
    nk_nf(nf, 0xa0);
    NK_CHECK("schema probe fault fixture seeds future row",
        nk_delta_fixture(db) && nk_rewind_seed(db, 12, true, genesis));
    NK_CHECK("schema probe fault installs",
        sqlite3_set_authorizer(db, nk_deny_pragma, NULL) == SQLITE_OK);
    NK_CHECK("schema probe failure rolls back direct mutation",
        !nullifier_kv_add(db, nf, NULLIFIER_POOL_IRONWOOD, 10) &&
        nk_ironwood_tag_absent(db, 0xa0) &&
        nk_delta_coverage_is(db, 10, 1) &&
        nk_delta_coverage_is(db, 11, 1) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){12}, 12, true));
    NK_CHECK("schema probe fault clears",
        sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK);
    NK_CHECK("healthy rewind keeps future-row restoration forbidden",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_ironwood_tag_absent(db, 0x8b) &&
        nk_ironwood_tag_present(db, 0x8c) &&
        nk_delta_coverage_is(db, 10, 1) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, false));
    return failures;
}

static int nk_rewind_profiles_and_rollback(sqlite3 *db,
    const uint8_t genesis[32])
{
    int failures = 0;
    NK_CHECK("old-rewind fixture resets", nk_delta_fixture(db) && nk_exec(db,
        "DROP TABLE utxo_apply_delta;"
        "CREATE TABLE utxo_apply_delta(height INTEGER PRIMARY KEY,"
        "branch_hash BLOB NOT NULL,spent_blob BLOB NOT NULL,"
        "added_blob BLOB NOT NULL);"
        "INSERT INTO utxo_apply_delta VALUES(10,zeroblob(32),x'',x'');") &&
        nk_coverage_write_tx(db, genesis, 10, 0));
    NK_CHECK("old unmigrated rewind leaves coverage absent",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){0}, 10, false));
    NK_CHECK("unsupported-chain fixture resets", nk_delta_fixture(db) &&
        nk_rewind_seed(db, 11, false, genesis));
    chain_params_select(CHAIN_REGTEST);
    NK_CHECK("unsupported selected chain prevents restore",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_coverage_read(db, genesis, (uint8_t[32]){10}, 10, false));
    NK_CHECK("rewind reselects registered Ironwood descriptor",
        chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    const struct chain_research_descriptor *release2 =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    uint8_t release_genesis[32] = {0};
    if (release2)
        memcpy(release_genesis, release2->chain->consensus.hashGenesisBlock.data, 32);
    NK_CHECK("release2 fixture selects registered descriptor", release2 &&
        chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2) &&
        nk_delta_fixture(db) && nk_rewind_seed(db, 11, false, release_genesis));
    NK_CHECK("registered release2 descriptor permits exact parent restore",
        utxo_apply_delete_rows_above(db, 11, 11) &&
        nk_coverage_read(db, release_genesis, (uint8_t[32]){10}, 10, true));
    failures += nk_rewind_rollback(db, genesis);
    return failures;
}

static int nk_delta_rewind_restoration(void)
{
    int failures = 0;
    sqlite3 *db = NULL;
    uint8_t genesis[32];
    const struct chain_research_descriptor *profile =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    if (!profile) {
        NK_CHECK("registered Ironwood profile exists", false);
        return failures;
    }
    NK_CHECK("rewind selects registered Ironwood rehearsal",
        chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    memcpy(genesis, profile->chain->consensus.hashGenesisBlock.data, 32);
    NK_CHECK("rewind fixture opens", nk_delta_fixture_open(&db));
    failures += nk_rewind_parent_and_mutation(db, genesis);
    failures += nk_rewind_future_and_reset(db, genesis);
    failures += nk_rewind_profiles_and_rollback(db, genesis);
    failures += nk_rewind_schema_probe_failure(db, genesis);
    NK_CHECK("rewind fixture closes", sqlite3_close(db) == SQLITE_OK);
    chain_params_select(CHAIN_REGTEST);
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
    failures += nk_delta_migration_and_replacement();
    failures += nk_delta_direct_mutation();
    failures += nk_delta_rewind_restoration();
    progress_store_close();
    test_cleanup_tmpdir(dir);
    return failures;
}
