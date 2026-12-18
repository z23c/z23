/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_repair_marker — unit tests for the consolidated repair_marker table:
 * note/have/forget, payload roundtrip + truncation, gc_below, the raise-only
 * progress_meta_raise_u64_in_tx primitive, and the one-time progress_meta
 * migration (correctness + idempotency + convergence on a half-migrated store,
 * plus preservation of out-of-scope keys). */

#include "test/test_core.h"

#include "core/uint256.h"
#include "storage/progress_store.h"
#include "storage/repair_marker.h"

#include <sqlite3.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define RM_CHECK(name, expr) do {                                      \
    if (expr) { printf("  repair_marker: %s... OK\n", (name)); }        \
    else { printf("  repair_marker: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* A distinct deterministic 32-byte hash for seed g. */
static void rm_hash(int g, uint8_t out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(g * 7 + i + 3);
}

/* Wrap the raise-only _in_tx primitive in its own BEGIN IMMEDIATE/COMMIT,
 * exactly as the tip_finalize anchor txn does. */
static bool rm_raise(sqlite3 *db, const char *key, uint64_t v,
                     bool *raised, uint64_t *winner)
{
    progress_store_tx_lock();
    bool ok = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
    if (ok)
        ok = progress_meta_raise_u64_in_tx(db, key, v, raised, winner);
    sqlite3_exec(db, ok ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL);
    progress_store_tx_unlock();
    return ok;
}

static bool rm_meta_present(sqlite3 *db, const char *key)
{
    uint8_t buf[128];
    size_t len = 0;
    bool found = false;
    return progress_meta_get(db, key, buf, sizeof(buf), &len, &found) && found;
}

/* A legacy key whose height does not fit int64_t stays put and is never
 * migrated as a clamped INT64_MAX marker. */
static int rm_check_overflow_key(sqlite3 *db, const char *key,
                                 const uint8_t hash[32], bool seeded)
{
    int failures = 0;
    bool have = true;
    RM_CHECK("overflow legacy key preserved",
             seeded && rm_meta_present(db, key));
    RM_CHECK("overflow legacy key not migrated",
             repair_marker_have(db, REPAIR_MARKER_KIND_COIN_BACKFILL_REFUSED,
                                INT64_MAX, hash, &have, NULL, 0, NULL) &&
             !have);
    return failures;
}

struct rm_legacy_fix {
    struct uint256 u;
    char k_ref[192];
    char k_rf[192];
    char k_uo[192];
    char k_scan[192];
    char k_rounds[192];
    char k_overflow[192];
    char k_outpoint[200];
    uint8_t scanblob[72];
    bool overflow_seeded;
};

static int rm_check_presence(sqlite3 *db, const uint8_t h1[32],
                             const uint8_t h2[32])
{
    int failures = 0;
    bool have = false;
    /* ── presence note / have / forget ── */
    RM_CHECK("note presence", repair_marker_note(db, "k.a", 100, h1, NULL, 0));
    RM_CHECK("have present",
             repair_marker_have(db, "k.a", 100, h1, &have, NULL, 0, NULL) &&
             have);
    RM_CHECK("other height absent",
             repair_marker_have(db, "k.a", 101, h1, &have, NULL, 0, NULL) &&
             !have);
    RM_CHECK("other hash absent",
             repair_marker_have(db, "k.a", 100, h2, &have, NULL, 0, NULL) &&
             !have);
    RM_CHECK("other kind absent",
             repair_marker_have(db, "k.b", 100, h1, &have, NULL, 0, NULL) &&
             !have);
    RM_CHECK("forget", repair_marker_forget(db, "k.a", 100, h1));
    RM_CHECK("gone after forget",
             repair_marker_have(db, "k.a", 100, h1, &have, NULL, 0, NULL) &&
             !have);
    RM_CHECK("forget missing is no-op ok",
             repair_marker_forget(db, "k.a", 100, h1));
    return failures;
}

static int rm_check_payload(sqlite3 *db, const uint8_t h1[32])
{
    int failures = 0;
    bool have = false;
    /* ── payload roundtrip + upsert + truncation ── */
    {
        uint8_t pay[5] = { 1, 2, 3, 4, 5 };
        uint8_t out[16] = {0};
        size_t plen = 0;
        RM_CHECK("note payload", repair_marker_note(db, "k.p", 7, h1, pay, 5));
        RM_CHECK("have payload",
                 repair_marker_have(db, "k.p", 7, h1, &have, out, sizeof(out),
                                    &plen) &&
                 have && plen == 5 && memcmp(out, pay, 5) == 0);
        uint8_t pay2[3] = { 9, 9, 9 };
        RM_CHECK("upsert payload", repair_marker_note(db, "k.p", 7, h1, pay2, 3));
        memset(out, 0, sizeof(out));
        RM_CHECK("payload replaced on upsert",
                 repair_marker_have(db, "k.p", 7, h1, &have, out, sizeof(out),
                                    &plen) &&
                 have && plen == 3 && memcmp(out, pay2, 3) == 0);
        uint8_t small[2] = {0};
        RM_CHECK("truncation reports full stored length",
                 repair_marker_have(db, "k.p", 7, h1, &have, small, sizeof(small),
                                    &plen) &&
                 have && plen == 3 && small[0] == 9 && small[1] == 9);
    }
    return failures;
}

static int rm_check_gc_below(sqlite3 *db, const uint8_t h1[32])
{
    int failures = 0;
    bool have = false;
    /* ── gc_below ── */
    {
        for (int hgt = 10; hgt <= 40; hgt += 10)
            (void)repair_marker_note(db, "k.g", hgt, h1, NULL, 0);
        int del = repair_marker_gc_below(db, "k.g", 25);
        RM_CHECK("gc deletes strictly-below count", del == 2);
        RM_CHECK("gc kept at/above threshold (30)",
                 repair_marker_have(db, "k.g", 30, h1, &have, NULL, 0, NULL) &&
                 have);
        RM_CHECK("gc removed below threshold (20)",
                 repair_marker_have(db, "k.g", 20, h1, &have, NULL, 0, NULL) &&
                 !have);
        RM_CHECK("gc left other kind untouched",
                 repair_marker_have(db, "k.p", 7, h1, &have, NULL, 0, NULL) &&
                 have);
        RM_CHECK("gc with nothing below returns 0",
                 repair_marker_gc_below(db, "k.g", 0) == 0);
        RM_CHECK("gc bad input returns -1",
                 repair_marker_gc_below(db, NULL, 100) == -1);
    }
    return failures;
}

static int rm_check_raise_floor(sqlite3 *db)
{
    int failures = 0;
    /* ── raise-only u64 primitive ── */
    {
        bool raised = false;
        uint64_t winner = 0;
        RM_CHECK("raise absent writes",
                 rm_raise(db, "rk", 5, &raised, &winner) && raised &&
                 winner == 5);
        RM_CHECK("raise lower is no-op",
                 rm_raise(db, "rk", 3, &raised, &winner) && !raised &&
                 winner == 5);
        RM_CHECK("raise equal is no-op",
                 rm_raise(db, "rk", 5, &raised, &winner) && !raised &&
                 winner == 5);
        RM_CHECK("raise higher raises",
                 rm_raise(db, "rk", 9, &raised, &winner) && raised &&
                 winner == 9);
        /* Malformed floor (wrong length) fails closed, no side effect. */
        uint8_t four[4] = { 1, 2, 3, 4 };
        RM_CHECK("seed malformed floor", progress_meta_set(db, "rk2", four, 4));
        RM_CHECK("raise over malformed floor fails closed",
                 !rm_raise(db, "rk2", 100, &raised, &winner));
        uint8_t back[8] = {0};
        size_t bl = 0;
        bool found = false;
        RM_CHECK("malformed floor unchanged",
                 progress_meta_get(db, "rk2", back, sizeof(back), &bl, &found) &&
                 found && bl == 4);
    }
    return failures;
}

static int rm_seed_legacy_keys(sqlite3 *db, struct rm_legacy_fix *fx)
{
    int failures = 0;
    /* ── one-time migration from the four legacy progress_meta namespaces ── */
    rm_hash(9, fx->u.data);
    char hex[65];
    uint256_get_hex(&fx->u, hex);

    snprintf(fx->k_ref, sizeof(fx->k_ref), "coin_backfill.refused.%d.%s", 42,
             hex);
    snprintf(fx->k_rf, sizeof(fx->k_rf),
             "reducer_frontier.tipfin_backfill_repair.%d.%s", 50, hex);
    snprintf(fx->k_uo, sizeof(fx->k_uo),
             "utxo_apply.value_overflow_repair.%d.%s", 60, hex);
    snprintf(fx->k_scan, sizeof(fx->k_scan), "coin_backfill.scan.%d.%s", 70,
             hex);
    snprintf(fx->k_rounds, sizeof(fx->k_rounds), "coin_backfill.rounds.%d.%s",
             80, hex);
    snprintf(fx->k_overflow, sizeof(fx->k_overflow),
             "coin_backfill.refused.9223372036854775808.%s", hex);

    uint8_t one = 1;
    memset(fx->scanblob, 0xAB, sizeof(fx->scanblob));
    uint8_t rounds4[4] = { 3, 0, 0, 0 };
    uint8_t wit8[8] = { 5, 0, 0, 0, 1, 0, 0, 0 };

    /* Out-of-scope keys that MUST survive the migration untouched. */
    snprintf(fx->k_outpoint, sizeof(fx->k_outpoint),
             "utxo_apply.coin_backfill.outpoint.%s:0", hex);

    bool seeded =
        progress_meta_set(db, fx->k_ref, "spent:v2", 8) &&
        progress_meta_set(db, fx->k_rf, &one, 1) &&
        progress_meta_set(db, fx->k_uo, &one, 1) &&
        progress_meta_set(db, fx->k_scan, fx->scanblob, sizeof(fx->scanblob)) &&
        progress_meta_set(db, fx->k_rounds, rounds4, sizeof(rounds4)) &&
        progress_meta_set(db, "tipfin_backfill.progress", wit8, 8) &&
        progress_meta_set(db, fx->k_outpoint, &one, 1) &&
        progress_meta_set(db, "coins_applied_height", wit8, 8);
    RM_CHECK("seed legacy keys", seeded);
    fx->overflow_seeded = progress_meta_set(db, fx->k_overflow, &one, 1);
    return failures;
}

static int rm_check_migrated_kinds(sqlite3 *db, const struct rm_legacy_fix *fx)
{
    int failures = 0;
    bool have = false;
    uint8_t out[128];
    size_t plen = 0;

    RM_CHECK("migrate runs", repair_marker_migrate_from_progress_meta(db));

    RM_CHECK("refused migrated w/ payload",
             repair_marker_have(db, REPAIR_MARKER_KIND_COIN_BACKFILL_REFUSED,
                                42, fx->u.data, &have, out, sizeof(out), &plen) &&
             have && plen == 8 && memcmp(out, "spent:v2", 8) == 0);
    RM_CHECK("refused old key deleted", !rm_meta_present(db, fx->k_ref));

    failures += rm_check_overflow_key(db, fx->k_overflow, fx->u.data,
                                      fx->overflow_seeded);

    RM_CHECK("reducer_frontier repair migrated",
             repair_marker_have(db, REPAIR_MARKER_KIND_RF_TIPFIN_BACKFILL,
                                50, fx->u.data, &have, NULL, 0, NULL) && have);
    RM_CHECK("reducer_frontier old key deleted", !rm_meta_present(db, fx->k_rf));

    RM_CHECK("utxo value_overflow migrated",
             repair_marker_have(db, REPAIR_MARKER_KIND_UTXO_VALUE_OVERFLOW,
                                60, fx->u.data, &have, NULL, 0, NULL) && have);
    RM_CHECK("utxo old key deleted", !rm_meta_present(db, fx->k_uo));
    return failures;
}

static int rm_check_migrated_payloads(sqlite3 *db,
                                      const struct rm_legacy_fix *fx)
{
    int failures = 0;
    bool have = false;
    uint8_t out[128];
    size_t plen = 0;

    RM_CHECK("scan migrated w/ blob",
             repair_marker_have(db, REPAIR_MARKER_KIND_COIN_BACKFILL_SCAN,
                                70, fx->u.data, &have, out, sizeof(out), &plen) &&
             have && plen == sizeof(fx->scanblob) && out[0] == 0xAB);
    RM_CHECK("scan old key deleted", !rm_meta_present(db, fx->k_scan));

    RM_CHECK("rounds migrated w/ le32",
             repair_marker_have(db, REPAIR_MARKER_KIND_COIN_BACKFILL_ROUNDS,
                                80, fx->u.data, &have, out, sizeof(out), &plen) &&
             have && plen == 4 && out[0] == 3);
    RM_CHECK("rounds old key deleted", !rm_meta_present(db, fx->k_rounds));

    static const uint8_t zero_hash[32] = {0};
    RM_CHECK("tipfin witness migrated to (0,zero)",
             repair_marker_have(db, REPAIR_MARKER_KIND_TIPFIN_PROGRESS,
                                REPAIR_MARKER_TIPFIN_HEIGHT, zero_hash, &have,
                                out, sizeof(out), &plen) &&
             have && plen == 8 && out[0] == 5);
    RM_CHECK("tipfin witness old key deleted",
             !rm_meta_present(db, "tipfin_backfill.progress"));

    /* Out-of-scope keys preserved. */
    RM_CHECK("outpoint marker preserved", rm_meta_present(db, fx->k_outpoint));
    RM_CHECK("coins_applied_height preserved",
             rm_meta_present(db, "coins_applied_height"));
    return failures;
}

static int rm_check_migrate_convergence(sqlite3 *db,
                                        const struct rm_legacy_fix *fx)
{
    int failures = 0;
    bool have = false;
    uint8_t out[128];
    size_t plen = 0;

    /* Idempotency: a second run is a clean no-op. */
    RM_CHECK("migrate idempotent (2nd run)",
             repair_marker_migrate_from_progress_meta(db));
    RM_CHECK("refused still present after 2nd migrate",
             repair_marker_have(db, REPAIR_MARKER_KIND_COIN_BACKFILL_REFUSED,
                                42, fx->u.data, &have, NULL, 0, NULL) && have);

    /* Convergence on a half-migrated store: re-plant the old key (the row
     * already exists in repair_marker) and re-run — the old key must be
     * consumed again and the row must remain. */
    RM_CHECK("re-plant old key (half-migrated)",
             progress_meta_set(db, fx->k_ref, "spent:v2", 8));
    RM_CHECK("migrate converges half-migrated",
             repair_marker_migrate_from_progress_meta(db));
    RM_CHECK("half-migrated old key consumed", !rm_meta_present(db, fx->k_ref));
    RM_CHECK("half-migrated row intact",
             repair_marker_have(db, REPAIR_MARKER_KIND_COIN_BACKFILL_REFUSED,
                                42, fx->u.data, &have, out, sizeof(out), &plen) &&
             have && plen == 8 && memcmp(out, "spent:v2", 8) == 0);
    return failures;
}

static int rm_check_bind_failure(sqlite3 *db, const uint8_t hash[32])
{
    int failures = 0;
    const char *kind = "repair_marker_bind_failure_control";
    bool have = true;
    RM_CHECK("bind failure fixture", repair_marker_note(db, kind, 1, hash, NULL, 0));
    int old_limit = sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 16);
    sqlite3_stmt *probe = NULL;
    int prepared = sqlite3_prepare_v2(db, "SELECT payload FROM repair_marker WHERE kind=? AND height=? AND hash=?", -1, &probe, NULL);
    int bound = prepared == SQLITE_OK ? sqlite3_bind_text(probe, 1, kind, -1, SQLITE_TRANSIENT) : SQLITE_ERROR;
    sqlite3_finalize(probe);
    bool ok = repair_marker_have(db, kind, 1, hash, &have, NULL, 0, NULL);
    bool forgotten = repair_marker_forget(db, kind, 1, hash);
    bool noted = repair_marker_note(db, kind, 2, hash, NULL, 0);
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, old_limit);
    uint8_t dummy = 0;
    bool oversized = repair_marker_note(db, kind, 3, hash, &dummy, (size_t)INT_MAX + 1);
    RM_CHECK("fixture reaches failing bind", prepared == SQLITE_OK && bound != SQLITE_OK);
    RM_CHECK("bind error never looks absent", !ok && !have);
    RM_CHECK("bind error refuses note and forget", !noted && !forgotten);
    RM_CHECK("oversized payload refused", !oversized);
    RM_CHECK("marker survives bind error",
        repair_marker_have(db, kind, 1, hash, &have, NULL, 0, NULL) && have);
    return failures;
}

static int rm_check_meta_lengths(sqlite3 *db)
{
    int failures = 0;
    const char byte = 'x';
    const size_t oversized[] = {(size_t)INT_MAX + 1, SIZE_MAX,
                               (size_t)UINT_MAX + (SIZE_MAX > UINT_MAX)};
    RM_CHECK("meta length seed", progress_meta_set(db, "s730_length", &byte, 1));
    for (size_t i = 0; i < sizeof(oversized) / sizeof(oversized[0]); i++) {
        RM_CHECK("meta oversized own-tx refused",
            !progress_meta_set(db, "s730_length", &byte, oversized[i]));
        RM_CHECK("meta oversized in-tx refused",
            !progress_meta_set_in_tx(db, "s730_length", &byte, oversized[i]));
    }
    char got = 0;
    size_t len = 0;
    bool found = false;
    RM_CHECK("meta rejected lengths preserve blob",
        progress_meta_get(db, "s730_length", &got, 1, &len, &found) &&
        found && len == 1 && got == byte);
    RM_CHECK("meta empty NULL blob accepted",
        progress_meta_set(db, "s730_empty", NULL, 0));
    RM_CHECK("meta NULL nonempty refused",
        !progress_meta_set(db, "s730_length", NULL, 1));
    return failures;
}

static int rm_check_meta_bind_failure(sqlite3 *db)
{
    int failures = 0;
    char key[128];
    memset(key, 'k', sizeof(key) - 1);
    key[sizeof(key) - 1] = '\0';
    RM_CHECK("meta long key seed", progress_meta_set(db, key, "old", 3));
    int prior = sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 64);
    RM_CHECK("meta key bind failure refused", !progress_meta_set(db, key, "new", 3));
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, prior);
    char got[3] = {0};
    size_t len = 0;
    bool found = false;
    RM_CHECK("meta bind failure preserves value",
        progress_meta_get(db, key, got, sizeof(got), &len, &found) &&
        found && len == 3 && memcmp(got, "old", 3) == 0);
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT count(*) FROM progress_meta WHERE key IS NULL", -1, &stmt, NULL);
    RM_CHECK("meta bind failure creates no NULL key",
        rc == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW &&
        sqlite3_column_int(stmt, 0) == 0);
    sqlite3_finalize(stmt);
    return failures;
}

int test_repair_marker(void);
int test_repair_marker(void)
{
    printf("\n=== repair_marker tests ===\n");
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "repair_marker", "main");

    RM_CHECK("progress_store opens", progress_store_open(dir));
    sqlite3 *db = progress_store_db();
    RM_CHECK("db handle", db != NULL);
    if (!db) return failures;
    /* The table is ensured at open; a second ensure must be a clean no-op. */
    RM_CHECK("table ensure idempotent", repair_marker_table_ensure(db));

    uint8_t h1[32], h2[32];
    rm_hash(1, h1);
    rm_hash(2, h2);

    failures += rm_check_bind_failure(db, h1);
    failures += rm_check_presence(db, h1, h2);
    failures += rm_check_payload(db, h1);
    failures += rm_check_gc_below(db, h1);
    failures += rm_check_raise_floor(db);
    failures += rm_check_meta_lengths(db);
    failures += rm_check_meta_bind_failure(db);

    struct rm_legacy_fix fx;
    failures += rm_seed_legacy_keys(db, &fx);
    failures += rm_check_migrated_kinds(db, &fx);
    failures += rm_check_migrated_payloads(db, &fx);
    failures += rm_check_migrate_convergence(db, &fx);

    progress_store_close();
    printf("=== repair_marker tests complete: %d failure(s) ===\n", failures);
    return failures;
}
