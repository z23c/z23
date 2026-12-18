/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Regression tests for coins_view_sqlite boot-time tip integrity check.
 *
 * The invariant: on open, MAX(utxos.height) must not exceed the height
 * of the block referenced by node_state.coins_best_block.  A violation
 * means the UTXO set drifted ahead of the anchor — possible after a
 * SIGKILL landed the UTXO writes but not the tip update, or after an
 * operator bungled a manual recovery.  The check halts instead of
 * silently "self-healing" (never wipe above tip; memory rule).
 *
 * These tests construct the mismatch conditions directly rather than
 * forking a live node, so they exercise the detection logic
 * deterministically without needing a running chain.
 */

#include "test/test_core.h"
#include "storage/coins_view_sqlite.h"
#include "models/database.h"
#include "util/mem_pressure.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int mkdir_p(const char *p)
{
    if (mkdir(p, 0700) == 0) return 0;
    if (errno == EEXIST) return 0;
    return -1;
}

static void cva_path(char *buf, size_t n, const char *tag)
{
    snprintf(buf, n, "./test-tmp/cva_%d_%s", (int)getpid(), tag);
}

/* Build a minimal DB with just the tables we need — avoids the cost
 * (and migration coupling) of running node_db_open. */
static bool build_min_db(sqlite3 **out, const char *dbpath)
{
    if (sqlite3_open(dbpath, out) != SQLITE_OK) return false;
    char *err = NULL;
    int rc = sqlite3_exec(*out,
        "CREATE TABLE IF NOT EXISTS utxos("
        " txid BLOB, vout INTEGER, value INTEGER,"
        " script BLOB, script_type INTEGER, address_hash BLOB,"
        " height INTEGER, is_coinbase INTEGER,"
        " PRIMARY KEY(txid,vout));"
        "CREATE TABLE IF NOT EXISTS node_state("
        " key TEXT PRIMARY KEY, value BLOB);"
        "CREATE TABLE IF NOT EXISTS blocks("
        " hash BLOB PRIMARY KEY, height INTEGER, status INTEGER);",
        NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "build_min_db exec err: %s\n", err ? err : "?");
        sqlite3_free(err);
        return false;
    }
    return true;
}

static void seed_utxo(sqlite3 *db, int height, uint8_t txid_byte)
{
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(db,
        "INSERT INTO utxos(txid,vout,value,script,script_type,"
        " address_hash,height,is_coinbase) VALUES(?,0,0,NULL,0,NULL,?,0)",
        -1, &s, NULL);
    uint8_t txid[32];
    memset(txid, txid_byte, 32);
    sqlite3_bind_blob(s, 1, txid, 32, SQLITE_STATIC);
    sqlite3_bind_int(s, 2, height);
    sqlite3_step(s);
    sqlite3_finalize(s);
}

static void set_tip(sqlite3 *db, const uint8_t hash[32])
{
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO node_state(key,value) "
        "VALUES('coins_best_block',?)", -1, &s, NULL);
    sqlite3_bind_blob(s, 1, hash, 32, SQLITE_STATIC);
    sqlite3_step(s);
    sqlite3_finalize(s);
}

static void seed_block(sqlite3 *db, const uint8_t hash[32], int height)
{
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(db,
        "INSERT INTO blocks(hash,height,status) VALUES(?,?,?)",
        -1, &s, NULL);
    sqlite3_bind_blob(s, 1, hash, 32, SQLITE_STATIC);
    sqlite3_bind_int(s, 2, height);
    sqlite3_bind_int(s, 3, 3); /* status>=3 = accepted */
    sqlite3_step(s);
    sqlite3_finalize(s);
}

static int t_fresh_db_opens(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "fresh"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva: fresh DB (no utxos, no tip) opens cleanly") {
        sqlite3 *db = NULL;
        ASSERT(build_min_db(&db, dbpath));
        struct coins_view_sqlite cvs;
        ASSERT(coins_view_sqlite_open(&cvs, db));
        coins_view_sqlite_close(&cvs);
        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_utxos_without_tip_rejected(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "orphan_utxo"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva: UTXOs without coins_best_block → open refused") {
        sqlite3 *db = NULL;
        ASSERT(build_min_db(&db, dbpath));
        seed_utxo(db, 100, 0x11);
        seed_utxo(db, 101, 0x12);
        /* no set_tip() — simulate crash-between-flush-and-anchor */

        struct coins_view_sqlite cvs;
        bool opened = coins_view_sqlite_open(&cvs, db);
        ASSERT(!opened);  /* refused */
        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_matching_tip_accepted(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "match"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva: UTXOs with matching tip height → open accepts") {
        sqlite3 *db = NULL;
        ASSERT(build_min_db(&db, dbpath));
        seed_utxo(db, 100, 0x11);
        uint8_t tip[32]; memset(tip, 0xAA, 32);
        seed_block(db, tip, 100);
        set_tip(db, tip);

        struct coins_view_sqlite cvs;
        ASSERT(coins_view_sqlite_open(&cvs, db));
        coins_view_sqlite_close(&cvs);
        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_utxos_above_tip_rejected(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "ahead"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva: UTXOs strictly ahead of tip → open refused") {
        sqlite3 *db = NULL;
        ASSERT(build_min_db(&db, dbpath));
        seed_utxo(db, 200, 0x33);   /* UTXO at height 200 */
        uint8_t tip[32]; memset(tip, 0xBB, 32);
        seed_block(db, tip, 100);   /* but tip is at height 100 */
        set_tip(db, tip);

        struct coins_view_sqlite cvs;
        bool opened = coins_view_sqlite_open(&cvs, db);
        ASSERT(!opened);
        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* single-block overshoot with ≤ COINS_AUTO_REWIND_MAX_ROWS rows
 * above tip is the crash-mid-flush shape.  Auto-rewind deletes the
 * overshoot UTXOs + clears the stored commitment, and open() succeeds.
 * Verify the high rows are gone, the tip-height row survives, and the
 * commitment key is cleared. */
static int t_utxos_one_ahead_auto_rewound(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "autorewind"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva: UTXO overshoot by one block (≤32 rows) → auto-rewound") {
        sqlite3 *db = NULL;
        ASSERT(build_min_db(&db, dbpath));

        /* Tip at height 100; a few UTXOs at 100 (retained) + three at
         * 101 (overshoot, to be deleted). */
        seed_utxo(db, 100, 0x10);
        seed_utxo(db, 100, 0x11);
        seed_utxo(db, 101, 0x20);
        seed_utxo(db, 101, 0x21);
        seed_utxo(db, 101, 0x22);
        uint8_t tip[32]; memset(tip, 0xCC, 32);
        seed_block(db, tip, 100);
        set_tip(db, tip);

        /* Seed a stale utxo_commitment that the rewind must purge. */
        {
            sqlite3_stmt *s = NULL;
            sqlite3_prepare_v2(db,
                "INSERT OR REPLACE INTO node_state(key,value) "
                "VALUES('utxo_commitment',?)", -1, &s, NULL);
            uint8_t stale[64];
            memset(stale, 0xEE, sizeof(stale));
            sqlite3_bind_blob(s, 1, stale, sizeof(stale), SQLITE_STATIC);
            sqlite3_step(s);
            sqlite3_finalize(s);
        }

        struct coins_view_sqlite cvs;
        ASSERT(coins_view_sqlite_open(&cvs, db));  /* must heal and open */
        coins_view_sqlite_close(&cvs);

        /* No rows above tip. */
        sqlite3_stmt *s = NULL;
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE height>100", -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        /* Tip-height rows survived. */
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE height=100", -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 2);
        sqlite3_finalize(s);

        /* utxo_commitment cleared — next connect_block recomputes. */
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM node_state WHERE key='utxo_commitment'",
            -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* single-block overshoot but with > COINS_AUTO_REWIND_MAX_ROWS
 * (32) rows above tip.  The auto-rewind guard must refuse to auto-heal
 * — the brief's count-first check.  UTXO set MUST remain untouched so
 * the operator can investigate. */
static int t_utxos_one_ahead_too_many_rejected(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "too_many"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva: UTXO overshoot by one block but >32 rows → refused, no heal") {
        sqlite3 *db = NULL;
        ASSERT(build_min_db(&db, dbpath));

        seed_utxo(db, 100, 0x40);
        /* 33 rows at height 101 — exceeds the auto-rewind guard of 32. */
        for (int i = 0; i < 33; i++)
            seed_utxo(db, 101, (uint8_t)(0x80 + i));
        uint8_t tip[32]; memset(tip, 0xDD, 32);
        seed_block(db, tip, 100);
        set_tip(db, tip);

        struct coins_view_sqlite cvs;
        ASSERT(!coins_view_sqlite_open(&cvs, db));  /* refused */

        /* UTXO set untouched — still 33 rows above tip. */
        sqlite3_stmt *s = NULL;
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE height>100", -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 33);
        sqlite3_finalize(s);

        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* multi-block overshoot (>1 block ahead). Even with very few
 * rows, this is never auto-healable — memory rule: never wipe above
 * tip when the overshoot spans a block boundary we didn't crash
 * mid-flush on.  Must refuse + leave the data alone. */
static int t_utxos_two_ahead_rejected(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "two_ahead"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva: UTXO overshoot by two blocks → refused regardless of row count") {
        sqlite3 *db = NULL;
        ASSERT(build_min_db(&db, dbpath));

        seed_utxo(db, 100, 0x50);
        seed_utxo(db, 102, 0x51);  /* two blocks ahead, single row */
        uint8_t tip[32]; memset(tip, 0xEE, 32);
        seed_block(db, tip, 100);
        set_tip(db, tip);

        struct coins_view_sqlite cvs;
        ASSERT(!coins_view_sqlite_open(&cvs, db));

        sqlite3_stmt *s = NULL;
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE height>100", -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 1);  /* row preserved */
        sqlite3_finalize(s);

        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* seed a coinbase txid (seed_byte repeated 32x) as a utxos row
 * at `utxo_height` AND a transactions row at `tx_height`. The live-node
 * failure had utxo_height == tip_height, tx_height == tip_height + 1 —
 * so the basic height>tip rewind missed the utxos row but BIP30 still
 * tripped on the coinbase txid. */
static void seed_orphan_coinbase(sqlite3 *db, uint8_t seed_byte,
                                  int utxo_height, int tx_height)
{
    uint8_t txid[32];
    memset(txid, seed_byte, 32);
    uint8_t block_hash[32];
    memset(block_hash, 0xF0 | (seed_byte & 0x0F), 32);

    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(db,
        "INSERT INTO utxos(txid,vout,value,script,script_type,"
        " address_hash,height,is_coinbase) VALUES(?,0,0,NULL,0,NULL,?,1)",
        -1, &s, NULL);
    sqlite3_bind_blob(s, 1, txid, 32, SQLITE_STATIC);
    sqlite3_bind_int(s, 2, utxo_height);
    sqlite3_step(s);
    sqlite3_finalize(s);

    sqlite3_prepare_v2(db,
        "INSERT INTO transactions(txid,block_hash,block_height,tx_index,"
        " file_num,file_pos,is_coinbase) VALUES(?,?,?,0,0,0,1)",
        -1, &s, NULL);
    sqlite3_bind_blob(s, 1, txid, 32, SQLITE_STATIC);
    sqlite3_bind_blob(s, 2, block_hash, 32, SQLITE_STATIC);
    sqlite3_bind_int(s, 3, tx_height);
    sqlite3_step(s);
    sqlite3_finalize(s);
}

static bool build_full_db(sqlite3 **out, const char *dbpath)
{
    if (!build_min_db(out, dbpath)) return false;
    char *err = NULL;
    int rc = sqlite3_exec(*out,
        "CREATE TABLE IF NOT EXISTS transactions("
        " txid BLOB PRIMARY KEY, block_hash BLOB NOT NULL,"
        " block_height INTEGER NOT NULL, tx_index INTEGER NOT NULL,"
        " file_num INTEGER NOT NULL, file_pos INTEGER NOT NULL,"
        " is_coinbase INTEGER NOT NULL DEFAULT 0);",
        NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "build_full_db: %s\n", err ? err : "?");
        sqlite3_free(err);
        return false;
    }
    return true;
}

/* A stale utxos row at height <= tip plus a transactions row at tip+1 (a
 * coinbase orphan that tripped BIP30 on re-apply): the rewind sweeps utxos by
 * txid whenever a transactions row sits above tip. */
static int t_p89_orphan_coinbase_swept_by_txid(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "p89_bytxid"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva orphan coinbase at tip height swept via tx_index") {
        sqlite3 *db = NULL;
        ASSERT(build_full_db(&db, dbpath));

        /* A legitimate UTXO at tip height — must survive the rewind. */
        seed_utxo(db, 100, 0x01);

        /* The orphan coinbase: utxos row labelled at tip (100) so the
         * basic height>tip rewind skips it, but the tx_index row is at
         * tip+1 (101), which is the real evidence of the aborted
         * block. The new sweep purges utxos by matching txid. */
        seed_orphan_coinbase(db, 0xAA, /*utxo_h*/100, /*tx_h*/101);

        /* A regular overshoot utxos row at 101 so the guard fires and
         * rewind is actually attempted. */
        seed_utxo(db, 101, 0x02);

        uint8_t tip[32]; memset(tip, 0xCC, 32);
        seed_block(db, tip, 100);
        set_tip(db, tip);

        struct coins_view_sqlite cvs;
        ASSERT(coins_view_sqlite_open(&cvs, db));
        coins_view_sqlite_close(&cvs);

        /* Orphan coinbase utxos row purged (lookup by txid). */
        sqlite3_stmt *s = NULL;
        uint8_t orphan_txid[32]; memset(orphan_txid, 0xAA, 32);
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE txid=?", -1, &s, NULL);
        sqlite3_bind_blob(s, 1, orphan_txid, 32, SQLITE_STATIC);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        /* transactions row above tip was also purged. */
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM transactions WHERE block_height>100",
            -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        /* Legitimate tip-height UTXO survived. */
        uint8_t legit_txid[32]; memset(legit_txid, 0x01, 32);
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE txid=?", -1, &s, NULL);
        sqlite3_bind_blob(s, 1, legit_txid, 32, SQLITE_STATIC);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 1);
        sqlite3_finalize(s);

        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* Pure height>tip rows are still rewound when the transactions table is
 * present. */
static int t_p89_basic_rewind_with_tx_table(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "p89_basic"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva basic height>tip rewind unchanged when transactions present") {
        sqlite3 *db = NULL;
        ASSERT(build_full_db(&db, dbpath));

        seed_utxo(db, 100, 0x10);
        seed_utxo(db, 101, 0x20);
        seed_utxo(db, 101, 0x21);
        uint8_t tip[32]; memset(tip, 0xCC, 32);
        seed_block(db, tip, 100);
        set_tip(db, tip);

        struct coins_view_sqlite cvs;
        ASSERT(coins_view_sqlite_open(&cvs, db));
        coins_view_sqlite_close(&cvs);

        sqlite3_stmt *s = NULL;
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE height>100", -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE height=100", -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 1);
        sqlite3_finalize(s);

        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_shared_rewind_helper_direct(void)
{
    int failures = 0;
    char dir[256]; cva_path(dir, sizeof(dir), "shared_helper"); mkdir_p(dir);
    char dbpath[512]; snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("cva shared coins_rewind_above_tip helper rewinds tx_index atomically") {
        sqlite3 *db = NULL;
        ASSERT(build_full_db(&db, dbpath));

        seed_utxo(db, 100, 0x31);
        seed_utxo(db, 101, 0x32);
        seed_orphan_coinbase(db, 0x33, /*utxo_h*/100, /*tx_h*/101);
        {
            sqlite3_stmt *s = NULL;
            sqlite3_prepare_v2(db,
                "INSERT OR REPLACE INTO node_state(key,value) "
                "VALUES('utxo_commitment',?)", -1, &s, NULL);
            uint8_t stale[64];
            memset(stale, 0xEF, sizeof(stale));
            sqlite3_bind_blob(s, 1, stale, sizeof(stale), SQLITE_STATIC);
            sqlite3_step(s);
            sqlite3_finalize(s);
        }

        ASSERT_EQ(coins_rewind_above_tip(db, 100, 32), 2);

        sqlite3_stmt *s = NULL;
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE height>100", -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        uint8_t orphan_txid[32]; memset(orphan_txid, 0x33, 32);
        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM utxos WHERE txid=?", -1, &s, NULL);
        sqlite3_bind_blob(s, 1, orphan_txid, 32, SQLITE_STATIC);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM node_state WHERE key='utxo_commitment'",
            -1, &s, NULL);
        ASSERT(sqlite3_step(s) == SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_int(s, 0), 0);
        sqlite3_finalize(s);

        sqlite3_close(db);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static uint8_t cva_blob[UTXO_COMMITMENT_SERIALIZED_SIZE];
static int cva_destroyed;

static void cva_poison_blob(void *blob)
{
    memset(blob, 0, sizeof(cva_blob));
    cva_destroyed++;
}

static void cva_blob_function(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    (void)argc; (void)argv;
    memset(cva_blob, 0xa5, 32);
    memset(cva_blob + 32, 0, 8);
    cva_blob[32] = 7;
    sqlite3_result_blob(ctx, cva_blob, sizeof(cva_blob), cva_poison_blob);
}

static bool cva_read_lifetime(void)
{
    sqlite3 *db = NULL;
    struct coins_view_sqlite cvs = {0};
    struct utxo_commitment expected = {0}, got;
    memset(expected.accumulator, 0xa5, sizeof(expected.accumulator));
    expected.count = 7;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return false;
    cvs.db = db;
    bool initialized = pthread_mutex_init(&cvs.mutex, NULL) == 0;
    bool ok = initialized;
    if (ok) ok = sqlite3_create_function(db, "cva_blob", 0, SQLITE_UTF8, NULL,
                                         cva_blob_function, NULL, NULL) == SQLITE_OK;
    if (ok) ok = sqlite3_prepare_v2(db, "SELECT cva_blob()", -1, &cvs.stmt_commit_get, NULL) == SQLITE_OK;
    cva_destroyed = 0;
    if (ok) ok = coins_view_sqlite_read_commitment(&cvs, &got) && cva_destroyed == 1 &&
                 utxo_commitment_equal(&expected, &got);
    if (cvs.stmt_commit_get) sqlite3_finalize(cvs.stmt_commit_get);
    if (initialized) pthread_mutex_destroy(&cvs.mutex);
    sqlite3_close(db);
    return ok;
}

static int t_commitment_blob_lifetime(void)
{
    bool ok = cva_read_lifetime();
    printf("cva: commitment read occurs before SQLite blob destruction: %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}


static bool cva_pragma_is(sqlite3 *db, const char *sql, int expected)
{
    sqlite3_stmt *stmt = NULL;
    bool ok = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK;
    if (ok)
        ok = sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == expected;
    sqlite3_finalize(stmt);
    return ok;
}

static int cva_cache_bytes(sqlite3 *db)
{
    int current = -1, peak = 0;
    if (sqlite3_db_status(db, SQLITE_DBSTATUS_CACHE_USED, &current, &peak, 0) != SQLITE_OK)
        return -1;
    return current;
}

/* Populate clean, persisted pages, then read them through the dedicated cache.
 * A completed statement leaves no pinned cursor pages. */
static bool cva_warm_cache(sqlite3 *db)
{
    return sqlite3_exec(db,
        "CREATE TABLE IF NOT EXISTS pressure_pages(payload BLOB);"
        "INSERT INTO pressure_pages WITH RECURSIVE n(x) AS "
        "(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<256) "
        "SELECT zeroblob(4096) FROM n;"
        "PRAGMA wal_checkpoint(TRUNCATE);"
        "SELECT sum(length(payload)) FROM pressure_pages;",
        NULL, NULL, NULL) == SQLITE_OK;
}

static bool cva_pressure_release(sqlite3 *db, int level, unsigned calls)
{
    if (!cva_warm_cache(db)) return false;
    int before = cva_cache_bytes(db);
    unsigned observed = coins_view_sqlite_pressure_shrink_for_testing(level);
    int after = cva_cache_bytes(db);
    return observed == calls && after >= 0 && after < before;
}

static bool cva_pressure_caps(sqlite3 *db)
{
    return sqlite3_db_mutex(db) &&
        cva_pragma_is(db, "PRAGMA cache_size", -4096) &&
        cva_pragma_is(db, "PRAGMA mmap_size", 0) &&
        coins_view_sqlite_pressure_shrink_for_testing(MEM_ELEVATED) == 0;
}

static bool cva_pressure_instances(sqlite3 *db)
{
    struct coins_view_sqlite first = {0}, second = {0};
    bool opened_first = false, opened_second = false;
    bool ok = opened_first = coins_view_sqlite_open(&first, db);
    if (ok) ok = opened_second = coins_view_sqlite_open(&second, db);
    if (ok) ok = first.owns_db && cva_pressure_caps(first.db);
    if (ok) ok = cva_pressure_release(first.db, MEM_HIGH, 2);
    if (opened_first) coins_view_sqlite_close(&first);
    if (ok) ok = cva_pressure_release(second.db, MEM_CRITICAL, 1);
    if (opened_second) coins_view_sqlite_close(&second);
    if (ok) ok = coins_view_sqlite_pressure_shrink_for_testing(MEM_CRITICAL) == 0;
    return ok;
}

static int t_pressure_lifecycle(void)
{
    sqlite3 *db = NULL;
    char path[1024];
    int fd = test_mkstemp(path, sizeof(path), "s204-pressure");
    if (fd < 0) return 1;
    close(fd);
    bool ok = build_min_db(&db, path);
    if (ok) ok = cva_pressure_instances(db);
    sqlite3_close(db);
    (void)unlink(path);
    printf("cva: dedicated caps, real cache release, multiple handles and close drain: %s\n",
           ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int t_pressure_shared_ignored(void)
{
    sqlite3 *db = NULL;
    struct coins_view_sqlite cvs = {0};
    bool opened = false;
    bool ok = build_min_db(&db, ":memory:");
    if (ok) ok = sqlite3_exec(db, "PRAGMA cache_size=-1234", NULL, NULL, NULL) == SQLITE_OK;
    if (ok) ok = opened = coins_view_sqlite_open(&cvs, db);
    if (ok) ok = !cvs.owns_db &&
        coins_view_sqlite_pressure_shrink_for_testing(MEM_HIGH) == 0;
    if (opened) coins_view_sqlite_close(&cvs);
    if (ok) ok = cva_pragma_is(db, "PRAGMA cache_size", -1234);
    sqlite3_close(db);
    printf("cva: shared in-memory handle excluded and remains open: %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

int test_coins_view_atomicity(void);

int test_coins_view_atomicity(void)
{
    printf("\n=== coins_view_atomicity tests ===\n");
    int failures = 0;
    mkdir_p("./test-tmp");
    failures += t_commitment_blob_lifetime();
    failures += t_pressure_lifecycle();
    failures += t_pressure_shared_ignored();
    failures += t_fresh_db_opens();
    failures += t_utxos_without_tip_rejected();
    failures += t_matching_tip_accepted();
    failures += t_utxos_above_tip_rejected();
    failures += t_utxos_one_ahead_auto_rewound();
    failures += t_utxos_one_ahead_too_many_rejected();
    failures += t_utxos_two_ahead_rejected();
    failures += t_p89_orphan_coinbase_swept_by_txid();
    failures += t_p89_basic_rewind_with_tx_table();
    failures += t_shared_rewind_helper_direct();
    return failures;
}
