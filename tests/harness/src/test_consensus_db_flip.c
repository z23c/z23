/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_consensus_db_flip — the Wave A3 physical flip: migrate the reducer kernel
 * (Class A fingerprint set + Class B/D tables) out of progress.kv into
 * consensus.db, drop the migrated tables from progress.kv leaving only the Class
 * C projections, and stamp the schema-version marker.
 *
 * Load-bearing assertions:
 *   1. FRESH datadir: migrate is a clean no-op (no consensus.db minted).
 *   2. POPULATED progress.kv: migrate copies the kernel AND the Class B/D tables
 *      (stage *_log journals, utxo_apply_delta, producer session) into
 *      consensus.db but NOT the Class C projections; the drop then removes the
 *      migrated tables from progress.kv and keeps ONLY the projections.
 *   3. IDEMPOTENT: a second migrate + drop is a stable no-op.
 *   4. KILL-9 at the migrate boundary (fork + _exit after migrate, before drop)
 *      and at the drop boundary re-run clean.
 *   5. FOLD-CONTINUES: a stage_cursor migrated into consensus.db is still
 *      readable and advanceable after the flip. */

#include "test/test_core.h"

#include "storage/anchor_kv.h"
#include "storage/consensus_db.h"
#include "storage/coins_kv.h"
#include "storage/nullifier_kv.h"
#include "storage/progress_store.h"
#include "util/stage.h"

#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#endif
#include <unistd.h>
#if !defined(_WIN32)

#define CKF(name, expr) do {                                               \
    if (expr) { printf("  consensus_db_flip: %s... OK\n", (name)); }        \
    else { printf("  consensus_db_flip: %s... FAIL\n", (name)); failures++; }\
} while (0)

static bool flip_exec(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK && err)
        printf("    (exec failed: %s)\n", err);
    if (err) sqlite3_free(err);
    return rc == SQLITE_OK;
}

static bool flip_table_exists(const char *path, const char *name)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_stmt *st = NULL;
    bool found = false;
    if (sqlite3_prepare_v2(
            db, "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1",
            -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
        found = sqlite3_step(st) == SQLITE_ROW;
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return found;
}

static int64_t flip_count(const char *path, const char *name)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    char sql[128];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"", name);
    sqlite3_stmt *st = NULL;
    int64_t n = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW)
            n = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return n;
}

/* Read a named stage cursor directly from an open handle (no getter in the
 * public stage API). Returns -1 when absent. */
static int64_t flip_named_cursor(sqlite3 *db, const char *name)
{
    if (!db) return -1;
    sqlite3_stmt *st = NULL;
    int64_t v = -1;
    if (sqlite3_prepare_v2(db, "SELECT cursor FROM stage_cursor WHERE name=?1",
                           -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
        if (sqlite3_step(st) == SQLITE_ROW)
            v = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    return v;
}

/* Ensure every schema the flip expects on the source progress.kv handle. */
static bool flip_ensure_source_schemas(sqlite3 *db)
{
    return coins_kv_ensure_schema(db) && anchor_kv_ensure_schema(db) &&
           nullifier_kv_ensure_schema(db) && progress_meta_table_ensure(db) &&
           stage_table_ensure(db);
}

/* Seed the three coins rows; stops at the first failed add, exactly as the
 * original loop guard (ok && i < 3) did. */
static bool flip_seed_source_coins(sqlite3 *db, bool ok)
{
    for (int i = 0; ok && i < 3; i++) {
        uint8_t txid[32];
        memset(txid, 0, 32);
        txid[0] = (uint8_t)(0x40 + i);
        txid[31] = 0xC0;
        uint8_t script[4] = {0x76, 0xa9, 0x14, (uint8_t)i};
        ok = coins_kv_add(db, txid, (uint32_t)i, 9000 + i, 200 + i, i == 0,
                          script, sizeof(script));
    }
    return ok;
}

/* The kernel rows, Class B/D tables and Class C projections, in the original
 * fixed order: each statement runs in turn and the loop stops at the first
 * failure, so a later statement never runs after an earlier one failed. */
static bool flip_exec_source_script(sqlite3 *db)
{
    static const char *const script[] = {
        "INSERT INTO sprout_anchors(anchor,height,tree) "
        "VALUES(x'dd01',201,x'01')",
        "INSERT INTO sapling_anchors(anchor,height,tree) "
        "VALUES(x'ee01',202,x'02')",
        "INSERT INTO anchor_state(pool,activation_cursor) "
        "VALUES(0,0)",
        "INSERT INTO nullifiers(nf,pool,height) "
        "VALUES(x'ff01',0,60)",
        "INSERT INTO stage_cursor(name,cursor,updated_at) "
        "VALUES('utxo_apply',200,1)",
        "INSERT INTO progress_meta(key,value) "
        "VALUES('coins_applied_height',x'c8')",
        /* Class B — stage journals + delta */
        "CREATE TABLE utxo_apply_log(height INTEGER PRIMARY KEY,"
        "status TEXT NOT NULL)",
        "INSERT INTO utxo_apply_log VALUES(200,'ok')",
        "CREATE TABLE validate_headers_log(height INTEGER "
        "PRIMARY KEY, ok INTEGER NOT NULL)",
        "INSERT INTO validate_headers_log VALUES(200,1)",
        "CREATE TABLE utxo_apply_delta(height INTEGER PRIMARY KEY,"
        "delta BLOB NOT NULL)",
        "INSERT INTO utxo_apply_delta VALUES(200,x'00')",
        /* Class D — producer session */
        "CREATE TABLE consensus_state_producer_session("
        "singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
        "epoch BLOB NOT NULL)",
        "INSERT INTO consensus_state_producer_session "
        "VALUES(1,x'abcd')",
        /* Class C — projections that MUST stay in progress.kv */
        "CREATE TABLE address_index(addr BLOB, height INTEGER)",
        "INSERT INTO address_index VALUES(x'01',1)",
        "CREATE TABLE address_index_checkpoints(height INTEGER PRIMARY KEY, hash BLOB NOT NULL, digest BLOB NOT NULL)",
        "INSERT INTO address_index_checkpoints VALUES(1,x'aa',x'bb')",
        "CREATE TABLE address_index_spend_undo(height INTEGER NOT NULL, key BLOB NOT NULL, PRIMARY KEY(height,key)) WITHOUT ROWID",
        "INSERT INTO address_index_spend_undo VALUES(1,x'cc')",
        "CREATE TABLE txindex(txid BLOB PRIMARY KEY, off INTEGER)",
        "INSERT INTO txindex VALUES(x'02',1)",
        "CREATE TABLE txindex_checkpoints(height INTEGER PRIMARY KEY, hash BLOB NOT NULL, digest BLOB NOT NULL)",
        "INSERT INTO txindex_checkpoints VALUES(1,x'dd',x'ee')",
        "CREATE TABLE created_outputs(txid BLOB, vout INTEGER)",
        "INSERT INTO created_outputs VALUES(x'03',0)",
    };
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(script) / sizeof(script[0]); i++)
        ok = flip_exec(db, script[i]);
    return ok;
}

/* Build a populated progress.kv: the 7 fingerprint kernel tables, a
 * representative Class B set (utxo_apply_log, validate_headers_log,
 * utxo_apply_delta), a Class D producer session, and Class C projections
 * (address_index, txindex, created_outputs). */
static bool flip_build_source(const char *dir)
{
    char path[300];
    snprintf(path, sizeof(path), "%s/progress.kv", dir);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    bool ok = flip_ensure_source_schemas(db);

    ok = flip_seed_source_coins(db, ok);

    ok = ok && flip_exec_source_script(db);

    sqlite3_close(db);
    return ok;
}

/* ── 1. FRESH datadir: no progress.kv → clean no-op ───────────────── */
static int flip_check_fresh_noop(void)
{
    int failures = 0;
    char err[256];

    {
        char fresh[256];
        test_make_tmpdir(fresh, sizeof(fresh), "consensus_db_flip", "fresh");
        char fc[300];
        snprintf(fc, sizeof(fc), "%s/consensus.db", fresh);
        CKF("fresh migrate is a no-op success",
            consensus_db_migrate_from_progress(fresh, err, sizeof(err)));
        CKF("fresh mints no consensus.db", access(fc, F_OK) != 0);
        CKF("fresh drop is a no-op success",
            consensus_db_drop_migrated_from_progress(fresh, err, sizeof(err)));
        test_cleanup_tmpdir(fresh);
    }
    return failures;
}

/* ── 2. POPULATED progress.kv: migrate + drop split ───────────────── */
static int flip_check_populated_split(void)
{
    int failures = 0;
    char err[256];

    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "split");
        char cpath[300], ppath[300];
        snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);
        snprintf(ppath, sizeof(ppath), "%s/progress.kv", dir);

        CKF("source builds", flip_build_source(dir));
        CKF("migrate succeeds",
            consensus_db_migrate_from_progress(dir, err, sizeof(err)));
        CKF("consensus.db minted", access(cpath, F_OK) == 0);

        /* consensus.db has the kernel + Class B/D, NOT the Class C projections */
        CKF("consensus.db has coins", flip_count(cpath, "coins") == 3);
        CKF("consensus.db has utxo_apply_log",
            flip_count(cpath, "utxo_apply_log") == 1);
        CKF("consensus.db has validate_headers_log",
            flip_count(cpath, "validate_headers_log") == 1);
        CKF("consensus.db has utxo_apply_delta",
            flip_count(cpath, "utxo_apply_delta") == 1);
        CKF("consensus.db has producer session",
            flip_count(cpath, "consensus_state_producer_session") == 1);
        CKF("consensus.db does NOT have address_index (projection)",
            !flip_table_exists(cpath, "address_index"));
        CKF("consensus.db does NOT have address_index_checkpoints (projection)",
            !flip_table_exists(cpath, "address_index_checkpoints"));
        CKF("consensus.db does NOT have address_index_spend_undo (projection)",
            !flip_table_exists(cpath, "address_index_spend_undo"));
        CKF("consensus.db does NOT have txindex (projection)",
            !flip_table_exists(cpath, "txindex"));
        CKF("consensus.db does NOT have txindex_checkpoints (projection)",
            !flip_table_exists(cpath, "txindex_checkpoints"));
        /* created_outputs is a kernel-store table (kernel-handle read/write), so
         * it MOVES to consensus.db despite the retention prune being decoupled. */
        CKF("consensus.db HAS created_outputs (kernel-read table)",
            flip_count(cpath, "created_outputs") == 1);

        /* progress.kv still intact pre-drop (kernel duplicates + projections) */
        CKF("progress.kv still has coins pre-drop",
            flip_table_exists(ppath, "coins"));

        CKF("drop succeeds",
            consensus_db_drop_migrated_from_progress(dir, err, sizeof(err)));

        /* progress.kv keeps ONLY the projections now */
        CKF("progress.kv keeps address_index",
            flip_count(ppath, "address_index") == 1);
        CKF("progress.kv keeps address_index_checkpoints",
            flip_count(ppath, "address_index_checkpoints") == 1);
        CKF("progress.kv keeps address_index_spend_undo",
            flip_count(ppath, "address_index_spend_undo") == 1);
        CKF("progress.kv keeps txindex", flip_count(ppath, "txindex") == 1);
        CKF("progress.kv keeps txindex_checkpoints",
            flip_count(ppath, "txindex_checkpoints") == 1);
        CKF("progress.kv dropped created_outputs (moved to consensus.db)",
            !flip_table_exists(ppath, "created_outputs"));
        CKF("progress.kv dropped coins", !flip_table_exists(ppath, "coins"));
        CKF("progress.kv dropped utxo_apply_log",
            !flip_table_exists(ppath, "utxo_apply_log"));
        CKF("progress.kv dropped producer session",
            !flip_table_exists(ppath, "consensus_state_producer_session"));

        /* Schema marker into consensus.db */
        {
            sqlite3 *cdb = NULL;
            bool opened = sqlite3_open_v2(cpath, &cdb,
                SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK;
            CKF("consensus.db opens for marker", opened);
            CKF("schema marker writes",
                cdb && consensus_db_write_schema_marker(cdb, err, sizeof(err)));
            if (cdb) sqlite3_close(cdb);
            uint8_t got[8];
            size_t glen = 0;
            bool found = false;
            sqlite3 *rc = NULL;
            if (sqlite3_open_v2(cpath, &rc, SQLITE_OPEN_READONLY, NULL) ==
                SQLITE_OK) {
                progress_meta_get(rc, CONSENSUS_DB_SCHEMA_VERSION_KEY, got,
                                  sizeof(got), &glen, &found);
                sqlite3_close(rc);
            }
            CKF("schema marker present", found && glen == 4 &&
                got[0] == (uint8_t)CONSENSUS_DB_SCHEMA_VERSION);
        }

        /* ── 3. IDEMPOTENT re-run ─────────────────────────────────────── */
        CKF("migrate idempotent no-op",
            consensus_db_migrate_from_progress(dir, err, sizeof(err)));
        CKF("drop idempotent no-op",
            consensus_db_drop_migrated_from_progress(dir, err, sizeof(err)));
        CKF("projections survive idempotent re-run",
            flip_count(ppath, "address_index") == 1);

        /* ── 5. FOLD-CONTINUES: cursor readable + advanceable post-flip ── */
        {
            sqlite3 *cdb = NULL;
            bool opened = sqlite3_open_v2(cpath, &cdb,
                SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK;
            CKF("consensus.db opens for fold", opened);
            CKF("migrated cursor reads back",
                flip_named_cursor(cdb, "utxo_apply") == 200);
            CKF("cursor advances post-flip",
                cdb && stage_set_named_cursor(cdb, "utxo_apply", 201));
            CKF("advanced cursor persists",
                flip_named_cursor(cdb, "utxo_apply") == 201);
            if (cdb) sqlite3_close(cdb);
        }

        test_cleanup_tmpdir(dir);
    }
    return failures;
}

/* ── 4a. KILL-9 at migrate boundary (child migrates, _exit before drop) */
static int flip_check_crash_at_migrate(void)
{
    int failures = 0;
    char err[256];

    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "kill_migrate");
        char cpath[300], ppath[300];
        snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);
        snprintf(ppath, sizeof(ppath), "%s/progress.kv", dir);
        CKF("kill-migrate source builds", flip_build_source(dir));

        pid_t pid = fork();
        if (pid == 0) {
            char cerr[256];
            (void)consensus_db_migrate_from_progress(dir, cerr, sizeof(cerr));
            _exit(0); /* crash right after migrate, before the drop */
        }
        int status = 0;
        (void)waitpid(pid, &status, 0);

        CKF("consensus.db durable across crash", access(cpath, F_OK) == 0);
        CKF("crash left progress.kv kernel intact (drop not yet run)",
            flip_table_exists(ppath, "coins"));
        /* Parent resumes the flip: drop completes idempotently. */
        CKF("post-crash drop completes",
            consensus_db_drop_migrated_from_progress(dir, err, sizeof(err)));
        CKF("post-crash progress.kv keeps projections",
            flip_count(ppath, "address_index") == 1);
        CKF("post-crash progress.kv kernel dropped",
            !flip_table_exists(ppath, "coins"));
        CKF("post-crash consensus.db kernel intact",
            flip_count(cpath, "coins") == 3);
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

/* ── 4b. KILL-9 at drop boundary (child migrates+drops, _exit) ─────── */
static int flip_check_crash_at_drop(void)
{
    int failures = 0;
    char err[256];

    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "kill_drop");
        char cpath[300], ppath[300];
        snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);
        snprintf(ppath, sizeof(ppath), "%s/progress.kv", dir);
        CKF("kill-drop source builds", flip_build_source(dir));

        pid_t pid = fork();
        if (pid == 0) {
            char cerr[256];
            (void)consensus_db_migrate_from_progress(dir, cerr, sizeof(cerr));
            (void)consensus_db_drop_migrated_from_progress(dir, cerr,
                                                           sizeof(cerr));
            _exit(0);
        }
        int status = 0;
        (void)waitpid(pid, &status, 0);

        /* Re-run the whole flip in the parent: everything is a stable no-op. */
        CKF("post-drop-crash migrate idempotent",
            consensus_db_migrate_from_progress(dir, err, sizeof(err)));
        CKF("post-drop-crash drop idempotent",
            consensus_db_drop_migrated_from_progress(dir, err, sizeof(err)));
        CKF("post-drop-crash consensus.db kernel intact",
            flip_count(cpath, "coins") == 3);
        CKF("post-drop-crash progress.kv keeps only projections",
            flip_table_exists(ppath, "address_index") &&
            !flip_table_exists(ppath, "coins"));
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

/* ── kernel_store_path shim: consensus.db when present, else progress.kv */
static int flip_check_kernel_store_path_fallback(void)
{
    int failures = 0;

    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "path");
        char out[512];
        /* Neither file: falls back to the legacy progress.kv name. */
        CKF("kernel path falls back to progress.kv",
            consensus_db_kernel_store_path(dir, out, sizeof(out)) &&
            strstr(out, "progress.kv") != NULL);
        /* Mint a consensus.db → path resolves to it. */
        char cpath[300];
        snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);
        FILE *f = fopen(cpath, "w");
        if (f) fclose(f);
        CKF("kernel path prefers consensus.db when present",
            consensus_db_kernel_store_path(dir, out, sizeof(out)) &&
            strstr(out, "consensus.db") != NULL);
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

/* ── STEADY-STATE finalize is cheap: no spurious txn/open on post-flip boots.
 * (1) An already-drained drop (ndrop==0) opens progress.kv to enumerate but
 *     takes NO BEGIN IMMEDIATE write transaction.
 * (2) Once the schema marker is stamped, consensus_db_finalize_flip
 *     short-circuits — it does not open progress.kv at all. */
static int flip_check_steady_state_finalize(void)
{
    int failures = 0;
    char err[256];

    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "steady");
        char cpath[300];
        snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);

        CKF("steady: source builds", flip_build_source(dir));
        CKF("steady: migrate succeeds",
            consensus_db_migrate_from_progress(dir, err, sizeof(err)));

        /* First drop has tables to remove → it DOES take a write transaction. */
        unsigned long begins0 = atomic_load(&g_consensus_db_drop_txn_begins);
        CKF("steady: first drop succeeds",
            consensus_db_drop_migrated_from_progress(dir, err, sizeof(err)));
        CKF("steady: first drop took a write txn (had tables to drop)",
            atomic_load(&g_consensus_db_drop_txn_begins) > begins0);

        /* Second drop finds nothing (ndrop==0): opens+enumerates but NO BEGIN. */
        unsigned long opens1 = atomic_load(&g_consensus_db_drop_pdb_opens);
        unsigned long begins1 = atomic_load(&g_consensus_db_drop_txn_begins);
        CKF("steady: drained drop succeeds",
            consensus_db_drop_migrated_from_progress(dir, err, sizeof(err)));
        CKF("steady: drained drop opened progress.kv to enumerate",
            atomic_load(&g_consensus_db_drop_pdb_opens) > opens1);
        CKF("steady: drained drop took NO write txn (ndrop==0)",
            atomic_load(&g_consensus_db_drop_txn_begins) == begins1);

        /* Stamp the flip marker, then finalize_flip must short-circuit entirely:
         * it never opens progress.kv again. */
        sqlite3 *cdb = NULL;
        bool opened = sqlite3_open_v2(cpath, &cdb,
            SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK;
        CKF("steady: consensus.db opens for marker", opened);
        CKF("steady: schema marker writes",
            cdb && consensus_db_write_schema_marker(cdb, err, sizeof(err)));

        unsigned long opens2 = atomic_load(&g_consensus_db_drop_pdb_opens);
        CKF("steady: finalize_flip succeeds after marker",
            cdb && consensus_db_finalize_flip(dir, cdb, err, sizeof(err)));
        CKF("steady: finalize_flip short-circuits (no progress.kv open)",
            atomic_load(&g_consensus_db_drop_pdb_opens) == opens2);

        if (cdb) sqlite3_close(cdb);
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

/* ── DOWNGRADE MARKER: a consensus.db schema marker NEWER than this
 *    binary's CONSENSUS_DB_SCHEMA_VERSION must be a loud refusal, never a
 *    silent re-flip. Silently treating a future marker as "not yet
 *    flipped" would re-run drop_migrated_from_progress and overwrite the
 *    newer marker with this (older) binary's version — exactly the
 *    binary-downgrade-against-a-newer-datadir hazard. Prove: (1) the
 *    predicate fires and names both versions, (2) finalize_flip refuses
 *    (returns false) WITHOUT dropping progress.kv's still-present kernel
 *    tables and WITHOUT overwriting the marker. */
static int flip_check_downgrade_refusal(void)
{
    int failures = 0;
    char err[256];

    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "downgrade");
        char ppath[300], cpath[300];
        snprintf(ppath, sizeof(ppath), "%s/progress.kv", dir);
        snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);

        CKF("downgrade: source builds", flip_build_source(dir));
        CKF("downgrade: migrate succeeds",
            consensus_db_migrate_from_progress(dir, err, sizeof(err)));
        /* Migrate only — progress.kv still has its kernel tables (drop has
         * not run yet), so a spurious drop below is directly observable. */
        CKF("downgrade: progress.kv still has coins pre-drop",
            flip_table_exists(ppath, "coins"));

        sqlite3 *cdb = NULL;
        bool opened = sqlite3_open_v2(cpath, &cdb,
            SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK;
        CKF("downgrade: consensus.db opens", opened);

        /* Stamp a FUTURE marker (current version + 1) directly — a real one
         * would come from a newer binary that already completed its flip. */
        uint32_t future_v = (uint32_t)CONSENSUS_DB_SCHEMA_VERSION + 1;
        uint8_t future_le[4] = {
            (uint8_t)(future_v & 0xff), (uint8_t)((future_v >> 8) & 0xff),
            (uint8_t)((future_v >> 16) & 0xff), (uint8_t)((future_v >> 24) & 0xff)};
        CKF("downgrade: future marker writes",
            cdb && progress_meta_set(cdb, CONSENSUS_DB_SCHEMA_VERSION_KEY,
                                     future_le, sizeof(future_le)));

        /* (1) The predicate fires and reports the marker's version. */
        uint32_t marker_v = 0;
        char derr[256] = "";
        CKF("downgrade: is_downgrade fires",
            cdb && consensus_db_schema_is_downgrade(cdb, &marker_v, derr,
                                                     sizeof(derr)));
        CKF("downgrade: is_downgrade reports the future version",
            marker_v == future_v);
        {
            char want_marker[16], want_binary[16];
            snprintf(want_marker, sizeof(want_marker), "v%u",
                     (unsigned)future_v);
            snprintf(want_binary, sizeof(want_binary), "v%u",
                     (unsigned)CONSENSUS_DB_SCHEMA_VERSION);
            CKF("downgrade: is_downgrade names both versions",
                strstr(derr, want_marker) != NULL &&
                strstr(derr, want_binary) != NULL);
        }

        /* (2) finalize_flip refuses loudly instead of re-flipping. */
        char ferr[256] = "";
        CKF("downgrade: finalize_flip refuses (returns false)",
            cdb && !consensus_db_finalize_flip(dir, cdb, ferr, sizeof(ferr)));
        CKF("downgrade: finalize_flip reports a message",
            ferr[0] != '\0');

        /* Neither the drop nor the marker overwrite happened. */
        CKF("downgrade: progress.kv kernel table NOT dropped",
            flip_table_exists(ppath, "coins"));
        {
            uint8_t got[8]; size_t glen = 0; bool found = false;
            CKF("downgrade: marker still reads back as the FUTURE version",
                cdb && progress_meta_get(cdb, CONSENSUS_DB_SCHEMA_VERSION_KEY,
                                         got, sizeof(got), &glen, &found) &&
                found && glen == sizeof(future_le) &&
                memcmp(got, future_le, sizeof(future_le)) == 0);
        }

        if (cdb) sqlite3_close(cdb);
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static bool flip_marker_absent(sqlite3 *db)
{
    uint8_t value[4]; size_t size = 0; bool found = true;
    return progress_meta_get(db, CONSENSUS_DB_SCHEMA_VERSION_KEY,
                             value, sizeof(value), &size, &found) && !found;
}

/* More than the drop-name capacity must fail before any DROP or marker. */
static bool flip_many_tables(sqlite3 *db)
{
    for (unsigned i = 0; i < 65; i++) {
        char sql[80];
        snprintf(sql, sizeof(sql), "CREATE TABLE extra_%u(value INTEGER)", i);
        if (!flip_exec(db, sql)) return false;
    }
    return true;
}

static bool flip_build_many_source(const char *dir, const char *ppath, bool overflow)
{
    if (!flip_build_source(dir)) return false;
    if (!overflow) return true;
    sqlite3 *db = NULL;
    bool ok = sqlite3_open(ppath, &db) == SQLITE_OK && flip_many_tables(db);
    if (db) sqlite3_close(db);
    return ok;
}

static bool flip_refuses_incomplete(bool overflow)
{
    char dir[256], ppath[300], cpath[300], err[256];
    test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", overflow ? "overflow" : "empty_dst");
    snprintf(ppath, sizeof(ppath), "%s/progress.kv", dir);
    snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);
    bool ok = flip_build_many_source(dir, ppath, overflow);
    sqlite3 *db = NULL;
    if (ok) ok = consensus_db_migrate_from_progress(dir, err, sizeof(err));
    if (ok) ok = sqlite3_open(cpath, &db) == SQLITE_OK;
    if (ok && !overflow) ok = flip_exec(db, "DELETE FROM coins");
    if (ok) ok = !consensus_db_finalize_flip(dir, db, err, sizeof(err));
    if (ok) ok = flip_marker_absent(db) && flip_count(ppath, "coins") == 3;
    if (db) sqlite3_close(db);
    test_cleanup_tmpdir(dir);
    return ok;
}

static bool flip_deferred_retry(unsigned mode)
{
    char dir[256], cpath[300], ppath[300], err[256];
    test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "deferred");
    snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);
    snprintf(ppath, sizeof(ppath), "%s/progress.kv", dir);
    sqlite3 *db = NULL;
    bool ok = flip_build_source(dir) && consensus_db_migrate_from_progress(dir, err, sizeof(err));
    if (ok) ok = sqlite3_open(cpath, &db) == SQLITE_OK;
    if (ok) ok = flip_exec(db, "DELETE FROM coins WHERE txid=(SELECT min(txid) FROM coins)");
    if (ok && mode == 1) ok = flip_exec(db,
        "DELETE FROM progress_meta WHERE key='migrated_progress_coins_count'");
    if (ok && mode == 2) ok = flip_exec(db,
        "UPDATE progress_meta SET value=99 WHERE key='migrated_progress_coins_count'");
    if (db) sqlite3_close(db);
    if (ok) ok = consensus_db_drop_migrated_from_progress(dir, err, sizeof(err)) == (mode != 2);
    if (ok) ok = flip_table_exists(ppath, "coins") == (mode == 2);
    test_cleanup_tmpdir(dir);
    return ok;
}

static bool flip_empty_kernel(void)
{
    char dir[256], ppath[300], err[256]; sqlite3 *db = NULL;
    test_make_tmpdir(dir, sizeof(dir), "consensus_db_flip", "empty_kernel");
    snprintf(ppath, sizeof(ppath), "%s/progress.kv", dir);
    bool ok = sqlite3_open(ppath, &db) == SQLITE_OK && flip_ensure_source_schemas(db);
    if (db) sqlite3_close(db);
    if (ok) ok = consensus_db_migrate_from_progress(dir, err, sizeof(err));
    if (ok) ok = consensus_db_drop_migrated_from_progress(dir, err, sizeof(err));
    if (ok) ok = !flip_table_exists(ppath, "coins");
    test_cleanup_tmpdir(dir);
    return ok;
}

static int test_consensus_db_flip_platform_arm(void);
static int test_consensus_db_flip_platform_arm(void)
{
    int failures = 0;

    CKF("empty destination refuses drop and marker", flip_refuses_incomplete(false));
    CKF("deferred flip succeeds after live coin spend", flip_deferred_retry(0));
    CKF("legacy deferred flip succeeds after live coin spend", flip_deferred_retry(1));
    CKF("mismatching migrated source count refuses drop", flip_deferred_retry(2));
    CKF("schema scan overflow refuses drop and marker", flip_refuses_incomplete(true));
    CKF("matching empty kernels migrate and drop", flip_empty_kernel());

    failures += flip_check_fresh_noop();
    failures += flip_check_populated_split();
    failures += flip_check_crash_at_migrate();
    failures += flip_check_crash_at_drop();
    failures += flip_check_kernel_store_path_fallback();
    failures += flip_check_steady_state_finalize();
    failures += flip_check_downgrade_refusal();

    printf("consensus_db_flip: %d failures\n", failures);
    return failures;
}
#else  /* _WIN32 */
/* Windows has no fork()/waitpid process model; this group's fork crash-window flip-proof lane
 * cannot run here. Skipped loudly rather than faked. */
static int test_consensus_db_flip_platform_arm(void)
{
    printf("consensus_db_flip: SKIP (Windows): fork crash-window flip-proof lane\n");
    return 0;
}
#endif

int test_consensus_db_flip(void)
{
    return test_consensus_db_flip_platform_arm();
}
