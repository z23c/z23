/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit + fixture tests for consensus_db — the one-time, integrity-verified
 * migration of the reducer's consensus kernel atomic set out of progress.kv
 * into a dedicated consensus.db.
 *
 * The load-bearing assertions:
 *   1. A populated progress.kv migrates into a consensus.db whose kernel
 *      fingerprint (SHA3 UTXO commitment + every kernel-table row count)
 *      equals the source byte-for-byte.
 *   2. The migration is idempotent (no-op once consensus.db exists) and a
 *      clean no-op on a fresh node (no progress.kv), never creating an empty
 *      consensus.db.
 *   3. REFUSAL: the verify predicate the migration gates on
 *      (consensus_db_kernel_stats_match) rejects a diverging SHA3 commitment
 *      and a diverging row count with a typed message, and a migration whose
 *      copy fails leaves NO consensus.db behind (fail fast, never half-state). */

#include "test/test_core.h"

#include "storage/anchor_kv.h"
#include "storage/ironwood_frontier_store.h"
#include "storage/consensus_db.h"
#include "storage/coins_kv.h"
#include "storage/nullifier_kv.h"
#include "storage/progress_store.h"
#include "util/stage.h"

#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CK(name, expr) do {                                                 \
    if (expr) { printf("  consensus_db_migrate: %s... OK\n", (name)); }      \
    else { printf("  consensus_db_migrate: %s... FAIL\n", (name)); failures++; } \
} while (0)

static void cdbt_txid(uint8_t out[32], uint8_t tag)
{
    memset(out, 0, 32);
    out[0] = tag;
    out[31] = 0xC0;
}

static bool cdbt_exec(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK && err) {
        printf("    (exec failed: %s)\n", err);
    }
    if (err) sqlite3_free(err);
    return rc == SQLITE_OK;
}

/* Open the read-write source database at <dir>/progress.kv; on failure any
 * partial handle is closed and *db_out is left untouched. */
static bool cdbt_open_source_db(const char *dir, sqlite3 **db_out)
{
    char path[300];
    snprintf(path, sizeof(path), "%s/progress.kv", dir);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    *db_out = db;
    return true;
}

/* Ensure every schema the kernel snapshot reads from the source db. */
static bool cdbt_ensure_source_schemas(sqlite3 *db)
{
    return coins_kv_ensure_schema(db) && anchor_kv_ensure_schema(db) &&
           nullifier_kv_ensure_schema(db) && progress_meta_table_ensure(db) &&
           stage_table_ensure(db);
}

/* Seed the 3 coins rows (index 0 is the coinbase) into the source db. */
static bool cdbt_seed_source_coins(sqlite3 *db)
{
    bool ok = true;
    for (int i = 0; ok && i < 3; i++) {
        uint8_t txid[32];
        cdbt_txid(txid, (uint8_t)(0x10 + i));
        uint8_t script[4] = {0x76, 0xa9, 0x14, (uint8_t)i};
        ok = coins_kv_add(db, txid, (uint32_t)i, 5000 + i, 100 + i,
                          i == 0, script, sizeof(script));
    }
    return ok;
}

/* Insert the sprout/sapling anchors and both anchor_state rows. */
static bool cdbt_insert_source_anchor_rows(sqlite3 *db)
{
    return cdbt_exec(db,
               "INSERT INTO sprout_anchors(anchor,height,tree) "
               "VALUES(x'aa01',101,x'01')") &&
           cdbt_exec(db,
               "INSERT INTO sapling_anchors(anchor,height,tree) "
               "VALUES(x'bb01',102,x'02')") &&
           cdbt_exec(db,
               "INSERT INTO anchor_state(pool,activation_cursor) VALUES(0,0)") &&
           cdbt_exec(db,
               "INSERT INTO anchor_state(pool,activation_cursor) VALUES(1,102)");
}

/* Insert the two nullifier rows. */
static bool cdbt_insert_source_nullifier_rows(sqlite3 *db)
{
    return cdbt_exec(db,
               "INSERT INTO nullifiers(nf,pool,height) VALUES(x'cc01',0,50)") &&
           cdbt_exec(db,
               "INSERT INTO nullifiers(nf,pool,height) VALUES(x'cc02',1,51)");
}

/* Insert both stage cursors and the progress_meta row. */
static bool cdbt_insert_source_cursor_and_meta_rows(sqlite3 *db)
{
    return cdbt_exec(db,
               "INSERT INTO stage_cursor(name,cursor,updated_at) "
               "VALUES('utxo_apply',100,1)") &&
           cdbt_exec(db,
               "INSERT INTO stage_cursor(name,cursor,updated_at) "
               "VALUES('proof_validate',101,1)") &&
           cdbt_exec(db,
               "INSERT INTO progress_meta(key,value) "
               "VALUES('coins_applied_height',x'64')");
}

/* Build a populated progress.kv at <dir>/progress.kv with a small but complete
 * kernel: 3 coins, 1 sprout + 1 sapling anchor, 2 anchor_state rows, 2
 * nullifiers, 2 stage cursors, 1 progress_meta row. Returns true on success. */
static bool cdbt_build_source(const char *dir)
{
    sqlite3 *db = NULL;
    if (!cdbt_open_source_db(dir, &db)) {
        return false;
    }
    bool ok = cdbt_ensure_source_schemas(db) && cdbt_seed_source_coins(db);
    ok = ok && cdbt_insert_source_anchor_rows(db) &&
          cdbt_insert_source_nullifier_rows(db) &&
          cdbt_insert_source_cursor_and_meta_rows(db);
    sqlite3_close(db);
    return ok;
}

/* A real checkpoint store is an extra kernel table pair, not one of the
 * seven schema-precreated fingerprint tables. Exercise the actual DDL-copy
 * migration, preserving duplicate roots at distinct heights and counts. */
static bool cdbt_seed_ironwood(sqlite3 *db)
{
    uint8_t genesis_parent[32] = {1}, h0[32] = {2}, h1[32] = {3}, h2[32] = {4};
    uint8_t empty[32] = {9}, root[32] = {8}, one[41] = {1, 1}, two[41] = {1, 2};
    one[9] = 1; two[9] = 2;
    struct ironwood_checkpoint_session session = {0};
    return cdbt_exec(db, "BEGIN") && ironwood_checkpoint_ensure_schema(db) &&
        ironwood_checkpoint_begin_replay(db, genesis_parent, empty) &&
        ironwood_checkpoint_refresh(db, &session) &&
        ironwood_checkpoint_append(&session, 0, h0, genesis_parent, empty, 0, NULL, 0) &&
        ironwood_checkpoint_append(&session, 1, h1, h0, root, 1, one, sizeof(one)) &&
        ironwood_checkpoint_append(&session, 2, h2, h1, root, 2, two, sizeof(two)) &&
        cdbt_exec(db, "COMMIT");
}
static bool cdbt_ironwood_indexes(sqlite3 *db)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND tbl_name='ironwood_checkpoints' AND name IN ('ironwood_checkpoints_root','ironwood_checkpoints_payload')",
            -1, &s, NULL) != SQLITE_OK) return false;
    bool ok = sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == 2; // raw-sql-ok:test-fixture
    sqlite3_finalize(s);
    return ok;
}

static bool cdbt_check_ironwood(sqlite3 *db)
{
    uint8_t root[32] = {8};
    struct ironwood_checkpoint_session session = {0};
    struct ironwood_checkpoint row = {0};
    return cdbt_exec(db, "BEGIN") && cdbt_ironwood_indexes(db) && ironwood_checkpoint_refresh(db, &session) &&
        ironwood_checkpoint_find_root(&session, 2, root, &row) == IRONWOOD_CHECKPOINT_FOUND &&
        row.height == 1 && row.count == 1 && row.payload_size == 41 && row.payload[9] == 1 &&
        ironwood_checkpoint_find_root(&session, 3, root, &row) == IRONWOOD_CHECKPOINT_FOUND &&
        row.height == 2 && row.count == 2 && row.payload_size == 41 && row.payload[9] == 2 &&
        cdbt_exec(db, "COMMIT");
}
static bool cdbt_ironwood_migration(void)
{
    char dir[256], path[300], err[256]; sqlite3 *db = NULL;
    test_make_tmpdir(dir, sizeof(dir), "consensus_db_migrate", "ironwood");
    bool ok = cdbt_build_source(dir);
    snprintf(path, sizeof(path), "%s/progress.kv", dir);
    if (ok) ok = sqlite3_open(path, &db) == SQLITE_OK && cdbt_seed_ironwood(db);
    if (db) { if (sqlite3_close(db) != SQLITE_OK) ok = false; db = NULL; }
    if (ok) ok = consensus_db_migrate_from_progress(dir, err, sizeof(err));
    snprintf(path, sizeof(path), "%s/consensus.db", dir);
    if (ok) ok = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK && cdbt_check_ironwood(db);
    if (db && sqlite3_close(db) != SQLITE_OK) ok = false;
    test_cleanup_tmpdir(dir);
    return ok;
}

/* Read the source kernel fingerprint by reopening <dir>/progress.kv. */
static bool cdbt_source_stats(const char *dir,
                              struct consensus_db_kernel_stats *out)
{
    char path[300];
    snprintf(path, sizeof(path), "%s/progress.kv", dir);
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    bool ok = consensus_db_read_kernel_stats(db, out, NULL, 0);
    sqlite3_close(db);
    return ok;
}

static int cdbt_interrupt(void *unused)
{
    (void)unused;
    return 1;
}

struct cdbt_count_fault { sqlite3 *db; bool step; bool schema; };

static int cdbt_deny_count(void *ctx, int op, const char *a, const char *b,
                          const char *schema, const char *trigger)
{
    struct cdbt_count_fault *fault = ctx;
    (void)a; (void)schema; (void)trigger;
    if (fault->schema && op == SQLITE_READ)
        return SQLITE_DENY;
    if (op != SQLITE_FUNCTION || !b || strcmp(b, "count") != 0)
        return SQLITE_OK;
    if (!fault->step)
        return SQLITE_DENY;
    sqlite3_progress_handler(fault->db, 1, cdbt_interrupt, NULL);
    return SQLITE_OK;
}

/* Inject prepare, step and schema-probe failures without corrupting fixtures. */
static bool cdbt_stats_fail_closed(bool step, bool schema)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    struct consensus_db_kernel_stats stats;
    bool ok = cdbt_ensure_source_schemas(db);
    struct cdbt_count_fault fault = {db, step, schema};
    sqlite3_set_authorizer(db, cdbt_deny_count, &fault);
    if (ok) ok = !consensus_db_read_kernel_stats(db, &stats, NULL, 0);
    sqlite3_progress_handler(db, 0, NULL, NULL);
    sqlite3_set_authorizer(db, NULL, NULL);
    sqlite3_close(db);
    return ok;
}

static bool cdbt_stale_tmp_refused(void)
{
    char dir[256], stale[320], dest[320], err[256];
    test_make_tmpdir(dir, sizeof(dir), "consensus_db_migrate", "stale_tmp");
    snprintf(stale, sizeof(stale), "%s/consensus.db.tmp-wal", dir);
    snprintf(dest, sizeof(dest), "%s/consensus.db", dir);
    bool ok = cdbt_build_source(dir) && mkdir(stale, 0700) == 0;
    if (ok) ok = !consensus_db_migrate_from_progress(dir, err, sizeof(err));
    ok = ok && access(dest, F_OK) != 0 && access(stale, F_OK) == 0;
    test_cleanup_tmpdir(dir);
    return ok;
}

int test_consensus_db_migrate(void);
int test_consensus_db_migrate(void)
{
    int failures = 0;
    char err[256];

    CK("count prepare errors fail closed", cdbt_stats_fail_closed(false, false));
    CK("count step errors fail closed", cdbt_stats_fail_closed(true, false));
    CK("schema probe errors fail closed", cdbt_stats_fail_closed(false, true));
    CK("stale tmp family cleanup errors refuse migration", cdbt_stale_tmp_refused());

    CK("Ironwood checkpoint rows and indexes survive migration",
       cdbt_ironwood_migration());

    /* ── Fresh node: no progress.kv ──────────────────────────────── */
    char fresh[256];
    test_make_tmpdir(fresh, sizeof(fresh), "consensus_db_migrate", "fresh");
    char fresh_c[300];
    snprintf(fresh_c, sizeof(fresh_c), "%s/consensus.db", fresh);
    CK("fresh node migrate returns success",
       consensus_db_migrate_from_progress(fresh, err, sizeof(err)));
    CK("fresh node creates no consensus.db", access(fresh_c, F_OK) != 0);
    test_cleanup_tmpdir(fresh);

    /* ── Populated progress.kv migrates + verifies ───────────────── */
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "consensus_db_migrate", "main");
    char cpath[300];
    snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);

    CK("source progress.kv builds", cdbt_build_source(dir));

    struct consensus_db_kernel_stats src_stats;
    CK("source fingerprint reads", cdbt_source_stats(dir, &src_stats));

    err[0] = '\0';
    CK("migrate succeeds",
       consensus_db_migrate_from_progress(dir, err, sizeof(err)));
    CK("consensus.db created", access(cpath, F_OK) == 0);

    struct consensus_db_kernel_stats dst_stats;
    {
        sqlite3 *cdb = NULL;
        CK("consensus.db opens",
           sqlite3_open_v2(cpath, &cdb, SQLITE_OPEN_READONLY, NULL) ==
               SQLITE_OK);
        CK("dst fingerprint reads",
           cdb && consensus_db_read_kernel_stats(cdb, &dst_stats, NULL, 0));
        if (cdb) sqlite3_close(cdb);
    }

    CK("progress_meta includes migration count", dst_stats.table_rows[5] == src_stats.table_rows[5] + 1);
    dst_stats.table_rows[5]--; /* The verified-copy receipt is destination-only. */
    err[0] = '\0';
    CK("migrated fingerprint matches source byte-for-byte",
       consensus_db_kernel_stats_match(&src_stats, &dst_stats, err, sizeof(err)));
    /* Stable table order: coins,sprout,sapling,anchor_state,nullifiers,meta,stage */
    CK("coins rows copied (3)", dst_stats.table_rows[0] == 3);
    CK("sprout_anchors copied (1)", dst_stats.table_rows[1] == 1);
    CK("sapling_anchors copied (1)", dst_stats.table_rows[2] == 1);
    CK("anchor_state copied (2)", dst_stats.table_rows[3] == 2);
    CK("nullifiers copied (2)", dst_stats.table_rows[4] == 2);
    CK("progress_meta copied (1)", dst_stats.table_rows[5] == 1);
    CK("stage_cursor copied (2)", dst_stats.table_rows[6] == 2);

    /* ── Idempotent ─────────────────────────────────────────────── */
    CK("idempotent second migrate is a no-op success",
       consensus_db_migrate_from_progress(dir, err, sizeof(err)));

    /* ── Refusal: verify predicate rejects divergence ───────────── */
    {
        struct consensus_db_kernel_stats bad = src_stats;
        bad.coins_commit[0] ^= 0xffu;
        err[0] = '\0';
        CK("diverging SHA3 commitment refused",
           !consensus_db_kernel_stats_match(&src_stats, &bad, err, sizeof(err)) &&
               strstr(err, "sha3") != NULL);
    }
    {
        struct consensus_db_kernel_stats bad = src_stats;
        bad.table_rows[6] += 1; /* stage_cursor count off by one */
        err[0] = '\0';
        CK("diverging row count refused",
           !consensus_db_kernel_stats_match(&src_stats, &bad, err, sizeof(err)) &&
               strstr(err, "count") != NULL);
    }
    test_cleanup_tmpdir(dir);

    /* ── Refusal end-to-end: a copy that cannot faithfully reproduce the
     *    source leaves NO consensus.db. Model it with a source `coins` table
     *    that carries an extra column, so `INSERT ... SELECT *` fails. ── */
    {
        char bdir[256];
        test_make_tmpdir(bdir, sizeof(bdir), "consensus_db_migrate", "refuse");
        char bpath[300], bc[300];
        snprintf(bpath, sizeof(bpath), "%s/progress.kv", bdir);
        snprintf(bc, sizeof(bc), "%s/consensus.db", bdir);
        sqlite3 *sdb = NULL;
        bool built = sqlite3_open(bpath, &sdb) == SQLITE_OK &&
                     cdbt_exec(sdb,
                         "CREATE TABLE coins (txid BLOB NOT NULL, vout INTEGER "
                         "NOT NULL, value INTEGER NOT NULL, height INTEGER NOT "
                         "NULL, is_coinbase INTEGER NOT NULL, script BLOB NOT "
                         "NULL, extra INTEGER NOT NULL, PRIMARY KEY(txid,vout)) "
                         "WITHOUT ROWID") &&
                     cdbt_exec(sdb,
                         "INSERT INTO coins VALUES(x'01',0,1,1,0,x'00',7)");
        if (sdb) sqlite3_close(sdb);
        CK("refusal fixture builds", built);
        err[0] = '\0';
        CK("migrate refuses a non-reproducible copy",
           !consensus_db_migrate_from_progress(bdir, err, sizeof(err)));
        CK("refused migrate leaves no consensus.db", access(bc, F_OK) != 0);
        char btmp[320];
        snprintf(btmp, sizeof(btmp), "%s/consensus.db.tmp", bdir);
        CK("refused migrate leaves no consensus.db.tmp",
           access(btmp, F_OK) != 0);
        test_cleanup_tmpdir(bdir);
    }

    printf("consensus_db_migrate: %d failures\n", failures);
    return failures;
}
