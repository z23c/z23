/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: a SQLite step that fails is an error, never "no row". Each case
 * injects a deterministic SQLITE_INTERRUPT through sqlite3_progress_handler
 * on an isolated fixture database and requires the reader to report failure
 * instead of a short or empty answer:
 *   - coins_kv_get_coins_sqlite: a fill scan cut short must not hand back a
 *     partial coins set as complete (live outputs would read as spent);
 *   - db_utxo_serialize_snapshot: a UTXO walk cut short must not produce a
 *     truncated snapshot reported as written, with a valid-looking SHA3;
 *   - script_validate_log_verdict_at: a failed read must be -1 (the caller's
 *     fatal path), not 0 (no verdict row, which skips the hash binding).
 * The handler is counted first on an uninterrupted call so the interrupt
 * lands at a known point of the same deterministic statement sequence.
 */

#include "test/test_core.h"

#include "coins/coins_view.h"
#include "core/uint256.h"
#include "models/database.h"
#include "models/database_internal.h"
#include "models/database_lifetime.h"
#include "models/leveldb_store.h"
#include "models/schema_migration.h"
#include "models/utxo.h"
#include "primitives/transaction.h"
#include "storage/coins_kv.h"
#include "util/blocker.h"

#include "../../../engine/jobs/src/script_validate_log_store.h"

#include <sqlite3.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SSE_CHECK(name, expr) do {                                         \
    if (expr) { printf("  sqlite_step_errors: %s... OK\n", (name)); }      \
    else { printf("  sqlite_step_errors: %s... FAIL\n", (name));           \
           failures++; }                                                    \
} while (0)

/* Counts VM callbacks; interrupts from the fire_at-th one on (0 = never). */
struct sse_budget {
    long calls;
    long fire_at;
};

static int sse_progress(void *ctx)
{
    struct sse_budget *b = ctx;
    b->calls++;
    return b->fire_at > 0 && b->calls >= b->fire_at;
}

static void sse_arm(sqlite3 *db, struct sse_budget *b, long fire_at)
{
    b->calls = 0;
    b->fire_at = fire_at;
    sqlite3_progress_handler(db, 1, sse_progress, b);
}

static void sse_disarm(sqlite3 *db)
{
    sqlite3_progress_handler(db, 0, NULL, NULL);
}

/* ── coins_kv_get_coins_sqlite: interrupt inside the second (fill) scan ── */

enum { SSE_VOUTS = 64 };

static bool sse_seed_coins(sqlite3 *db, const uint8_t txid[32])
{
    uint8_t script[3] = {0x51, 0x52, 0x53};
    if (!coins_kv_ensure_schema(db))
        return false;
    for (uint32_t v = 0; v < SSE_VOUTS; v++)
        if (!coins_kv_add(db, txid, v, 1000 + (int64_t)v, 7, false, script,
                          sizeof(script)))
            return false;
    return true;
}

static int sse_case_coins_fill_scan(sqlite3 *db)
{
    int failures = 0;
    uint8_t txid[32];
    memset(txid, 0x5c, sizeof(txid));
    SSE_CHECK("coins fixture seeds 64 outputs", sse_seed_coins(db, txid));

    struct coins c;
    struct sse_budget b;
    sse_arm(db, &b, 0);
    bool whole = coins_kv_get_coins_sqlite(db, txid, &c);
    long full = b.calls;
    sse_disarm(db);
    SSE_CHECK("uninterrupted read returns every output",
              whole && c.num_vout == SSE_VOUTS);
    coins_free(&c);

    /* The size scan and the fill scan run the same query over the same rows,
     * so three quarters of the way through lands inside the fill scan. */
    sse_arm(db, &b, (full * 3) / 4);
    bool got = coins_kv_get_coins_sqlite(db, txid, &c);
    bool fired = b.calls >= b.fire_at;
    sse_disarm(db);
    SSE_CHECK("interrupt fired during the read", fired && full > 8);
    SSE_CHECK("a fill scan cut short is a failure, not a partial set", !got);
    if (got)
        coins_free(&c);
    return failures;
}

/* ── db_utxo_serialize_snapshot: interrupt in the middle of the walk ────── */

static bool sse_seed_utxos(struct node_db *ndb, int n)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(ndb->db,
            "INSERT INTO utxos(txid,vout,value,script,script_type,height,"
            "is_coinbase) VALUES(?,0,5000,x'51',0,?,0)",
            -1, &st, NULL) != SQLITE_OK)
        return false;
    bool ok = node_db_exec(ndb, "BEGIN");
    for (int i = 0; ok && i < n; i++) {
        uint8_t txid[32];
        memset(txid, 0, sizeof(txid));
        txid[0] = (uint8_t)(i >> 8);
        txid[1] = (uint8_t)i;
        txid[31] = 0x77;
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, txid, 32, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 2, 10 + i);
        ok = sqlite3_step(st) == SQLITE_DONE;  // raw-sql-ok:test-fixture-setup
    }
    sqlite3_finalize(st);
    return ok && node_db_exec(ndb, "COMMIT");
}

static int sse_case_utxo_snapshot(const char *dir)
{
    int failures = 0;
    char dbpath[512], snap[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    snprintf(snap, sizeof(snap), "%s/utxo.snap", dir);

    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    bool open = node_db_open(&ndb, dbpath);
    SSE_CHECK("node.db fixture opens", open);
    if (!open)
        return failures;
    SSE_CHECK("node.db fixture seeds 200 utxos", sse_seed_utxos(&ndb, 200));

    uint8_t sha3[32];
    struct sse_budget b;
    sse_arm(ndb.db, &b, 0);
    int64_t whole = db_utxo_serialize_snapshot(&ndb, snap, 50, sha3);
    long full = b.calls;
    sse_disarm(ndb.db);
    SSE_CHECK("uninterrupted snapshot writes every utxo", whole == 200);

    sse_arm(ndb.db, &b, full / 2);
    int64_t cut = db_utxo_serialize_snapshot(&ndb, snap, 50, sha3);
    bool fired = b.calls >= b.fire_at;
    sse_disarm(ndb.db);
    static const uint8_t zero[32];
    SSE_CHECK("interrupt fired during the walk", fired && full > 8);
    SSE_CHECK("a walk cut short fails the snapshot", cut == -1);
    SSE_CHECK("a failed snapshot leaves no commitment",
              memcmp(sha3, zero, sizeof(zero)) == 0);
    node_db_close(&ndb);
    return failures;
}

/* ── script_validate_log_verdict_at: a failed read is -1, not "no row" ─── */

static int sse_case_verdict_at(sqlite3 *db)
{
    int failures = 0;
    SSE_CHECK("verdict fixture table",
              sqlite3_exec(db,
                  "CREATE TABLE script_validate_log(height INTEGER PRIMARY "
                  "KEY, ok INTEGER, status TEXT, block_hash BLOB);"
                  "INSERT INTO script_validate_log VALUES(5,1,'ok',"
                  "zeroblob(32));", NULL, NULL, NULL) == SQLITE_OK);

    struct script_validate_verdict_row row;
    SSE_CHECK("uninterrupted read finds the row",
              script_validate_log_verdict_at(db, 5, &row) == 1);

    struct sse_budget b;
    sse_arm(db, &b, 1);
    int rc = script_validate_log_verdict_at(db, 5, &row);
    int err = sqlite3_extended_errcode(db);
    sse_disarm(db);
    SSE_CHECK("an interrupted read is an error (-1), not absent (0)",
              rc == -1);
    SSE_CHECK("the failing sqlite code stays readable for fault routing",
              (err & 0xff) == SQLITE_INTERRUPT);
    return failures;
}

static int sse_case_wal_probe(struct node_db *ndb)
{
    int failures = 0;
    struct sse_budget b;
    struct wal_ckpt_record result;
    sse_arm(ndb->db, &b, 1);
    bool ok = node_db_wal_checkpoint_result(ndb, &result);
    sse_disarm(ndb->db);
    SSE_CHECK("journal mode interrupt was reached", b.calls >= 1);
    SSE_CHECK("journal mode interrupt is a checkpoint error",
              !ok && result.rc == SQLITE_INTERRUPT &&
              result.outcome != WAL_CKPT_DRAINED);
    SSE_CHECK("checkpoint works after the interrupt",
              node_db_wal_checkpoint_result(ndb, &result));
    return failures;
}

static bool sse_migration_called;

static bool sse_migration_up(struct node_db *ndb)
{
    sse_migration_called = true;
    return node_db_exec(ndb, "CREATE TABLE sse_migration_ran(id INTEGER)");
}

static int sse_deny_state_read(void *ctx, int action, const char *table,
                               const char *column, const char *db,
                               const char *trigger)
{
    (void)ctx;
    (void)column;
    (void)db;
    (void)trigger;
    return action == SQLITE_READ && table && strcmp(table, "node_state") == 0
        ? SQLITE_DENY : SQLITE_OK;
}

static int sse_case_migration_version(struct node_db *ndb)
{
    int failures = 0;
    int before = node_db_schema_version(ndb);
    bool registered = schema_migration_register(before + 1, "sse migration",
                                                sse_migration_up, NULL);
    SSE_CHECK("migration fixture registers", registered);
    if (!registered)
        return failures;
    sse_migration_called = false;
    SSE_CHECK("version read denial installs",
              sqlite3_set_authorizer(ndb->db, sse_deny_state_read, NULL) ==
              SQLITE_OK);
    int rc = schema_migration_run_pending(ndb);
    SSE_CHECK("version read denial clears",
              sqlite3_set_authorizer(ndb->db, NULL, NULL) == SQLITE_OK);
    schema_migration_clear();
    SSE_CHECK("failed version read aborts the migration",
              rc == -1 && node_db_schema_version(ndb) == before &&
              sqlite3_get_autocommit(ndb->db));
    SSE_CHECK("failed read leaves migration body unrun", !sse_migration_called);
    return failures;
}

static int sse_case_long_op(sqlite3 *db)
{
    int failures = 0;
    struct db_long_op_progress progress;
    struct blocker_snapshot snapshot;
    const char *sql = "WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL "
                      "SELECT x+1 FROM n WHERE x<10000) SELECT sum(x) FROM n";
    db_long_op_start(db, &progress, "sse long op", ":memory:");
    progress.start_ms -= ZCL_DB_LONG_OP_DEADLINE_MS;
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    SSE_CHECK("quiet operation monitors its deadline",
              rc == SQLITE_OK && !progress.log_enabled &&
              blocker_find_by_id("db.maintenance_slow", &snapshot));
    db_long_op_finish(db, &progress, rc == SQLITE_OK, rc);
    SSE_CHECK("finishing clears the deadline blocker",
              !blocker_find_by_id("db.maintenance_slow", &snapshot));
    uint64_t callbacks = progress.callbacks;
    SSE_CHECK("finishing unregisters progress",
              sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK &&
              progress.callbacks == callbacks);
    return failures;
}

static int sse_case_leveldb_null(void)
{
    int failures = 0;
    struct ar_errors errors;
    struct leveldb_store store = {0};
    SSE_CHECK("LevelDB validation rejects missing store",
              !leveldb_store_validate(NULL, &errors));
    SSE_CHECK("LevelDB validation rejects missing errors",
              !leveldb_store_validate(&store, NULL));
    SSE_CHECK("LevelDB save rejects missing store", !leveldb_store_save(NULL));
    return failures;
}

static int sse_case_lifetime_errno(const char *dir)
{
    int failures = 0;
    char path[512], wal[512];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    snprintf(wal, sizeof(wal), "%s/node.db-wal", dir);
    SSE_CHECK("lifetime VFS installs", db_lifetime_install());
    sqlite3 *db = NULL;
    struct db_lifetime_scope owner;
    db_lifetime_scope_enter(&owner, "node_db.canonical",
                            DB_LIFETIME_BACKING_OWNER, 0);
    int rc = sqlite3_open(path, &db);
    db_lifetime_scope_leave(&owner);
    SSE_CHECK("lifetime fixture opens", rc == SQLITE_OK);
    if (rc == SQLITE_OK) {
        rc = db_lifetime_unlink(wal, "sse borrower", DB_LIFETIME_HANDLE_OWNER, 0);
        int err = errno;
        SSE_CHECK("refusal survives logging a missing sidecar",
                  rc == -1 && err == EPERM);
    }
    sqlite3_close(db);
    return failures;
}

static int sse_case_preflight_floor(const char *path)
{
    int failures = 0;
    struct node_db ndb = {0};
    bool open = node_db_open(&ndb, path);
    SSE_CHECK("floor fixture opens", open);
    if (!open)
        return failures;
    int32_t version = NODE_DB_MAX_SCHEMA + 1;
    int32_t floor = -1;
    SSE_CHECK("floor fixture writes malformed floor",
              node_db_state_set(&ndb, "schema_version", &version, sizeof(version)) &&
              node_db_state_set(&ndb, "schema_compat_floor", &floor, sizeof(floor)));
    node_db_close(&ndb);
    struct node_db_schema_report report;
    SSE_CHECK("preflight rejects a negative compatibility floor",
              node_db_schema_report_for_path(path, &report) && report.unknown);
    return failures;
}

int test_sqlite_step_errors(void);
int test_sqlite_step_errors(void)
{
    int failures = 0;
    SSE_CHECK("linked SQLite version matches the selected header",
              sqlite3_libversion_number() == SQLITE_VERSION_NUMBER &&
              SQLITE_VERSION_NUMBER == 3051003);
    SSE_CHECK("linked SQLite source identity matches the selected header",
              strcmp(sqlite3_sourceid(), SQLITE_SOURCE_ID) == 0);
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "sqlite_step_errors", "main");

    char path[512];
    snprintf(path, sizeof(path), "%s/fixture.sqlite", dir);
    sqlite3 *db = NULL;
    bool open = sqlite3_open(path, &db) == SQLITE_OK;
    SSE_CHECK("fixture database opens", open);
    if (open) {
        failures += sse_case_coins_fill_scan(db);
        failures += sse_case_verdict_at(db);
        failures += sse_case_long_op(db);
    }
    sqlite3_close(db);

    failures += sse_case_utxo_snapshot(dir);
    struct node_db ndb = {0};
    bool memory_open = node_db_open(&ndb, ":memory:");
    SSE_CHECK("migration and checkpoint fixture opens", memory_open);
    if (memory_open) {
        failures += sse_case_wal_probe(&ndb);
        failures += sse_case_migration_version(&ndb);
        node_db_close(&ndb);
    }
    failures += sse_case_leveldb_null();
    snprintf(path, sizeof(path), "%s/floor.sqlite", dir);
    failures += sse_case_preflight_floor(path);
    char lifetime_dir[256];
    test_make_tmpdir(lifetime_dir, sizeof(lifetime_dir), "sqlite_step_errors",
                     "lifetime");
    failures += sse_case_lifetime_errno(lifetime_dir);
    test_cleanup_tmpdir(lifetime_dir);
    test_cleanup_tmpdir(dir);
    return failures;
}
