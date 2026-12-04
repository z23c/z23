/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Background explorer address-table backfill. Owns a private SQLite handle;
 * writes only addresses and its node_state completion marker. */

#include "platform/time_compat.h"
#include "config/boot_internal.h"
#include "util/log_macros.h"
#include "util/ar_step_readonly.h"
#include "util/thread_registry.h"
#include <sqlite3.h>

static bool backfill_sqlite_ok(sqlite3 *db, int rc, const char *operation)
{
    if (rc == SQLITE_OK) return true;
    LOG_ERROR("address_backfill", "%s failed (rc=%d): %s", operation, rc,
              db ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
    return false;
}

static bool backfill_exec(sqlite3 *db, const char *sql)
{
    return backfill_sqlite_ok(db, sqlite3_exec(db, sql, NULL, NULL, NULL), sql);
}

static bool backfill_setup(sqlite3 *db)
{
    /* No mmap: a concurrent WAL writer can invalidate mapped scan pages.
     * Keep temporary aggregation on disk and the page cache at 32 MiB. */
    return backfill_sqlite_ok(db, sqlite3_busy_timeout(db, 60000), "busy timeout") &&
        backfill_exec(db, "PRAGMA mmap_size=0") &&
        backfill_exec(db, "PRAGMA temp_store=FILE") &&
        backfill_exec(db, "PRAGMA cache_size=-32768") &&
        backfill_exec(db,
            "CREATE TABLE IF NOT EXISTS addresses ("
            "address_hash BLOB PRIMARY KEY,"
            "script_type INTEGER NOT NULL DEFAULT 0,"
            "balance INTEGER NOT NULL DEFAULT 0,"
            "utxo_count INTEGER NOT NULL DEFAULT 0,"
            "first_seen_height INTEGER NOT NULL DEFAULT 0,"
            "last_seen_height INTEGER NOT NULL DEFAULT 0)") &&
        backfill_exec(db, "CREATE INDEX IF NOT EXISTS idx_utxo_address"
                          " ON utxos(address_hash) WHERE address_hash IS NOT NULL");
}

static bool backfill_prepare(sqlite3 *db, sqlite3_stmt **cursor, sqlite3_stmt **upsert)
{
    return backfill_sqlite_ok(db, sqlite3_prepare_v2(db,
        "SELECT DISTINCT address_hash FROM utxos "
        "WHERE address_hash IS NOT NULL ORDER BY address_hash",
        -1, cursor, NULL), "prepare address cursor") &&
        backfill_sqlite_ok(db, sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO addresses "
        "(address_hash, script_type, balance, utxo_count, "
        "first_seen_height, last_seen_height) "
        "SELECT address_hash, MAX(script_type), SUM(value), count(*), "
        "MIN(height), MAX(height) FROM utxos WHERE address_hash = ?1",
        -1, upsert, NULL), "prepare address aggregate");
}

static bool backfill_upsert(sqlite3 *db, sqlite3_stmt *cursor, sqlite3_stmt *upsert)
{
    const void *hash = sqlite3_column_blob(cursor, 0);
    int len = sqlite3_column_bytes(cursor, 0);
    if (!hash || len <= 0) {
        LOG_ERROR("address_backfill", "Cannot update explorer addresses: an unspent output has a missing or empty address identifier. Include this message when reporting the problem.");
        return false;
    }
    if (!backfill_sqlite_ok(db, sqlite3_reset(upsert), "reset address aggregate") ||
        !backfill_sqlite_ok(db, sqlite3_bind_blob(upsert, 1, hash, len,
                                                SQLITE_TRANSIENT), "bind address hash"))
        return false;
    int rc = AR_STEP_WRITE(upsert);
    if (rc != SQLITE_DONE) {
        (void)backfill_sqlite_ok(db, rc, "write address aggregate");
        return false;
    }
    return true;
}

static bool backfill_commit(sqlite3 *db)
{
    if (!backfill_exec(db, "COMMIT")) return false;
    (void)sqlite3_db_release_memory(db);
    return true;
}

/* Success includes a cooperative stop: the caller commits the completed
 * partial batch, but only cursor exhaustion can authorize the marker. */
static bool backfill_scan(sqlite3 *db, sqlite3_stmt *cursor,
                          sqlite3_stmt *upsert, int64_t *processed, bool *complete)
{
    while (!thread_registry_shutdown_requested()) {
        enum zcl_step step = ar_step_checked(cursor, "address backfill cursor", NULL);
        if (step == ZCL_STEP_ERROR) return false;
        if (step == ZCL_STEP_DONE) {
            *complete = true;
            return true;
        }
        if (!backfill_upsert(db, cursor, upsert)) return false;
        ++*processed;
        if (*processed % 10000 == 0) {
            if (!backfill_commit(db)) return false;
            if (!backfill_exec(db, "BEGIN")) return false;
        }
    }
    return true;
}

static bool backfill_finish(sqlite3 *db, bool complete)
{
    if (complete && !thread_registry_shutdown_requested()) {
        if (!backfill_exec(db,
            "INSERT OR REPLACE INTO node_state(key,value) "
            "VALUES('addresses_backfilled', X'01')")) return false;
    }
    return backfill_commit(db);
}

static bool backfill_run(sqlite3 *db, int64_t *processed)
{
    sqlite3_stmt *cursor = NULL, *upsert = NULL;
    bool complete = false;
    bool ok = backfill_setup(db);
    if (ok) ok = backfill_exec(db, "BEGIN") && backfill_prepare(db, &cursor, &upsert);
    if (ok) ok = backfill_scan(db, cursor, upsert, processed, &complete);
    /* Finalize both even after an error, before committing or rolling back. */
    bool cursor_ok = backfill_sqlite_ok(db, sqlite3_finalize(cursor), "finalize cursor");
    bool upsert_ok = backfill_sqlite_ok(db, sqlite3_finalize(upsert), "finalize aggregate");
    ok = ok && cursor_ok && upsert_ok;
    if (ok) ok = backfill_finish(db, complete);
    if (!sqlite3_get_autocommit(db)) (void)backfill_exec(db, "ROLLBACK");
    return ok;
}

/* arg's db_path backing string must outlive this one-shot worker. An
 * interrupted run leaves no marker; the next boot replaces partial rows. */
void *backfill_addresses_thread(void *arg)
{
    sqlite3 *db = NULL;
    int64_t processed = 0;
    int64_t t0 = (int64_t)platform_time_wall_time_t();
    int rc = sqlite3_open_v2((const char *)arg, &db, SQLITE_OPEN_READWRITE, NULL);
    bool ok = backfill_sqlite_ok(db, rc, "open backfill database");
    if (ok) ok = backfill_run(db, &processed);
    LOG_INFO("address_backfill", "%lld addresses in %llds (%s)",
        (long long)processed, (long long)((int64_t)platform_time_wall_time_t() - t0),
        ok ? (thread_registry_shutdown_requested() ? "interrupted" : "complete") : "failed");
    if (db) {
        rc = sqlite3_close(db);
        if (rc != SQLITE_OK)
            LOG_ERROR("address_backfill", "close backfill database failed (rc=%d)", rc);
    }
    return NULL;
}
