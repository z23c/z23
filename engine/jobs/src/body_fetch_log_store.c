/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * body_fetch_log_store — implementation. See body_fetch_log_store.h. */

#include "body_fetch_log_store.h"

#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/stage.h"

#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct bf_stmt_slot {
    sqlite3 *db;
    sqlite3_stmt *stmt;
    uint64_t gen;
};

static _Thread_local struct bf_stmt_slot g_vh_slot;
static _Thread_local struct bf_stmt_slot g_ins_slot;
#ifdef ZCL_TESTING
static _Thread_local uint64_t g_bf_prepares;
uint64_t body_fetch_log_store_test_prepares(void) { return g_bf_prepares; }
void body_fetch_log_store_test_reset_prepares(void) { g_bf_prepares = 0; }
#endif

static void bf_slot_clear(struct bf_stmt_slot *slot)
{
    if (slot->stmt)
        sqlite3_finalize(slot->stmt);
    *slot = (struct bf_stmt_slot){0};
}

void body_fetch_log_store_batch_reset(void)
{
    bf_slot_clear(&g_vh_slot);
    bf_slot_clear(&g_ins_slot);
}

static sqlite3_stmt *bf_slot_get(struct bf_stmt_slot *slot, sqlite3 *db,
                                 const char *sql, bool *cached_out)
{
    bool batched = stage_batch_active();
    uint64_t gen = batched ? stage_batch_generation() : 0;
    if (batched && slot->stmt && slot->db == db && slot->gen == gen) {
        sqlite3_reset(slot->stmt);
        sqlite3_clear_bindings(slot->stmt);
        *cached_out = true;
        return slot->stmt;
    }
    bf_slot_clear(slot);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return NULL;
#ifdef ZCL_TESTING
    g_bf_prepares++;
#endif
    if (batched) {
        *slot = (struct bf_stmt_slot){.db = db, .stmt = st, .gen = gen};
        *cached_out = true;
    } else {
        *cached_out = false;
    }
    return st;
}

static void bf_stmt_release(sqlite3_stmt *st, bool cached)
{
    if (cached) {
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
    } else {
        sqlite3_finalize(st);
    }
}

bool body_fetch_log_ensure_schema(sqlite3 *db)
{
    static const char *const sql =
        "CREATE TABLE IF NOT EXISTS body_fetch_log ("
        "  height      INTEGER PRIMARY KEY,"
        "  hash        BLOB    NOT NULL,"
        "  source      TEXT    NOT NULL,"
        "  bytes       INTEGER NOT NULL DEFAULT 0,"
        "  fetched_at  INTEGER NOT NULL,"
        "  ok          INTEGER NOT NULL,"
        "  fail_reason TEXT"
        ")";
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        LOG_WARN("body_fetch",
                 "[body_fetch] schema ensure failed: %s. "
                 "Cannot set up the block download log. Check available disk "
                 "space and database access permissions before retrying sync.",
                 err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

static int body_fetch_vh_log_read_row(sqlite3_stmt *st, int height,
                                      int *out_ok, struct uint256 *out_hash,
                                      char *out_reason, size_t reason_size)
{
    const void *blob = sqlite3_column_blob(st, 1);
    int blob_n = sqlite3_column_bytes(st, 1);
    if (!blob || blob_n != 32)
        LOG_ERR("body_fetch",
                "[body_fetch] malformed validate hash height=%d bytes=%d",
                height, blob_n);

    int ok_type = sqlite3_column_type(st, 0);
    /* sqlite3_column_int truncates to 32 bits (2^32+1 reads as 1), so the
     * verdict must be read wide.  `ok` is a two-valued durable verdict:
     * SQLite INTEGER affinity alone admits arbitrary values, and treating
     * a malformed nonzero value as success would let body_fetch advance
     * on an unverified result. */
    int64_t row_ok = sqlite3_column_int64(st, 0);
    if (ok_type != SQLITE_INTEGER || row_ok < 0 || row_ok > 1)
        LOG_ERR("body_fetch",
                "[body_fetch] malformed validate verdict height=%d ok=%lld",
                height, (long long)row_ok);

    *out_ok = (int)row_ok;
    memcpy(out_hash->data, blob, 32);
    const unsigned char *txt = sqlite3_column_text(st, 2);
    if (txt && out_reason && reason_size)
        snprintf(out_reason, reason_size, "%s", (const char *)txt);
    return 1;
}

/* Returns 1 if the complete authority row was retrieved, 0 if absent, -1 on
 * query error or malformed hash. */
int body_fetch_vh_log_at(sqlite3 *db, int height, int *out_ok,
                         struct uint256 *out_hash,
                         char *out_reason, size_t reason_size)
{
    if (!db || !out_ok || !out_hash)
        LOG_ERR("body_fetch", "[body_fetch] validate row read null argument");
    *out_ok = -1;
    memset(out_hash, 0, sizeof(*out_hash));
    if (out_reason && reason_size)
        out_reason[0] = 0;
    bool cached = false;
    sqlite3_stmt *st = bf_slot_get(&g_vh_slot, db,
        "SELECT ok, hash, COALESCE(fail_reason,'') "
        "FROM validate_headers_log WHERE height = ?", &cached);
    if (!st)
        LOG_ERR("body_fetch", "[body_fetch] vh log prepare failed: %s",
                sqlite3_errmsg(db));
    sqlite3_bind_int(st, 1, height);
    int found = 0;
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW) {
        found = body_fetch_vh_log_read_row(st, height, out_ok, out_hash,
                                           out_reason, reason_size);
    } else if (rc != SQLITE_DONE) {
        bf_stmt_release(st, cached);
        LOG_ERR("body_fetch",
                "[body_fetch] vh log step failed height=%d rc=%d: %s",
                height, rc, sqlite3_errmsg(db));
    }
    bf_stmt_release(st, cached);
    return found;
}

bool body_fetch_log_insert(sqlite3 *db, int height,
                           const struct uint256 *hash,
                           const char *source, int64_t bytes,
                           bool ok, const char *reason)
{
    bool cached = false;
    sqlite3_stmt *stmt = bf_slot_get(&g_ins_slot, db,
        "INSERT OR REPLACE INTO body_fetch_log "
        "(height, hash, source, bytes, fetched_at, ok, fail_reason) "
        "VALUES (?,?,?,?,?,?,?)", &cached);
    if (!stmt) {
        LOG_WARN("body_fetch", "[body_fetch] prepare insert failed: %s", sqlite3_errmsg(db));
        return false;
    }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)height);
    sqlite3_bind_blob (stmt, 2, hash->data, 32, SQLITE_STATIC);
    sqlite3_bind_text (stmt, 3, source, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)bytes);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)platform_time_wall_unix());
    sqlite3_bind_int  (stmt, 6, ok ? 1 : 0);
    if (reason)
        sqlite3_bind_text(stmt, 7, reason, -1, SQLITE_TRANSIENT);
    else
        sqlite3_bind_null(stmt, 7);

    int rc = sqlite3_step(stmt);  // raw-sql-ok:progress-kv-kernel-store
    bf_stmt_release(stmt, cached);
    if (rc != SQLITE_DONE) {
        LOG_WARN("body_fetch", "[body_fetch] insert height=%d rc=%d", height, rc);
        return false;
    }
    return true;
}
