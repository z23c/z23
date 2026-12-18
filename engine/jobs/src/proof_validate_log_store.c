/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * proof_validate_log_store — implementation. See proof_validate_log_store.h. */

#include "proof_validate_log_store.h"

#include "platform/time_compat.h"
#include "jobs/stage_log_rows.h"
#include "jobs/stage_row_itag.h"
#include "storage/consensus_state_bundle_codec.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/stage.h"

#include <sqlite3.h>
#include <stdint.h>
#include <string.h>

struct pv_stmt_slot {
    sqlite3 *db;
    sqlite3_stmt *stmt;
    uint64_t gen;
};

static _Thread_local struct pv_stmt_slot g_sv_slot;
static _Thread_local struct pv_stmt_slot g_ins_slot;

static _Thread_local sqlite3 *g_epoch_db;
static _Thread_local uint64_t g_epoch_gen;
static _Thread_local bool g_epoch_valid;
static _Thread_local uint8_t g_epoch_blob[32];
static _Thread_local size_t g_epoch_size;
static _Thread_local bool g_epoch_found;

#ifdef ZCL_TESTING
static _Thread_local uint64_t g_pv_prepares;
uint64_t proof_validate_log_store_test_prepares(void) { return g_pv_prepares; }
void proof_validate_log_store_test_reset_prepares(void) { g_pv_prepares = 0; }
#endif

static void pv_slot_clear(struct pv_stmt_slot *slot)
{
    if (slot->stmt)
        sqlite3_finalize(slot->stmt);
    *slot = (struct pv_stmt_slot){0};
}

void proof_validate_log_store_batch_reset(void)
{
    pv_slot_clear(&g_sv_slot);
    pv_slot_clear(&g_ins_slot);
    g_epoch_valid = false;
    g_epoch_db = NULL;
    g_epoch_gen = 0;
}

static bool pv_source_epoch_get(sqlite3 *db, uint8_t out[32], size_t *size_out,
                                bool *found_out)
{
    bool batched = stage_batch_active();
    uint64_t gen = batched ? stage_batch_generation() : 0;
    if (batched && g_epoch_valid && g_epoch_db == db && g_epoch_gen == gen) {
        memcpy(out, g_epoch_blob, sizeof(g_epoch_blob));
        *size_out = g_epoch_size;
        *found_out = g_epoch_found;
        return true;
    }
    uint8_t blob[32] = {0};
    size_t size = 0;
    bool found = false;
    if (!progress_meta_get_blob_exact(db, CONSENSUS_STATE_SOURCE_EPOCH_META_KEY,
                                      blob, sizeof(blob), &size, &found))
        return false;
    if (batched) {
        g_epoch_db = db;
        g_epoch_gen = gen;
        memcpy(g_epoch_blob, blob, sizeof(blob));
        g_epoch_size = size;
        g_epoch_found = found;
        g_epoch_valid = true;
    }
    memcpy(out, blob, sizeof(blob));
    *size_out = size;
    *found_out = found;
    return true;
}

static sqlite3_stmt *pv_slot_get(struct pv_stmt_slot *slot, sqlite3 *db,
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
    pv_slot_clear(slot);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return NULL;
#ifdef ZCL_TESTING
    g_pv_prepares++;
#endif
    if (batched) {
        *slot = (struct pv_stmt_slot){.db = db, .stmt = st, .gen = gen};
        *cached_out = true;
    } else {
        *cached_out = false;
    }
    return st;
}

static void pv_stmt_release(sqlite3_stmt *st, bool cached)
{
    if (cached) {
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
    } else {
        sqlite3_finalize(st);
    }
}

static bool add_column_if_missing(sqlite3 *db, const char *sql,
                                  const char *column)
{
    char *error = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &error) == SQLITE_OK)
        return true;
    bool duplicate = error &&
        strstr(error, "duplicate column name") != NULL;
    if (!duplicate)
        LOG_WARN("proof_validate",
                 "[proof_validate] %s migration failed: %s; "
                 "cannot update the proof validation record format; check "
                 "database write access and the error above before retrying", column,
                 error ? error : "(no message)");
    if (error) sqlite3_free(error);
    return duplicate;
}

bool proof_validate_log_ensure_schema(sqlite3 *db)
{
    static const char *const sql =
        "CREATE TABLE IF NOT EXISTS proof_validate_log ("
        "  height                  INTEGER PRIMARY KEY,"
        "  status                  TEXT    NOT NULL,"
        "  ok                      INTEGER NOT NULL,"
        "  sapling_spends_total    INTEGER NOT NULL,"
        "  sapling_outputs_total   INTEGER NOT NULL,"
        "  sprout_joinsplits_total INTEGER NOT NULL,"
        "  block_hash              BLOB,"
        "  source_epoch_digest     BLOB,"
        "  first_failure_txid      BLOB,"
        "  first_failure_proof_type TEXT,"
        "  validated_at            INTEGER NOT NULL"
        ")";
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        LOG_WARN("proof_validate", "[proof_validate] schema ensure failed: %s", err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    if (!add_column_if_missing(
               db, "ALTER TABLE proof_validate_log ADD COLUMN block_hash BLOB",
               "block_hash") ||
        !add_column_if_missing(
               db, "ALTER TABLE proof_validate_log ADD COLUMN "
                   "source_epoch_digest BLOB",
               "source_epoch_digest"))
        return false;
    /* Per-row integrity tag (see stage_row_itag.h): status IS folded in —
     * proof_validate_log is status-covered by the reducer fold. */
    if (!add_column_if_missing(
               db, "ALTER TABLE proof_validate_log ADD COLUMN itag BLOB",
               "itag"))
        return false;
    /* Partial index for the boot normal-serving gate
     * (mint_anchor_progress.c): healthy nodes carry only ok=1 'verified'
     * rows, so this index stays empty and avoids a full-table scan at boot.
     * Advisory-perf only; log and continue if creation fails. */
    char *ierr = NULL;
    if (sqlite3_exec(db,
            "CREATE INDEX IF NOT EXISTS idx_proof_validate_log_non_full_ok "
            "  ON proof_validate_log(height) "
            "  WHERE ok = 1 AND status COLLATE BINARY IS NOT 'verified'",
            NULL, NULL, &ierr) != SQLITE_OK)
        LOG_WARN("proof_validate",
                 "[proof_validate] non-full ok index create failed; "
                 "boot preflight scan may be slower: %s",
                 ierr ? ierr : "(no message)");
    if (ierr) sqlite3_free(ierr);
    bool ok = stage_row_itag_backfill(db, "proof_validate_log");
    if (ok)
        stage_log_rows_seed(db, "proof_validate_log");
    return ok;
}

int proof_validate_script_validate_log_at(sqlite3 *db, int height,
                                          struct script_validate_row *out)
{
    memset(out, 0, sizeof(*out));
    out->ok = -1;
    bool cached = false;
    sqlite3_stmt *st = pv_slot_get(&g_sv_slot, db,
        "SELECT ok, status, block_hash FROM script_validate_log WHERE height = ?",
        &cached);
    if (!st) {
        LOG_WARN("proof_validate", "[proof_validate] script_validate_log prepare failed: %s", sqlite3_errmsg(db));
        return -1;  // raw-return-ok:logged-above
    }
    sqlite3_bind_int(st, 1, height);
    int found = 0;
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW) {
        out->ok = sqlite3_column_type(st, 0) == SQLITE_INTEGER
                    ? sqlite3_column_int(st, 0) : -1;
        int status_type = sqlite3_column_type(st, 1);
        const void *status = status_type == SQLITE_TEXT
            ? sqlite3_column_text(st, 1) : NULL;
        if (status)
            out->evidence = mint_validation_evidence_parse(
                status, (size_t)sqlite3_column_bytes(st, 1));
        int hash_type = sqlite3_column_type(st, 2);
        const void *hash = hash_type == SQLITE_BLOB
            ? sqlite3_column_blob(st, 2) : NULL;
        int hash_size = hash ? sqlite3_column_bytes(st, 2) : 0;
        if (hash && hash_size == 32) {
            memcpy(out->block_hash.data, hash, 32);
            out->has_block_hash = true;
        }
        found = 1;
    }
    pv_stmt_release(st, cached);
    return found;
}

bool proof_validate_log_insert(sqlite3 *db, int height,
                               const char *status, bool ok,
                               size_t sapling_spends_total,
                               size_t sapling_outputs_total,
                               size_t sprout_joinsplits_total,
                               const struct uint256 *block_hash,
                               const struct uint256 *first_failure_txid,
                               const char *first_failure_proof_type)
{
    uint8_t source_epoch[32] = {0};
    size_t source_epoch_size = 0;
    bool source_epoch_found = false;
    progress_store_tx_lock();
    if (!pv_source_epoch_get(db, source_epoch, &source_epoch_size,
                             &source_epoch_found) ||
        (source_epoch_found && source_epoch_size != sizeof(source_epoch))) {
        LOG_WARN("proof_validate",
                 "[proof_validate] malformed source epoch authority h=%d",
                 height);
        progress_store_tx_unlock();
        return false;
    }
    uint8_t itag[STAGE_ROW_ITAG_LEN];
    stage_row_itag_compute("proof_validate_log", (int64_t)height, ok ? 1 : 0,
                           status, status ? strlen(status) : 0, itag);
    bool cached = false;
    sqlite3_stmt *stmt = pv_slot_get(&g_ins_slot, db,
        "INSERT OR REPLACE INTO proof_validate_log "
        "(height, status, ok, sapling_spends_total, "
        " sapling_outputs_total, sprout_joinsplits_total, "
        " block_hash, first_failure_txid, first_failure_proof_type, "
        " validated_at, source_epoch_digest, itag) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", &cached);
    if (!stmt) {
        LOG_WARN("proof_validate", "[proof_validate] prepare insert failed: %s", sqlite3_errmsg(db));
        progress_store_tx_unlock();
        return false;
    }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)height);
    sqlite3_bind_text (stmt, 2, status, -1, SQLITE_STATIC);
    sqlite3_bind_int  (stmt, 3, ok ? 1 : 0);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)sapling_spends_total);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)sapling_outputs_total);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)sprout_joinsplits_total);
    if (block_hash)
        sqlite3_bind_blob(stmt, 7, block_hash->data, 32, SQLITE_STATIC);
    else
        sqlite3_bind_null(stmt, 7);
    if (first_failure_txid)
        sqlite3_bind_blob(stmt, 8, first_failure_txid->data, 32,
                          SQLITE_STATIC);
    else
        sqlite3_bind_null(stmt, 8);
    if (first_failure_proof_type)
        sqlite3_bind_text(stmt, 9, first_failure_proof_type, -1,
                          SQLITE_STATIC);
    else
        sqlite3_bind_null(stmt, 9);
    sqlite3_bind_int64(stmt, 10, (sqlite3_int64)platform_time_wall_unix());
    int rc = source_epoch_found
        ? sqlite3_bind_blob(stmt, 11, source_epoch,
                            (int)sizeof(source_epoch), SQLITE_STATIC)
        : sqlite3_bind_null(stmt, 11);
    if (rc != SQLITE_OK) {
        LOG_WARN("proof_validate",
                 "[proof_validate] source epoch bind failed height=%d",
                 height);
        pv_stmt_release(stmt, cached);
        progress_store_tx_unlock();
        return false;
    }
    sqlite3_bind_blob(stmt, 12, itag, STAGE_ROW_ITAG_LEN, SQLITE_STATIC);
    rc = sqlite3_step(stmt);  // raw-sql-ok:progress-kv-kernel-store
    pv_stmt_release(stmt, cached);
    if (rc == SQLITE_DONE)
        stage_log_rows_note_insert("proof_validate_log");
    progress_store_tx_unlock();
    if (rc != SQLITE_DONE) {
        LOG_WARN("proof_validate", "[proof_validate] insert height=%d rc=%d", height, rc);
        return false;
    }
    return true;
}

int proof_validate_log_lowest_null_block_hash(sqlite3 *db,
                                              int floor_height,
                                              int ceil_height,
                                              int *out_height,
                                              int64_t *out_count)
{
    if (out_height) *out_height = -1;
    if (out_count)  *out_count = 0;
    if (!db) {
        LOG_WARN("proof_validate",
                 "[proof_validate] null-hash scan: NULL db");
        return -1;  // raw-return-ok:logged-above
    }
    if (floor_height < 0) floor_height = 0;
    /* Empty / inverted range is a clean no-op, not an error. */
    if (ceil_height <= floor_height)
        return 0;

    progress_store_tx_lock();
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT MIN(height), COUNT(*) FROM proof_validate_log "
            "WHERE height >= ? AND height < ? AND ok = 1 "
            "AND block_hash IS NULL",
            -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("proof_validate",
                 "[proof_validate] null-hash scan prepare failed: %s",
                 sqlite3_errmsg(db));
        progress_store_tx_unlock();
        return -1;  // raw-return-ok:logged-above
    }
    sqlite3_bind_int(st, 1, floor_height);
    sqlite3_bind_int(st, 2, ceil_height);
    int found = 0;
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW) {
        int64_t count = sqlite3_column_int64(st, 1);
        /* MIN over an empty set is SQL NULL — COUNT==0 is the real signal. */
        if (count > 0 &&
            sqlite3_column_type(st, 0) == SQLITE_INTEGER) {
            found = 1;
            if (out_height) *out_height = sqlite3_column_int(st, 0);
            if (out_count)  *out_count = count;
        }
    } else if (rc != SQLITE_DONE) {
        LOG_WARN("proof_validate",
                 "[proof_validate] null-hash scan step failed rc=%d: %s",
                 rc, sqlite3_errmsg(db));
        sqlite3_finalize(st);
        progress_store_tx_unlock();
        return -1;  // raw-return-ok:logged-above
    }
    sqlite3_finalize(st);
    progress_store_tx_unlock();
    return found;
}

bool proof_validate_log_delete_null_block_hash_suffix(sqlite3 *db,
                                                      int from_height,
                                                      int64_t *out_deleted)
{
    if (out_deleted) *out_deleted = 0;
    if (!db) {
        LOG_WARN("proof_validate",
                 "[proof_validate] null-hash delete: NULL db");
        return false;
    }
    if (from_height < 0) from_height = 0;

    progress_store_tx_lock();
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "DELETE FROM proof_validate_log "
            "WHERE height >= ? AND block_hash IS NULL",
            -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("proof_validate",
                 "[proof_validate] null-hash delete prepare failed: %s",
                 sqlite3_errmsg(db));
        progress_store_tx_unlock();
        return false;
    }
    sqlite3_bind_int(st, 1, from_height);
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        LOG_WARN("proof_validate",
                 "[proof_validate] null-hash delete failed from=%d rc=%d",
                 from_height, rc);
        progress_store_tx_unlock();
        return false;
    }
    int64_t deleted = (int64_t)sqlite3_changes(db);
    if (out_deleted) *out_deleted = deleted;
    stage_log_rows_note_delete("proof_validate_log", deleted);
    progress_store_tx_unlock();
    return true;
}
