/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord model: Transaction (tx_index)
 *
 * validates :txid, :block_hash, presence: true
 * validates :block_height, :tx_index, :file_num, :file_pos, numericality: { >= 0 }
 *
 * belongs_to :block */

#include "models/tx_index.h"
#include "models/database_internal.h"
#include "models/block.h"
#include "models/model_fields.h"
#include "models/def/tx_index_fields.def"
#include "util/log_macros.h"
#include "util/ar_step_readonly.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* ── Column mapping ───────────────────────────────────────────────
 * Derived from models/def/tx_index_fields.def. The cached INSERT this
 * binder fills is prepared in models/database.c from TX_INDEX_COLUMNS /
 * TX_INDEX_VALUES in the same file, so the statement's column order and
 * these bind positions have one source. */
#define TX_INDEX_BY_TXID_COLUMNS  ZCL_MODEL_COLUMNS(TX_INDEX_BY_TXID_FIELDS)
#define TX_INDEX_BY_BLOCK_COLUMNS ZCL_MODEL_COLUMNS(TX_INDEX_BY_BLOCK_FIELDS)

ZCL_MODEL_BIND_FN(tx_index_bind, struct db_tx_index, TX_INDEX_FIELDS)
ZCL_MODEL_READ_ROW_FN(tx_index_by_txid_read_row, struct db_tx_index,
                      TX_INDEX_BY_TXID_FIELDS)
ZCL_MODEL_READ_ROW_FN(tx_index_by_block_read_row, struct db_tx_index,
                      TX_INDEX_BY_BLOCK_FIELDS)

/* ── Callbacks ─────────────────────────────────────────────────── */

/* before_save: validate txid non-null, height/file_number non-negative */
static bool tx_index_before_save(void *record, void *ctx)
{
    (void)ctx;
    const struct db_tx_index *t = record;
    static const uint8_t zero[32] = {0};
    if (memcmp(t->txid, zero, 32) == 0) {
        LOG_FAIL("tx_index", "Cannot save this transaction: its identifier is all zeros. Provide a valid transaction ID.");
    }
    if (t->block_height < 0) {
        LOG_FAIL("tx_index", "Cannot save this transaction: its block height is %d. Use a height of zero or greater.",
                 t->block_height);
    }
    if (t->file_num < 0) {
        LOG_FAIL("tx_index", "Cannot save this transaction: its file number is %d. Use a file number of zero or greater.",
                 t->file_num);
    }
    return true;
}

struct ar_callbacks *db_tx_callbacks(void)
{
    static struct ar_callbacks callbacks = {
        .before_save = {tx_index_before_save},
        .n_before_save = 1,
    };
    return &callbacks;
}

#if defined(ZCL_TESTING)
static void (*s_tx_bound_hook)(const struct db_tx_index *, void *);
static void *s_tx_bound_context;
void db_tx_test_bound_hook(void (*hook)(const struct db_tx_index *, void *), void *context)
{
    s_tx_bound_hook = hook;
    s_tx_bound_context = context;
}
#endif

/* ── Validation ────────────────────────────────────────────────── */

bool db_tx_validate(const struct db_tx_index *t, struct ar_errors *errors)
{
    ar_errors_clear(errors);
    validates_presence_of(errors, t, txid);
    validates_presence_of(errors, t, block_hash);
    validates_non_negative(errors, t, block_height);
    validates_non_negative(errors, t, tx_index);
    validates_non_negative(errors, t, file_num);
    validates_non_negative(errors, t, file_pos);
    return !ar_errors_any(errors);
}

/* ── Save ──────────────────────────────────────────────────────── */

bool db_tx_save(struct node_db *ndb, const struct db_tx_index *t)
{
    if (!ndb || !ndb->open || !ndb->stmt_tx_insert) return false;

    struct ar_callbacks *cbs = db_tx_callbacks();
    AR_BEGIN_SAVE(cbs, "tx_index", t, db_tx_validate);

    /* Match the existing connection-before-state lock order used by cached
     * block/peer saves. FULLMUTEX per-call locking alone does not own this
     * complete reset/bind/step sequence. Callbacks stay outside the guard. */
    bool locked = node_db_lock_connection_and_state(ndb);
    if (!locked) return false;
    sqlite3_stmt *s = ndb->stmt_tx_insert;
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
    tx_index_bind(s, t);
#if defined(ZCL_TESTING)
    if (s_tx_bound_hook) s_tx_bound_hook(t, s_tx_bound_context);
#endif
    bool ok = AR_STEP_DONE(s);
    /* Drop every SQLITE_STATIC reference before the caller's record expires,
     * including failure exits. No callback runs with either mutex held. */
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
    node_db_unlock_state_and_connection(ndb, locked);
    AR_FINISH_SAVE(cbs, t, ok);
}

/* ── Find ──────────────────────────────────────────────────────── */

bool db_tx_find(struct node_db *ndb, const uint8_t txid[32],
                struct db_tx_index *out)
{
    if (!ndb->open) return false;

    /* Prepare a fresh statement per call rather than reusing the cached
     * ndb->stmt_tx_find. SQLite statements are not thread-safe: the
     * self-heal/repair thread (coin-backfill resolve_creator), the
     * explorer/onion request threads (tx + address pages) and wallet
     * paths reach this lookup concurrently, and interleaved
     * reset/bind/step on one shared statement corrupts its internal
     * state. Sub-millisecond cost; not a per-block path. The cached
     * stmt_tx_find is intentionally left unused. */
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(ndb->db,
            "SELECT " TX_INDEX_BY_TXID_COLUMNS
            " FROM transactions WHERE txid=?",
            -1, &s, NULL) != SQLITE_OK || !s) {
        LOG_WARN("tx_index", "tx_find prepare failed: %s",
                 sqlite3_errmsg(ndb->db));
        return false;
    }
    AR_BIND_BLOB(s, 1, txid, 32);
    if (!AR_STEP_ROW(s)) {
        sqlite3_finalize(s);
        return false;
    }
    tx_index_by_txid_read_row(out, s);
    memcpy(out->txid, txid, 32);
    sqlite3_finalize(s);
    return true;
}

static bool tx_index_checked_read(sqlite3_stmt *s, const uint8_t txid[32],
                                  struct db_tx_index *row, bool *found)
{
    int rc = AR_STEP_ROW_READONLY(s);
    if (rc == SQLITE_DONE) return true;
    if (rc != SQLITE_ROW || sqlite3_column_type(s, 0) != SQLITE_BLOB ||
        sqlite3_column_bytes(s, 0) != 32 || !sqlite3_column_blob(s, 0))
        return false;
    for (int col = 1; col <= 4; col++) {
        if (sqlite3_column_type(s, col) != SQLITE_INTEGER)
            return false;
        int64_t value = AR_COL_INT(s, col);
        if (value < 0 || value > INT_MAX)
            return false;
    }
    tx_index_by_txid_read_row(row, s);
    memcpy(row->txid, txid, 32);
    *found = true;
    return true;
}

bool db_tx_find_checked(struct node_db *ndb, const uint8_t txid[32],
                        struct db_tx_index *out, bool *present)
{
    if (!ndb || !ndb->open || !ndb->db || !txid || !out || !present)
        LOG_FAIL("tx_index", "checked tx lookup: invalid arguments");
    *present = false;
    sqlite3_stmt *s = NULL;
    bool ok = sqlite3_prepare_v2(ndb->db,
        "SELECT " TX_INDEX_BY_TXID_COLUMNS " FROM transactions WHERE txid=?",
        -1, &s, NULL) == SQLITE_OK && s &&
        sqlite3_bind_blob(s, 1, txid, 32, SQLITE_STATIC) == SQLITE_OK;
    struct db_tx_index row = {0};
    bool found = false;
    if (ok) ok = tx_index_checked_read(s, txid, &row, &found);
    if (s && sqlite3_finalize(s) != SQLITE_OK) ok = false;
    if (!ok) LOG_FAIL("tx_index", "checked tx lookup failed: %s", sqlite3_errmsg(ndb->db));
    if (found) *out = row;
    *present = found;
    return true;
}

bool db_tx_find_native_or_reversed(struct node_db *ndb,
                                   const uint8_t txid[32],
                                   struct db_tx_index *out,
                                   bool *used_reversed)
{
    if (used_reversed)
        *used_reversed = false;
    if (!ndb || !txid || !out)
        return false;

    if (db_tx_find(ndb, txid, out))
        return true;

    uint8_t reversed[32];
    for (size_t i = 0; i < sizeof(reversed); i++)
        reversed[i] = txid[sizeof(reversed) - 1 - i];

    if (!db_tx_find(ndb, reversed, out))
        return false;  // raw-return-ok:tx-not-found-is-a-normal-lookup-miss

    if (used_reversed)
        *used_reversed = true;
    return true;
}

/* ── Delete ────────────────────────────────────────────────────── */

bool db_tx_delete(struct node_db *ndb, const uint8_t txid[32])
{
    if (!ndb->open) return false;

    struct ar_callbacks *cbs = db_tx_callbacks();
    struct db_tx_index t;
    memcpy(t.txid, txid, 32);
    sqlite3_stmt *s = NULL;
    AR_ADHOC_DESTROY(ndb, s, "DELETE FROM transactions WHERE txid=?",
        cbs, &t, AR_BIND_BLOB(s, 1, txid, 32));
}

/* ── Queries ───────────────────────────────────────────────────── */

int db_tx_count(struct node_db *ndb)
{
    if (!ndb->open) return 0;
    AR_QUERY_COUNT_SQL(ndb, "SELECT COUNT(*) FROM transactions");
}

bool db_tx_delete_all(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return false;
    return node_db_exec(ndb, "DELETE FROM transactions");
}

bool db_tx_prepare_bulk_load(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return false;
    char cache_sql[64];
    int n = snprintf(cache_sql, sizeof(cache_sql), "PRAGMA cache_size=-%lld",
                     (long long)node_db_turbo_cache_kib());
    bool ok = n > 0 && (size_t)n < sizeof(cache_sql);
    ok &= node_db_exec(ndb, "PRAGMA synchronous=OFF");
    if (ok)
        ok &= node_db_exec(ndb, cache_sql);
    ok &= node_db_exec(ndb, "PRAGMA wal_autocheckpoint=0");
    ok &= sqlite3_busy_timeout(ndb->db, 30000) == SQLITE_OK;
    ok &= node_db_exec(ndb, "DROP INDEX IF EXISTS idx_tx_block");
    ok &= node_db_exec(ndb, "DROP INDEX IF EXISTS idx_tx_height");
    if (ok && db_tx_delete_all(ndb))
        return true;
    /* Log setup error before cleanup overwrites sqlite3_errmsg(ndb->db). */
    LOG_ERROR("tx_index", "bulk load setup failed: %s", sqlite3_errmsg(ndb->db));
    /* A failed setup must not strand the bulk cache on this connection. */
    if (!db_tx_finalize_bulk_load(ndb))
        LOG_ERROR("tx_index", "bulk load setup failure: cleanup failed");
    return false;
}

bool db_tx_finalize_bulk_load(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return false;
    /* Attempt every restore even when an earlier index or PRAGMA fails. */
    bool ok = node_db_exec(ndb,
        "CREATE INDEX IF NOT EXISTS idx_tx_block ON transactions(block_hash)");
    ok &= node_db_exec(ndb,
        "CREATE INDEX IF NOT EXISTS idx_tx_height ON transactions(block_height)");
    ok &= node_db_exec(ndb, "PRAGMA synchronous=NORMAL");
    ok &= node_db_exec(ndb, "PRAGMA wal_autocheckpoint=1000");
    int ckpt_rc = sqlite3_wal_checkpoint_v2(ndb->db, NULL,
        SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
    if (ckpt_rc == SQLITE_BUSY) {
        LOG_WARN("tx_index", "bulk load WAL truncate deferred (reader busy)");
    } else if (ckpt_rc != SQLITE_OK) {
        LOG_ERROR("tx_index", "bulk load WAL truncate failed (%d): %s",
                  ckpt_rc, sqlite3_errmsg(ndb->db));
        ok = false;
    }
    if (!node_db_restore_cache_size(ndb)) {
        LOG_ERROR("tx_index", "bulk load cache_size restore failed: %s",
                  sqlite3_errmsg(ndb->db));
        ok = false;
    }
    ok &= node_db_exec(ndb, "PRAGMA shrink_memory");
    if (!ok)
        LOG_FAIL("tx_index", "bulk load finalization failed");
    return ok;
}

bool db_tx_configure_additive_build(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        LOG_FAIL("tx_index", "additive build requested without an open database");

    sqlite3_busy_timeout(ndb->db, 30000);
    if (!node_db_exec(ndb, "PRAGMA synchronous=NORMAL"))
        LOG_FAIL("tx_index", "failed to set synchronous=NORMAL for additive build");
    if (!node_db_exec(ndb, "PRAGMA wal_autocheckpoint=0"))
        LOG_FAIL("tx_index", "failed to disable WAL autocheckpoint for additive build");
    return true;
}

int db_tx_find_by_block(struct node_db *ndb, const uint8_t block_hash[32],
                        struct db_tx_index *out, size_t max)
{
    if (!ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(ndb->db,
        "SELECT " TX_INDEX_BY_BLOCK_COLUMNS
        " FROM transactions WHERE block_hash=? ORDER BY tx_index",
        -1, &s, NULL);
    AR_BIND_BLOB(s, 1, block_hash, 32);
    int count = 0;
    while (AR_STEP_ROW(s) && (size_t)count < max) {
        tx_index_by_block_read_row(&out[count], s);
        memcpy(out[count].block_hash, block_hash, 32);
        count++;
    }
    AR_FINALIZE(s);
    return count;
}

bool db_tx_output_value(struct node_db *ndb, const uint8_t txid[32],
                        uint32_t vout, int64_t *out_value)
{
    if (!ndb || !ndb->open || !txid || !out_value)
        return false;
    sqlite3_stmt *s = NULL;
    AR_PREPARE_BOOL(ndb, s,
        "SELECT value FROM tx_outputs WHERE txid=? AND vout=?");
    bool ok = AR_BIND_BLOB(s, 1, txid, 32) == SQLITE_OK &&
              AR_BIND_INT(s, 2, vout) == SQLITE_OK &&
              ar_step_checked(s, "transaction output value", NULL) == ZCL_STEP_ROW &&
              sqlite3_column_type(s, 0) == SQLITE_INTEGER;
    int64_t value = ok ? AR_COL_INT(s, 0) : 0;
    if (sqlite3_finalize(s) != SQLITE_OK || !ok)
        return false;
    *out_value = value;
    return true;
}

/* ── Relationships ─────────────────────────────────────────────── */

/* belongs_to :block */
bool db_tx_block(struct node_db *ndb, const struct db_tx_index *t,
                 struct db_block *out)
{
    return db_block_find_by_hash(ndb, t->block_hash, out);
}
