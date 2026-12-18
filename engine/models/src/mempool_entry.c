/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord model: MempoolEntry
 *
 * validates :txid, presence: true
 * validates :size, positive: true, max: 2_000_000
 * validates :fee, numericality: { >= 0 }
 * validates :time_added, positive: true
 * validates :height_added, numericality: { >= 0 } */

#include "platform/time_compat.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "models/mempool_entry.h"
#include "storage/mempool_projection.h"
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "util/safe_alloc.h"

/* ── Callbacks ─────────────────────────────────────────────────── */

/* before_save: validate txid present and fee non-negative */
static bool mempool_before_save(void *record, void *ctx)
{
    (void)ctx;
    const struct db_mempool_entry *e = record;
    static const uint8_t zero[32] = {0};
    if (memcmp(e->txid, zero, 32) == 0) {
        LOG_FAIL("mempool", "before_save REJECTED: null txid");
    }
    if (e->fee < 0) {
        LOG_FAIL("mempool", "before_save REJECTED: negative fee %lld",
                (long long)e->fee);
    }
    return true;
}

struct ar_callbacks *db_mempool_callbacks(void)
{
    static struct ar_callbacks callbacks = {
        .before_save = { mempool_before_save },
        .n_before_save = 1,
    };
    return &callbacks;
}

/* ── Validation ────────────────────────────────────────────────── */

bool db_mempool_validate(const struct db_mempool_entry *e,
                         struct ar_errors *errors)
{
    ar_errors_clear(errors);
    validates_presence_of(errors, e, txid);
    validates_positive(errors, e, size);
    validates_max(errors, e, size, 2000000);
    validates_custom(errors,
        !(e->raw_tx && e->raw_tx_len == 0),
        "raw_tx_len", "transaction data is empty; provide the complete transaction");
    validates_custom(errors,
        e->raw_tx_len <= (size_t)INT32_MAX,
        "raw_tx_len", "transaction data is too large; use at most 2147483647 bytes");
    validates_non_negative(errors, e, fee);
    validates_positive(errors, e, time_added);
    validates_non_negative(errors, e, height_added);
    return !ar_errors_any(errors);
}

/* ── Save ─────────────────────────────────────────────────────── */

static bool mempool_save_row(struct node_db *ndb, const struct db_mempool_entry *e)
{
    sqlite3_stmt *s = NULL;
    AR_PREPARE_BOOL(ndb, s,
        "INSERT OR REPLACE INTO mempool"
        "(txid,raw_tx,fee,size,time_added,height_added,spends_coinbase)"
        " VALUES(?,?,?,?,?,?,?)");
    bool ok = AR_BIND_BLOB(s, 1, e->txid, 32) == SQLITE_OK &&
              AR_BIND_BLOB(s, 2, e->raw_tx, (int)e->raw_tx_len) == SQLITE_OK &&
              AR_BIND_INT(s, 3, e->fee) == SQLITE_OK &&
              AR_BIND_INT(s, 4, e->size) == SQLITE_OK &&
              AR_BIND_INT(s, 5, e->time_added) == SQLITE_OK &&
              AR_BIND_INT(s, 6, e->height_added) == SQLITE_OK &&
              AR_BIND_INT(s, 7, e->spends_coinbase ? 1 : 0) == SQLITE_OK &&
              AR_STEP_DONE(s);
    return sqlite3_finalize(s) == SQLITE_OK && ok;
}

bool db_mempool_save(struct node_db *ndb, const struct db_mempool_entry *e)
{
    if (!ndb || !ndb->open || !e) return false;
    struct db_mempool_entry normalized;
    if (e->time_added == 0) {
        normalized = *e;
        normalized.time_added = (int64_t)platform_time_wall_time_t();
        e = &normalized;
    }

    struct ar_callbacks *cbs = db_mempool_callbacks();
    AR_BEGIN_SAVE(cbs, "mempool_entry", e, db_mempool_validate);
    bool ok = mempool_save_row(ndb, e);
    if (ok && mempool_projection_event_log() &&
        !mempool_projection_emit_admit(e->txid, e->fee, (uint32_t)e->size,
                                       (uint32_t)e->size, e->time_added,
                                       e->raw_tx, e->raw_tx_len)) {
        LOG_WARN("model", "mempool projection emit failed for save");
    }
    AR_FINISH_SAVE(cbs, e, ok);
}

/* ── Delete ───────────────────────────────────────────────────── */

bool db_mempool_delete(struct node_db *ndb, const uint8_t txid[32])
{
    if (!ndb->open) return false;

    struct ar_callbacks *cbs = db_mempool_callbacks();
    struct db_mempool_entry e;
    memset(&e, 0, sizeof(e));
    memcpy(e.txid, txid, 32);

    AR_BEGIN_DESTROY(cbs, &e);
    db_mempool_remove_spends(ndb, txid);
    sqlite3_stmt *s = NULL;
    bool ok = false;
    sqlite3_prepare_v2(ndb->db, "DELETE FROM mempool WHERE txid=?",
                       -1, &s, NULL);
    if (!s) LOG_FAIL("mempool", "prepare failed: %s", sqlite3_errmsg(ndb->db));
    AR_BIND_BLOB(s, 1, txid, 32);
    ok = AR_STEP_DONE(s);
    AR_FINALIZE(s);
    if (ok && mempool_projection_event_log() &&
        !mempool_projection_emit_remove(txid, 4)) {
        LOG_WARN("model", "mempool projection emit failed for delete");
    }
    AR_FINISH_DESTROY(cbs, &e, ok);
}

/* ── Count / Aggregate ────────────────────────────────────────── */

int db_mempool_count(struct node_db *ndb)
{
    if (!ndb->open) return 0;
    AR_QUERY_COUNT_SQL(ndb, "SELECT COUNT(*) FROM mempool");
}

int64_t db_mempool_total_fee(struct node_db *ndb)
{
    if (!ndb->open) return 0;
    AR_QUERY_INT64_SQL(ndb, "SELECT COALESCE(SUM(fee),0) FROM mempool");
}

struct clear_txid_buf {
    uint8_t *txids;
    int cap;
    int count;
};

static void emit_clear_remove(const struct db_mempool_entry *e, void *ctx)
{
    struct clear_txid_buf *buf = ctx;
    if (!e || !buf || buf->count >= buf->cap) return;
    memcpy(buf->txids + (size_t)buf->count * 32u, e->txid, 32);
    buf->count++;
}

static void emit_clear_removes(uint8_t *txids, int count)
{
    if (!mempool_projection_event_log()) return;
    for (int i = 0; i < count; i++) {
        const uint8_t *txid = txids + (size_t)i * 32u;
        if (!mempool_projection_emit_remove(txid, 3)) {
            LOG_WARN("model", "mempool projection emit failed for clear");
        }
    }
}

static int mempool_clear_count(struct node_db *ndb)
{
    sqlite3_stmt *s = NULL;
    AR_PREPARE_RET(ndb, s, "SELECT COUNT(*) FROM mempool", -1);
    int64_t count = AR_STEP_ROW(s) ? AR_COL_INT(s, 0) : -1;
    if (sqlite3_finalize(s) != SQLITE_OK || count < 0 || count > INT_MAX)
        return -1;
    return (int)count;
}

bool db_mempool_clear(struct node_db *ndb)
{
    if (!ndb->open) return false;
    bool projection_wired = mempool_projection_event_log() != NULL;
    int count = projection_wired ? mempool_clear_count(ndb) : 0;
    if (count < 0) return false;
    uint8_t *txids = NULL;
    struct clear_txid_buf buf = {0};
    if (count > 0) {
        if ((size_t)count > SIZE_MAX / 32u) return false;
        txids = zcl_malloc((size_t)count * 32u, "mempool clear txids");
        if (!txids) return false;
        buf.txids = txids;
        buf.cap = count;
        int seen = db_mempool_each(ndb, emit_clear_remove, &buf);
        if (seen != count || buf.count != count) {
            free(txids);
            return false;
        }
    }
    bool ok = node_db_exec(ndb, "DELETE FROM mempool_spends") &&
              node_db_exec(ndb, "DELETE FROM mempool");
    if (ok && txids)
        emit_clear_removes(txids, buf.count);
    free(txids);
    return ok;
}

/* ── Spend Tracking ───────────────────────────────────────────── */

/* Preserve the signed 32-bit encoding of existing spend keys. */
static int64_t mempool_spend_key(uint32_t vout)
{
    return vout > INT32_MAX ? (int64_t)vout - (INT64_C(1) << 32) : vout;
}

bool db_mempool_is_spent(struct node_db *ndb,
                         const uint8_t txid[32], uint32_t vout)
{
    if (!ndb || !ndb->open || !txid) return false;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(ndb->db,
        "SELECT 1 FROM mempool_spends WHERE spent_txid=? AND spent_vout=?",
        -1, &s, NULL);
    if (!s) LOG_FAIL("mempool", "prepare failed: %s", sqlite3_errmsg(ndb->db));
    bool found = AR_BIND_BLOB(s, 1, txid, 32) == SQLITE_OK &&
                 AR_BIND_INT(s, 2, mempool_spend_key(vout)) == SQLITE_OK &&
                 AR_STEP_ROW(s);
    return sqlite3_finalize(s) == SQLITE_OK && found;
}

bool db_mempool_add_spend(struct node_db *ndb,
                          const uint8_t spending_txid[32],
                          const uint8_t spent_txid[32], uint32_t spent_vout)
{
    if (!ndb || !ndb->open || !spending_txid || !spent_txid) return false;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(ndb->db,
        "INSERT OR REPLACE INTO mempool_spends(txid,spent_txid,spent_vout)"
        " VALUES(?,?,?)",
        -1, &s, NULL);
    if (!s) LOG_FAIL("mempool", "prepare failed: %s", sqlite3_errmsg(ndb->db));
    bool ok = AR_BIND_BLOB(s, 1, spending_txid, 32) == SQLITE_OK &&
              AR_BIND_BLOB(s, 2, spent_txid, 32) == SQLITE_OK &&
              AR_BIND_INT(s, 3, mempool_spend_key(spent_vout)) == SQLITE_OK && AR_STEP_DONE(s);
    return sqlite3_finalize(s) == SQLITE_OK && ok;
}

bool db_mempool_remove_spends(struct node_db *ndb, const uint8_t txid[32])
{
    if (!ndb->open) return false;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(ndb->db,
        "DELETE FROM mempool_spends WHERE txid=?", -1, &s, NULL);
    if (!s) LOG_FAIL("mempool", "prepare failed: %s", sqlite3_errmsg(ndb->db));
    AR_BIND_BLOB(s, 1, txid, 32);
    bool ok = AR_STEP_DONE(s);
    AR_FINALIZE(s);
    return ok;
}

/* ── Each (iteration) ─────────────────────────────────────────── */

static bool mempool_read_each_row(sqlite3_stmt *s, struct db_mempool_entry *e)
{
    if (sqlite3_column_type(s, 3) != SQLITE_INTEGER ||
        sqlite3_column_type(s, 5) != SQLITE_INTEGER)
        return false;
    int64_t size = AR_COL_INT(s, 3);
    int64_t height = AR_COL_INT(s, 5);
    if (size <= 0 || size > INT_MAX || height < 0 || height > INT_MAX)
        return false;

    AR_READ_BLOB(s, 0, e->txid, 32);
    const void *raw = sqlite3_column_blob(s, 1);
    e->raw_tx_len = (size_t)AR_COL_BYTES(s, 1);
    if (e->raw_tx_len != 0) {
        if (!raw) return false;
        e->raw_tx = zcl_malloc(e->raw_tx_len, "mempool_entry raw_tx each");
        if (!e->raw_tx) return false;
        memcpy(e->raw_tx, raw, e->raw_tx_len);
    }
    e->fee = AR_COL_INT(s, 2);
    e->size = (int)size;
    e->time_added = AR_COL_INT(s, 4);
    e->height_added = (int)height;
    e->spends_coinbase = AR_COL_INT(s, 6) != 0;
    return true;
}

int db_mempool_each(struct node_db *ndb, mempool_entry_cb cb, void *ctx)
{
    if (!ndb || !ndb->open || !cb) return 0;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(ndb->db,
        "SELECT txid,raw_tx,fee,size,time_added,height_added,spends_coinbase"
        " FROM mempool ORDER BY fee DESC",
        -1, &s, NULL);
    if (!s) LOG_RETURN(-1, "mempool", "prepare failed: %s", sqlite3_errmsg(ndb->db));
    int count = 0;
    enum zcl_step step;
    while ((step = ar_step_checked(s, "mempool entry iteration", NULL)) == ZCL_STEP_ROW) {
        struct db_mempool_entry e = {0};
        if (count == INT_MAX || !mempool_read_each_row(s, &e)) {
            step = ZCL_STEP_ERROR;
            break;
        }
        cb(&e, ctx);
        free(e.raw_tx);
        count++;
    }
    if (sqlite3_finalize(s) != SQLITE_OK || step != ZCL_STEP_DONE)
        LOG_RETURN(-1, "mempool", "could not read all persisted mempool entries");
    return count;
}
