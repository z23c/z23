/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord model: UTXO
 *
 * validates :txid, presence: true
 * validates :value, money_range: [0, MAX_MONEY]
 * validates :height, numericality: { >= 0 }
 * validates :script_type, inclusion: [P2PKH, P2SH, OP_RETURN, MULTISIG, OTHER]
 * validates :script_len, maximum: 10000
 *
 * belongs_to :transaction
 *
 * after_save -> emit EV_MODEL_SAVED */

#include "models/utxo.h"
#include "models/tx_index.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/sync.h"
#include "event/event.h"
#include "crypto/sha3.h"
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "util/safe_alloc.h"

/* ── Callbacks ─────────────────────────────────────────────────── */

/* before_save: validate money range + script coherence */
static bool utxo_before_save(void *record, void *ctx)
{
    (void)ctx;
    const struct db_utxo *u = record;
    if (u->value < 0 || u->value > 2100000000000000LL) {
        LOG_FAIL("utxo", "before_save REJECTED: value %lld out of money range",
                 (long long)u->value);
    }
    if (u->height < 0) {
        LOG_FAIL("utxo", "before_save REJECTED: negative height %d", u->height);
    }
    if (u->script_len > 0 && !u->script) {
        LOG_FAIL("utxo", "before_save REJECTED: script_len=%zu but script is NULL",
                 u->script_len);
    }
    return true;
}

/* after_save: emit model-specific event */
static void utxo_after_save(void *record, void *ctx)
{
    (void)ctx;
    const struct db_utxo *u = record;
    event_emitf(EV_UTXO_SAVED, 0, "height=%d value=%lld",
                u->height, (long long)u->value);
}

static struct ar_callbacks utxo_callbacks;

static void utxo_init_hooks(void)
{
    ar_register_before_save(&utxo_callbacks, utxo_before_save);
    ar_register_after_save(&utxo_callbacks, utxo_after_save);
}

struct ar_callbacks *db_utxo_callbacks(void)
{
    static zcl_once_t once = ZCL_ONCE_INIT;
    if (!zcl_once_call(&once, utxo_init_hooks))
        LOG_NULL("utxo", "Could not initialize unspent output callbacks");
    return &utxo_callbacks;
}

/* SQLite interprets a NULL pointer passed to sqlite3_bind_blob() as SQL NULL,
 * even when the declared byte length is zero. Empty scriptPubKeys are valid
 * consensus data and the mirror schema correctly requires a BLOB, so preserve
 * that distinction at the model boundary for both lifecycle and bulk writes. */
static int utxo_bind_script(sqlite3_stmt *stmt, int pos,
                            const struct db_utxo *u)
{
    if (u->script_len == 0)
        return sqlite3_bind_zeroblob(stmt, pos, 0);
    if (u->script_len > INT_MAX)
        return SQLITE_TOOBIG;
    return AR_BIND_BLOB(stmt, pos, u->script, u->script_len);
}

/* ── Validation ────────────────────────────────────────────────── */

bool db_utxo_validate(const struct db_utxo *u, struct ar_errors *errors)
{
    ar_errors_clear(errors);

    validates_presence_of(errors, u, txid);
    validates_money_range(errors, u, value, 2100000000000000LL);
    validates_non_negative(errors, u, height);
    validates_max(errors, u, script_len, 10000);
    validates_custom(errors,
        !(u->script_len > 0 && !u->script),
        "script", "null pointer with nonzero length");

    static const enum script_type valid_types[] = {
        SCRIPT_P2PKH, SCRIPT_P2SH, SCRIPT_OP_RETURN,
        SCRIPT_MULTISIG, SCRIPT_OTHER
    };
    validates_inclusion_of(errors, u, script_type, valid_types, 5);

    /* Note: all-zeros address_hash with has_address=true is valid.
     * It represents coins sent to the Hash160(0x00...) burn address.
     * Rare (~7 UTXOs on mainnet) but must be accepted for SHA3 match. */

    return !ar_errors_any(errors);
}

static bool utxo_bind_insert(sqlite3_stmt *s, const struct db_utxo *u)
{
    return AR_BIND_BLOB(s, 1, u->txid, 32) == SQLITE_OK &&
           AR_BIND_INT(s, 2, (int)u->vout) == SQLITE_OK &&
           AR_BIND_INT(s, 3, u->value) == SQLITE_OK &&
           utxo_bind_script(s, 4, u) == SQLITE_OK &&
           AR_BIND_INT(s, 5, u->script_type) == SQLITE_OK &&
           AR_BIND_BLOB(s, 6, u->has_address ? u->address_hash : NULL, 20) == SQLITE_OK &&
           AR_BIND_INT(s, 7, u->height) == SQLITE_OK &&
           AR_BIND_INT(s, 8, u->is_coinbase) == SQLITE_OK;
}

static bool utxo_insert(struct node_db *ndb, const struct db_utxo *u)
{
    sqlite3_mutex *mutex = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(mutex);
    sqlite3_stmt *s = ndb->stmt_utxo_insert;
    bool bound = utxo_bind_insert(s, u);
    bool ok = bound && AR_STEP_DONE(s);
    int reset_rc = sqlite3_reset(s);
    int clear_rc = sqlite3_clear_bindings(s);
    sqlite3_mutex_leave(mutex);
    if (!bound)
        LOG_FAIL("utxo", "Could not bind unspent output details");
    return ok && reset_rc == SQLITE_OK && clear_rc == SQLITE_OK;
}

bool db_utxo_save(struct node_db *ndb, const struct db_utxo *u)
{
    if (!ndb || !ndb->open || !ndb->stmt_utxo_insert || !u) return false;
    struct ar_callbacks *cbs = db_utxo_callbacks();
    if (!cbs) return false;
    AR_BEGIN_SAVE(cbs, "utxo", u, db_utxo_validate);

    bool ok = utxo_insert(ndb, u);
    /* Don't emit per-UTXO events during bulk import — db_utxo_insert_raw()
     * deliberately bypasses this model lifecycle. */
    AR_FINISH_SAVE(cbs, u, ok);
}

/* ── Bulk Import (fast path) ───────────────────────────────────── */

bool db_utxo_insert_raw(struct node_db *ndb, const struct db_utxo *u)
{
    if (!ndb || !ndb->open || !ndb->stmt_utxo_insert || !u) return false;
    return utxo_insert(ndb, u);
}

/* ── Find ──────────────────────────────────────────────────────── */

static bool utxo_copy_script(sqlite3_stmt *s, uint8_t **script, size_t *len)
{
    const void *sc = sqlite3_column_blob(s, 1);
    *len = (size_t)AR_COL_BYTES(s, 1);
    if (!sc || *len == 0)
        return *len == 0;
    *script = zcl_malloc(*len, "utxo find script");
    if (!*script)
        return false;
    memcpy(*script, sc, *len);
    return true;
}

bool db_utxo_find(struct node_db *ndb, const uint8_t txid[32], uint32_t vout,
                  struct db_utxo *out)
{
    if (!ndb || !ndb->open || !txid || !out || !ndb->stmt_utxo_find)
        return false;
    sqlite3_stmt *s = ndb->stmt_utxo_find;
    sqlite3_reset(s);
    uint8_t *script = NULL;
    size_t script_len = 0;
    if (sqlite3_bind_blob(s, 1, txid, 32, SQLITE_TRANSIENT) != SQLITE_OK ||
        AR_BIND_INT(s, 2, (int)vout) != SQLITE_OK || !AR_STEP_ROW(s) ||
        !utxo_copy_script(s, &script, &script_len)) {
        sqlite3_reset(s);
        sqlite3_clear_bindings(s);
        return false;
    }
    uint8_t txid_copy[32];
    memcpy(txid_copy, txid, sizeof(txid_copy));
    memset(out, 0, sizeof(*out));
    memcpy(out->txid, txid_copy, sizeof(out->txid));
    out->vout = vout;
    out->script = script;
    out->script_len = script_len;
    out->value = AR_COL_INT(s, 0);
    out->script_type = (enum script_type)AR_COL_INT(s, 2);
    const void *ah = sqlite3_column_blob(s, 3);
    if (ah && AR_COL_BYTES(s, 3) >= 20) {
        memcpy(out->address_hash, ah, 20);
        out->has_address = true;
    }
    out->height = (int)AR_COL_INT(s, 4);
    out->is_coinbase = AR_COL_INT(s, 5) != 0;
    int reset_rc = sqlite3_reset(s);
    int clear_rc = sqlite3_clear_bindings(s);
    if (reset_rc != SQLITE_OK || clear_rc != SQLITE_OK) {
        db_utxo_free(out);
        return false;
    }
    return true;
}

bool db_utxo_exists(struct node_db *ndb, const uint8_t txid[32], uint32_t vout)
{
    if (!ndb || !ndb->open || !txid || !ndb->stmt_utxo_find)
        return false;
    sqlite3_stmt *s = ndb->stmt_utxo_find;
    sqlite3_reset(s);
    bool found = AR_BIND_BLOB(s, 1, txid, 32) == SQLITE_OK &&
                 AR_BIND_INT(s, 2, (int)vout) == SQLITE_OK && AR_STEP_ROW(s);
    int reset_rc = sqlite3_reset(s);
    int clear_rc = sqlite3_clear_bindings(s);
    return found && reset_rc == SQLITE_OK && clear_rc == SQLITE_OK;
}

/* ── Delete ────────────────────────────────────────────────────── */

bool db_utxo_delete(struct node_db *ndb, const uint8_t txid[32], uint32_t vout)
{
    if (!ndb->open) return false;

    struct ar_callbacks *cbs = db_utxo_callbacks();
    if (!cbs) return false;
    struct db_utxo u;
    memset(&u, 0, sizeof(u));
    memcpy(u.txid, txid, 32);
    u.vout = vout;
    sqlite3_stmt *s = ndb->stmt_utxo_delete;
    AR_CACHED_DESTROY(s, cbs, &u,
        AR_BIND_BLOB(s, 1, txid, 32);
        AR_BIND_INT(s, 2, (int)vout));
}

/* ── Queries ───────────────────────────────────────────────────── */

int64_t db_utxo_balance_for_address(struct node_db *ndb,
                                     const uint8_t address_hash[20])
{
    if (!ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    AR_QUERY_INT64_BOUND(ndb, s,
        "SELECT COALESCE(SUM(value),0) FROM utxos WHERE address_hash=?",
        AR_BIND_BLOB(s, 1, address_hash, 20));
}

#ifdef ZCL_TESTING
static bool utxo_list_interrupt_after_row;
void db_utxo_list_interrupt_after_row_for_test(bool enabled)
{
    utxo_list_interrupt_after_row = enabled;
}
#endif

static int utxo_list_for_address(struct node_db *ndb,
                                 const uint8_t address_hash[20],
                                 struct db_utxo *out, size_t max, bool *failed)
{
    *failed = true;
    if (!ndb || !ndb->open || !ndb->db || !address_hash || !out)
        return 0;
    sqlite3_stmt *s = NULL;
    AR_PREPARE_RET(ndb, s,
        "SELECT txid,vout,value,script_type,height,is_coinbase"
        " FROM utxos WHERE address_hash=? ORDER BY height", 0);
    if (sqlite3_bind_blob(s, 1, address_hash, 20, SQLITE_TRANSIENT) != SQLITE_OK) {
        AR_FINALIZE(s);
        return 0;
    }
    int count = 0;
    enum zcl_step step = ZCL_STEP_DONE;
    while ((size_t)count < max &&
           (step = ar_step_checked(s, "utxo: list address", NULL)) == ZCL_STEP_ROW) {
        memset(&out[count], 0, sizeof(out[count]));
        AR_READ_BLOB(s, 0, out[count].txid, 32);
        out[count].vout = (uint32_t)AR_COL_INT(s, 1);
        out[count].value = AR_COL_INT(s, 2);
        out[count].script_type = (enum script_type)AR_COL_INT(s, 3);
        memcpy(out[count].address_hash, address_hash, 20);
        out[count].has_address = true;
        out[count].height = (int)AR_COL_INT(s, 4);
        out[count].is_coinbase = AR_COL_INT(s, 5) != 0;
        count++;
#ifdef ZCL_TESTING
        if (utxo_list_interrupt_after_row) sqlite3_interrupt(ndb->db);
#endif
    }
    int final_rc = sqlite3_finalize(s);
    *failed = step == ZCL_STEP_ERROR || final_rc != SQLITE_OK;
    return count;
}

int db_utxo_list_for_address(struct node_db *ndb,
                             const uint8_t address_hash[20],
                             struct db_utxo *out, size_t max)
{
    bool failed;
    return utxo_list_for_address(ndb, address_hash, out, max, &failed);
}

int db_utxo_list_for_address_checked(struct node_db *ndb,
                                     const uint8_t address_hash[20],
                                     struct db_utxo *out, size_t max)
{
    bool failed;
    int count = utxo_list_for_address(ndb, address_hash, out, max, &failed);
    return failed ? -1 : count;
}

/* A positive result from either table is sufficient; absence needs both reads. */
static int utxo_history_probe(struct node_db *ndb, const char *sql,
                              const uint8_t *address_hash)
{
    sqlite3_stmt *stmt = NULL;
    AR_PREPARE_RET(ndb, stmt, sql, -1);
    if (address_hash && sqlite3_bind_blob(stmt, 1, address_hash, 20, SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    enum zcl_step step = ar_step_checked(stmt, "address history", NULL);
    int rc = sqlite3_finalize(stmt);
    if (step == ZCL_STEP_ERROR || rc != SQLITE_OK) return -1;
    return step == ZCL_STEP_ROW ? 1 : 0;
}

static int utxo_history_checked(struct node_db *ndb, const uint8_t *address_hash,
                                bool global)
{
    if (!ndb || !ndb->open || !ndb->db || (!global && !address_hash)) return -1;
    const char *utxos = global ?
        "SELECT 1 FROM utxos WHERE address_hash IS NOT NULL LIMIT 1" :
        "SELECT 1 FROM utxos WHERE address_hash=? LIMIT 1";
    const char *outputs = global ?
        "SELECT 1 FROM tx_outputs WHERE address_hash IS NOT NULL LIMIT 1" :
        "SELECT 1 FROM tx_outputs WHERE address_hash=? LIMIT 1";
    int first = utxo_history_probe(ndb, utxos, global ? NULL : address_hash);
    if (first > 0) return 1;
    int second = utxo_history_probe(ndb, outputs, global ? NULL : address_hash);
    if (second > 0) return 1;
    return first < 0 || second < 0 ? -1 : 0;
}

int db_address_has_chain_history_checked(struct node_db *ndb,
                                         const uint8_t address_hash[20])
{
    return utxo_history_checked(ndb, address_hash, false);
}

bool db_address_has_chain_history(struct node_db *ndb,
                                  const uint8_t address_hash[20])
{
    return db_address_has_chain_history_checked(ndb, address_hash) > 0;
}

int db_address_index_populated_checked(struct node_db *ndb)
{
    return utxo_history_checked(ndb, NULL, true);
}

bool db_address_index_populated(struct node_db *ndb)
{
    return db_address_index_populated_checked(ndb) > 0;
}

int64_t db_utxo_count(struct node_db *ndb)
{
    if (!ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    AR_QUERY_INT64_BOUND(ndb, s, "SELECT COUNT(*) FROM utxos", (void)0);
}

/* Highest height present in the UTXO set, or -1 if the db is closed.
 * Mirrors db_block_max_height() (block model): MAX(height) yields NULL on an
 * empty table, which AR_COL_INT reads as 0 — the "no utxos written yet" floor.
 * The utxos table has no status column, so there is no status>=3 filter.
 * Single source of truth for "SELECT MAX(height) FROM utxos" (Law 8). */
int db_utxo_max_height(struct node_db *ndb)
{
    if (!ndb->open) return -1;
    sqlite3_stmt *s = NULL;
    AR_PREPARE_RET(ndb, s,
        "SELECT MAX(height) FROM utxos",
        -1);
    int h = -1;
    if (AR_STEP_ROW(s))
        h = (int)AR_COL_INT(s, 0);
    AR_FINALIZE(s);
    return h;
}

int64_t db_utxo_total_value(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        LOG_RETURN(-1, "utxo", "total_value: db unavailable");
    sqlite3_stmt *s = NULL;
    AR_QUERY_INT64_BOUND(ndb, s,
        "SELECT COALESCE(SUM(value),0) FROM utxos",
        (void)0);
}

bool db_utxo_count_rows_and_distinct_txids(struct node_db *ndb,
                                           int64_t *rows_out,
                                           int64_t *distinct_txids_out)
{
    if (!ndb || !ndb->open || !rows_out || !distinct_txids_out)
        LOG_FAIL("utxo", "count_rows_and_distinct_txids: invalid args");

    sqlite3_stmt *s = NULL;
    AR_PREPARE_OR(ndb, s,
        "SELECT COUNT(DISTINCT txid), COUNT(*) FROM utxos",
        LOG_FAIL("utxo", "count_rows_and_distinct_txids: prepare failed: %s",
                 sqlite3_errmsg(ndb->db)));

    if (!AR_STEP_ROW(s)) {
        AR_FINALIZE(s);
        LOG_FAIL("utxo", "count_rows_and_distinct_txids: query returned no row");
    }

    *distinct_txids_out = AR_COL_INT(s, 0);
    *rows_out = AR_COL_INT(s, 1);
    AR_FINALIZE(s);
    return true;
}

int64_t db_utxo_count_missing_heights(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        LOG_RETURN(-1, "utxo", "Cannot check unspent outputs for missing block heights because the database is not open. Open the database and try again.");
    sqlite3_stmt *s = NULL;
    AR_QUERY_INT64_BOUND(ndb, s,
        "SELECT COUNT(*) FROM utxos WHERE height = 0 AND value > 0",
        (void)0);
}

int db_utxo_repair_missing_heights_from_tx_index(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        LOG_ERR("utxo", "Cannot restore missing block heights for unspent outputs because the database is not open. Open the database and try again.");
    if (!node_db_exec(ndb,
            "UPDATE utxos SET height = ("
            "  SELECT t.block_height FROM transactions t"
            "  WHERE t.txid = utxos.txid"
            ") WHERE height = 0 AND EXISTS ("
            "  SELECT 1 FROM transactions t"
            "  WHERE t.txid = utxos.txid AND t.block_height IS NOT NULL"
            ")")) {
        LOG_ERR("utxo", "Could not restore missing block heights for unspent outputs. Check the database error above before trying again.");
    }
    return sqlite3_changes(ndb->db);
}

static bool utxo_wallet_insert_row(sqlite3_stmt *ins, sqlite3_stmt *sel)
{
    sqlite3_reset(ins);
    sqlite3_clear_bindings(ins);
    if (sqlite3_bind_blob(ins, 1, sqlite3_column_blob(sel, 0),
                          sqlite3_column_bytes(sel, 0), SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int(ins, 2, sqlite3_column_int(sel, 1)) != SQLITE_OK ||
        sqlite3_bind_int64(ins, 3, sqlite3_column_int64(sel, 2)) != SQLITE_OK ||
        sqlite3_bind_blob(ins, 4, sqlite3_column_blob(sel, 3),
                          sqlite3_column_bytes(sel, 3), SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_blob(ins, 5, sqlite3_column_blob(sel, 4),
                          sqlite3_column_bytes(sel, 4), SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int(ins, 6, sqlite3_column_int(sel, 5)) != SQLITE_OK ||
        sqlite3_bind_int(ins, 7, sqlite3_column_int(sel, 6)) != SQLITE_OK)
        return false;
    return AR_STEP_WRITE(ins) == SQLITE_DONE;
}

static bool utxo_wallet_copy_hash(sqlite3_stmt *sel, sqlite3_stmt *ins,
                                  const void *hash)
{
    int step = SQLITE_DONE;
    sqlite3_reset(sel);
    sqlite3_clear_bindings(sel);
    if (sqlite3_bind_blob(sel, 1, hash, 20, SQLITE_TRANSIENT) != SQLITE_OK)
        return false;
    while ((step = AR_STEP_WRITE(sel)) == SQLITE_ROW) {
        if (!utxo_wallet_insert_row(ins, sel))
            return false; /* raw-return-ok:caller logs the failed wallet copy */
    }
    return step == SQLITE_DONE;
}

static bool utxo_wallet_copy_keys(sqlite3_stmt *keys, sqlite3_stmt *sel,
                                  sqlite3_stmt *ins)
{
    int step = SQLITE_DONE;
    while ((step = AR_STEP_WRITE(keys)) == SQLITE_ROW) {
        const void *hash = sqlite3_column_blob(keys, 0);
        if (!hash || sqlite3_column_bytes(keys, 0) != 20)
            return false;
        if (!utxo_wallet_copy_hash(sel, ins, hash))
            return false; /* raw-return-ok:caller logs the failed wallet copy */
    }
    return step == SQLITE_DONE;
}

static bool utxo_wallet_prepare_copy(struct node_db *ndb, sqlite3_stmt **keys,
                                     sqlite3_stmt **sel, sqlite3_stmt **ins)
{
    if (sqlite3_prepare_v2(ndb->wallet_db,
            "SELECT pubkey_hash FROM wallet_keys", -1, keys, NULL) != SQLITE_OK)
        return false;
    if (sqlite3_prepare_v2(ndb->db,
            "SELECT txid,vout,value,address_hash,script,height,is_coinbase "
            "FROM utxos WHERE address_hash=?1", -1, sel, NULL) != SQLITE_OK)
        return false;
    return sqlite3_prepare_v2(ndb->wallet_db,
        "INSERT INTO wallet_utxos "
        "(txid,vout,value,address_hash,script,height,is_coinbase) "
        "VALUES(?,?,?,?,?,?,?)", -1, ins, NULL) == SQLITE_OK;
}

static bool utxo_rebuild_address_cache(struct node_db *ndb)
{
    return node_db_exec(ndb, "DELETE FROM addresses") &&
        node_db_exec(ndb,
        "INSERT OR REPLACE INTO addresses "
        "(address_hash, script_type, balance, utxo_count, "
        "first_seen_height, last_seen_height) "
        "SELECT address_hash, MAX(script_type), SUM(value), count(*), "
        "MIN(height), MAX(height) "
        "FROM utxos WHERE address_hash IS NOT NULL "
        "GROUP BY address_hash");
}

/* utxos and wallet_keys live in different files. Copy matching rows in C.
 * The wallet transaction commits only after the node address cache is staged
 * in the caller's node.db transaction. */
static bool utxo_rebuild_wallet_separate(struct node_db *ndb)
{
    sqlite3_stmt *keys = NULL;
    sqlite3_stmt *sel = NULL;
    sqlite3_stmt *ins = NULL;
    bool ok = false;
    if (ar_exec_write_sql(ndb->wallet_db, "BEGIN") == SQLITE_OK &&
        ar_exec_write_sql(ndb->wallet_db, "DELETE FROM wallet_utxos") == SQLITE_OK &&
        utxo_wallet_prepare_copy(ndb, &keys, &sel, &ins) &&
        utxo_wallet_copy_keys(keys, sel, ins) &&
        utxo_rebuild_address_cache(ndb))
        ok = ar_exec_write_sql(ndb->wallet_db, "COMMIT") == SQLITE_OK;
    if (!ok)
        (void)ar_exec_write_sql(ndb->wallet_db, "ROLLBACK");
    sqlite3_finalize(keys);
    sqlite3_finalize(sel);
    sqlite3_finalize(ins);
    if (!ok)
        LOG_FAIL("utxo",
                 "rebuild_wallet_and_address_caches: separate wallet.db failed");
    return true;
}

bool db_utxo_rebuild_wallet_and_address_caches_in_txn(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        LOG_FAIL("utxo", "rebuild_wallet_and_address_caches: db unavailable");
    if (ndb->wallet_db)
        return utxo_rebuild_wallet_separate(ndb);

    bool ok = true;
    ok = ok && node_db_exec(ndb, "DELETE FROM wallet_utxos");
    ok = ok && node_db_exec(ndb,
        "INSERT INTO wallet_utxos "
        "(txid, vout, value, address_hash, script, height, is_coinbase) "
        "SELECT u.txid, u.vout, u.value, u.address_hash, u.script, "
        "u.height, u.is_coinbase "
        "FROM utxos u INNER JOIN wallet_keys wk "
        "ON u.address_hash = wk.pubkey_hash");
    ok = ok && node_db_exec(ndb, "DELETE FROM addresses");
    ok = ok && node_db_exec(ndb,
        "INSERT OR REPLACE INTO addresses "
        "(address_hash, script_type, balance, utxo_count, "
        "first_seen_height, last_seen_height) "
        "SELECT address_hash, MAX(script_type), SUM(value), count(*), "
        "MIN(height), MAX(height) "
        "FROM utxos WHERE address_hash IS NOT NULL "
        "GROUP BY address_hash");

    if (!ok)
        LOG_FAIL("utxo",
                 "rebuild_wallet_and_address_caches: refresh statements failed");

    return true;
}

bool db_utxo_rebuild_wallet_and_address_caches(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        LOG_FAIL("utxo", "rebuild_wallet_and_address_caches: db unavailable");

    if (!node_db_begin(ndb))
        LOG_FAIL("utxo", "rebuild_wallet_and_address_caches: begin failed");

    if (!db_utxo_rebuild_wallet_and_address_caches_in_txn(ndb)) {
        (void)node_db_rollback(ndb);
        return false;
    }

    if (!node_db_commit(ndb))
        LOG_FAIL("utxo", "rebuild_wallet_and_address_caches: commit failed");

    return true;
}

/* Run one address-parameterized DML statement (a single 20-byte address_hash
 * bound at position 1), inside the caller's already-open transaction. Prepared
 * ad hoc: the delta path touches only a handful of addresses per pass, so the
 * prepare cost is negligible and no cached statement is warranted. */
static bool addr_refresh_exec(struct node_db *ndb, const char *sql,
                              const uint8_t address_hash[20])
{
    sqlite3_stmt *s = NULL;
    AR_PREPARE_BOOL(ndb, s, sql);   /* fprintf + return false on prepare fail */
    AR_BIND_BLOB(s, 1, address_hash, 20);
    bool ok = false;
    AR_FINALIZE_STEP_DONE(s, ok);
    if (!ok)
        LOG_FAIL("utxo", "refresh_caches_for_address: step failed: %s",
                 sqlite3_errmsg(ndb->db));
    return true;
}

static bool utxo_wallet_owns_hash(sqlite3 *wdb, const uint8_t hash[20], bool *owns)
{
    sqlite3_stmt *s = NULL;
    int step = SQLITE_MISUSE;
    bool prepared = sqlite3_prepare_v2(wdb,
            "SELECT 1 FROM wallet_keys WHERE pubkey_hash=?1",
            -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, hash, 20, SQLITE_STATIC) == SQLITE_OK;
    if (prepared)
        step = AR_STEP_WRITE(s);
    sqlite3_finalize(s);
    *owns = prepared && step == SQLITE_ROW;
    return prepared && (step == SQLITE_ROW || step == SQLITE_DONE);
}

static bool utxo_wallet_delete_hash(sqlite3 *wdb, const uint8_t hash[20])
{
    sqlite3_stmt *s = NULL;
    bool ok = sqlite3_prepare_v2(wdb,
            "DELETE FROM wallet_utxos WHERE address_hash=?1",
            -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, hash, 20, SQLITE_STATIC) == SQLITE_OK &&
        AR_STEP_WRITE(s) == SQLITE_DONE;
    sqlite3_finalize(s);
    return ok;
}

static bool utxo_wallet_copy_address(struct node_db *ndb, const uint8_t hash[20])
{
    sqlite3_stmt *sel = NULL;
    sqlite3_stmt *ins = NULL;
    bool ok = sqlite3_prepare_v2(ndb->db,
            "SELECT txid,vout,value,address_hash,script,height,is_coinbase "
            "FROM utxos WHERE address_hash=?1", -1, &sel, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(ndb->wallet_db,
            "INSERT INTO wallet_utxos "
            "(txid,vout,value,address_hash,script,height,is_coinbase) "
            "VALUES(?,?,?,?,?,?,?)", -1, &ins, NULL) == SQLITE_OK &&
        utxo_wallet_copy_hash(sel, ins, hash);
    sqlite3_finalize(sel);
    sqlite3_finalize(ins);
    return ok;
}

static bool utxo_refresh_separate(struct node_db *ndb, const uint8_t hash[20])
{
    bool owns = false;
    bool wrote;
    if (!addr_refresh_exec(ndb,
            "DELETE FROM addresses WHERE address_hash=?1", hash))
        return false;
    if (!addr_refresh_exec(ndb,
            "INSERT INTO addresses"
            " (address_hash,script_type,balance,utxo_count,"
            "  first_seen_height,last_seen_height)"
            " SELECT address_hash, MAX(script_type), SUM(value), COUNT(*),"
            "        MIN(height), MAX(height)"
            " FROM utxos WHERE address_hash=?1 GROUP BY address_hash",
            hash))
        return false;
    if (ar_exec_write_sql(ndb->wallet_db, "BEGIN") != SQLITE_OK)
        return false;
    wrote = utxo_wallet_delete_hash(ndb->wallet_db, hash) &&
            utxo_wallet_owns_hash(ndb->wallet_db, hash, &owns) &&
            (!owns || utxo_wallet_copy_address(ndb, hash));
    if (!wrote || ar_exec_write_sql(ndb->wallet_db, "COMMIT") != SQLITE_OK) {
        (void)ar_exec_write_sql(ndb->wallet_db, "ROLLBACK");
        LOG_FAIL("utxo", "refresh_caches_for_address: separate wallet.db failed");
    }
    return true;
}

bool db_utxo_refresh_caches_for_address(struct node_db *ndb,
                                        const uint8_t address_hash[20])
{
    if (!ndb || !ndb->open)
        LOG_FAIL("utxo", "refresh_caches_for_address: db unavailable");
    if (!address_hash)
        LOG_FAIL("utxo", "refresh_caches_for_address: null address_hash");
    if (ndb->wallet_db)
        return utxo_refresh_separate(ndb, address_hash);

    /* Re-derive BOTH read models for this one address from the authoritative
     * `utxos` table. Delete-then-insert keeps them exactly consistent with the
     * source set: an address whose last UTXO was just spent ends with no row,
     * and there is no +/- arithmetic to drift. The addresses aggregate mirrors
     * db_utxo_rebuild_wallet_and_address_caches exactly (MAX(script_type),
     * SUM(value), COUNT(*), MIN/MAX(height)); wallet_utxos is filtered to the
     * operator's own keys. Caller holds the node.db write transaction. */
    if (!addr_refresh_exec(ndb,
            "DELETE FROM addresses WHERE address_hash=?1", address_hash))
        return false;
    if (!addr_refresh_exec(ndb,
            "INSERT INTO addresses"
            " (address_hash,script_type,balance,utxo_count,"
            "  first_seen_height,last_seen_height)"
            " SELECT address_hash, MAX(script_type), SUM(value), COUNT(*),"
            "        MIN(height), MAX(height)"
            " FROM utxos WHERE address_hash=?1 GROUP BY address_hash",
            address_hash))
        return false;
    if (!addr_refresh_exec(ndb,
            "DELETE FROM wallet_utxos WHERE address_hash=?1", address_hash))
        return false;
    if (!addr_refresh_exec(ndb,
            "INSERT INTO wallet_utxos"
            " (txid,vout,value,address_hash,script,height,is_coinbase)"
            " SELECT u.txid,u.vout,u.value,u.address_hash,u.script,"
            "        u.height,u.is_coinbase"
            " FROM utxos u JOIN wallet_keys wk"
            "   ON u.address_hash=wk.pubkey_hash"
            " WHERE u.address_hash=?1",
            address_hash))
        return false;
    return true;
}

void db_utxo_free(struct db_utxo *u)
{
    if (!u) return;
    free(u->script);
    u->script = NULL;
    u->script_len = 0;
}

/* ── Iteration ─────────────────────────────────────────────────── */

int64_t db_utxo_each(struct node_db *ndb, db_utxo_each_fn fn, void *ctx)
{
    if (!ndb || !ndb->open || !fn) return 0;

    sqlite3_stmt *s = NULL;
    AR_PREPARE_RET(ndb, s,
        "SELECT txid, vout, value, script, height, is_coinbase, "
        "script_type, address_hash FROM utxos ORDER BY txid, vout",
        -1);

    int64_t count = 0;
    enum zcl_step step;
    while ((step = ar_step_checked(s, "utxo: iterate utxos", NULL)) ==
           ZCL_STEP_ROW) {
        struct db_utxo u;
        memset(&u, 0, sizeof(u));

        const void *txid = sqlite3_column_blob(s, 0);
        if (!txid || sqlite3_column_bytes(s, 0) < 32) continue;
        memcpy(u.txid, txid, 32);

        u.vout = (uint32_t)sqlite3_column_int(s, 1);
        u.value = sqlite3_column_int64(s, 2);

        u.script = (uint8_t *)sqlite3_column_blob(s, 3);
        u.script_len = (size_t)sqlite3_column_bytes(s, 3);

        u.height = sqlite3_column_int(s, 4);
        u.is_coinbase = sqlite3_column_int(s, 5) != 0;
        u.script_type = (enum script_type)sqlite3_column_int(s, 6);

        const void *ah = sqlite3_column_blob(s, 7);
        if (ah && sqlite3_column_bytes(s, 7) >= 20) {
            memcpy(u.address_hash, ah, 20);
            u.has_address = true;
        }

        count++;
        if (!fn(&u, ctx)) break;
    }
    AR_FINALIZE(s);
    /* A failed step ends the walk short: that is not the whole set. */
    if (step == ZCL_STEP_ERROR) {
        LOG_ERR("utxo", "utxo iteration stopped by a step error after %lld "
                "rows", (long long)count);
        return -1;
    }
    return count;
}

/* ── Snapshot Serialization ────────────────────────────────────── */

struct snapshot_writer {
    FILE *fp;
    uint32_t chunk_size;
    uint32_t entries_in_chunk;
    long chunk_start_pos;      /* file offset of current chunk's entry_count */
    int64_t total_written;
    struct sha3_256_ctx *sha3; /* optional SHA3 context for commitment */
    bool failed;
};

static bool snap_write(struct snapshot_writer *w, const void *data, size_t len)
{
    if (w->failed)
        LOG_FAIL("utxo", "snapshot output operation failed");
    if (fwrite(data, 1, len, w->fp) != len) {
        w->failed = true;
        LOG_FAIL("utxo", "snapshot output operation failed");
    }
    return true;
}

static bool snap_flush_chunk_header(struct snapshot_writer *w)
{
    if (w->entries_in_chunk == 0)
        return true;
    /* Seek back and patch the entry count at chunk start */
    long cur = ftell(w->fp);
    if (cur < 0 || fseek(w->fp, w->chunk_start_pos, SEEK_SET) != 0) {
        w->failed = true;
        LOG_FAIL("utxo", "snapshot output operation failed");
    }
    uint8_t hdr[4] = {
        (uint8_t)(w->entries_in_chunk & 0xFF),
        (uint8_t)((w->entries_in_chunk >> 8) & 0xFF),
        (uint8_t)((w->entries_in_chunk >> 16) & 0xFF),
        (uint8_t)((w->entries_in_chunk >> 24) & 0xFF)
    };
    if (!snap_write(w, hdr, sizeof(hdr)) || fseek(w->fp, cur, SEEK_SET) != 0) {
        w->failed = true;
        LOG_FAIL("utxo", "snapshot output operation failed");
    }
    return true;
}

static bool snap_begin_chunk(struct snapshot_writer *w)
{
    w->chunk_start_pos = ftell(w->fp);
    if (w->chunk_start_pos < 0) {
        w->failed = true;
        LOG_FAIL("utxo", "snapshot output operation failed");
    }
    uint8_t placeholder[4] = {0};
    if (!snap_write(w, placeholder, sizeof(placeholder)))
        LOG_FAIL("utxo", "snapshot output operation failed");
    w->entries_in_chunk = 0;
    return true;
}

static void snap_feed_sha3(struct snapshot_writer *w, const struct db_utxo *u)
{
    /* Feed to SHA3 commitment (must match utxo_commitment_sha3_compute format):
     * txid(32) || vout_le(4) || value_le(8) || script_len_le(4) || script ||
     * height_le(4) || is_coinbase(1) */
    sha3_256_write(w->sha3, u->txid, 32);
    uint8_t le4[4];
    le4[0] = (uint8_t)(u->vout); le4[1] = (uint8_t)(u->vout >> 8);
    le4[2] = (uint8_t)(u->vout >> 16); le4[3] = (uint8_t)(u->vout >> 24);
    sha3_256_write(w->sha3, le4, 4);
    uint8_t le8[8];
    uint64_t value = (uint64_t)u->value;
    for (int i = 0; i < 8; i++) le8[i] = (uint8_t)(value >> (8 * i));
    sha3_256_write(w->sha3, le8, 8);
    uint32_t slen32 = (uint32_t)u->script_len;
    le4[0] = (uint8_t)(slen32); le4[1] = (uint8_t)(slen32 >> 8);
    le4[2] = (uint8_t)(slen32 >> 16); le4[3] = (uint8_t)(slen32 >> 24);
    sha3_256_write(w->sha3, le4, 4);
    if (u->script && u->script_len > 0)
        sha3_256_write(w->sha3, u->script, u->script_len);
    uint32_t height = (uint32_t)u->height;
    le4[0] = (uint8_t)(height); le4[1] = (uint8_t)(height >> 8);
    le4[2] = (uint8_t)(height >> 16); le4[3] = (uint8_t)(height >> 24);
    sha3_256_write(w->sha3, le4, 4);
    uint8_t coinbase = u->is_coinbase ? 1 : 0;
    sha3_256_write(w->sha3, &coinbase, 1);
}

static bool snap_write_fixed_fields(struct snapshot_writer *w,
                                    const struct db_utxo *u)
{
    /* Fixed prefix: txid(32) + vout(4) + value(8) + height(4) +
     * coinbase(1). */
    uint8_t buf[49];
    memcpy(buf, u->txid, 32);
    buf[32] = (uint8_t)(u->vout & 0xFF);
    buf[33] = (uint8_t)((u->vout >> 8) & 0xFF);
    buf[34] = (uint8_t)((u->vout >> 16) & 0xFF);
    buf[35] = (uint8_t)((u->vout >> 24) & 0xFF);

    uint64_t v = (uint64_t)u->value;
    for (int i = 0; i < 8; i++)
        buf[36 + i] = (uint8_t)((v >> (i * 8)) & 0xFF);

    uint32_t h = (uint32_t)u->height;
    buf[44] = (uint8_t)(h & 0xFF);
    buf[45] = (uint8_t)((h >> 8) & 0xFF);
    buf[46] = (uint8_t)((h >> 16) & 0xFF);
    buf[47] = (uint8_t)((h >> 24) & 0xFF);
    buf[48] = u->is_coinbase ? 1 : 0;
    return snap_write(w, buf, sizeof(buf));
}

static bool snap_write_script(struct snapshot_writer *w,
                              const struct db_utxo *u)
{
    /* Compact size for script length. The whole script goes out: snap_feed_sha3
     * hashes all of it, so a shortened one makes an honest file fail its root. */
    uint8_t buf[2];
    size_t slen = u->script_len;
    if (slen > UINT16_MAX) {
        w->failed = true;
        LOG_FAIL("utxo", "snapshot script of %zu bytes is past any legal script",
                 slen);
    }
    if (slen < 253) {
        uint8_t b = (uint8_t)slen;
        if (!snap_write(w, &b, 1))
            LOG_FAIL("utxo", "snapshot output operation failed");
    } else {
        uint8_t b = 253;
        if (!snap_write(w, &b, 1))
            LOG_FAIL("utxo", "snapshot output operation failed");
        buf[0] = (uint8_t)(slen & 0xFF);
        buf[1] = (uint8_t)((slen >> 8) & 0xFF);
        if (!snap_write(w, buf, 2))
            LOG_FAIL("utxo", "snapshot output operation failed");
    }
    if (u->script && slen > 0 && !snap_write(w, u->script, slen))
        LOG_FAIL("utxo", "snapshot output operation failed");
    return true;
}

static bool snap_write_utxo(const struct db_utxo *u, void *ctx)
{
    struct snapshot_writer *w = ctx;

    /* Start a new chunk if needed */
    if (w->entries_in_chunk == 0 && w->chunk_start_pos < 0 &&
        !snap_begin_chunk(w))
        LOG_FAIL("utxo", "snapshot output operation failed");

    if (w->sha3)
        snap_feed_sha3(w, u);
    if (!snap_write_fixed_fields(w, u) || !snap_write_script(w, u))
        LOG_FAIL("utxo", "snapshot output operation failed");

    w->entries_in_chunk++;
    w->total_written++;

    if (w->entries_in_chunk >= w->chunk_size) {
        if (!snap_flush_chunk_header(w) || !snap_begin_chunk(w))
            LOG_FAIL("utxo", "snapshot output operation failed");
    }
    return true;
}

int64_t db_utxo_serialize_snapshot(struct node_db *ndb,
                                    const char *path, uint32_t chunk_size,
                                    uint8_t sha3_out[32])
{
    if (sha3_out)
        memset(sha3_out, 0, 32);
    if (!ndb || !ndb->open || !path)
        LOG_ERR("utxo", "snapshot serialize missing open db or path");
    if (chunk_size == 0) chunk_size = 500;

    FILE *fp = fopen(path, "wb");
    if (!fp)
        LOG_ERR("utxo", "snapshot serialize could not open %s", path);

    struct sha3_256_ctx sha3_ctx;
    struct sha3_256_ctx *sha3_ptr = NULL;
    if (sha3_out) {
        sha3_256_init(&sha3_ctx);
        sha3_ptr = &sha3_ctx;
    }

    struct snapshot_writer w = {
        .fp = fp,
        .chunk_size = chunk_size,
        .entries_in_chunk = 0,
        .chunk_start_pos = -1,
        .total_written = 0,
        .sha3 = sha3_ptr,
        .failed = false
    };

    /* A walk the database cut short is a truncated set: a snapshot over it
     * would carry a valid-looking commitment over the wrong set. */
    if (snap_begin_chunk(&w) && db_utxo_each(ndb, snap_write_utxo, &w) < 0)
        w.failed = true;

    /* Flush final partial chunk */
    if (!w.failed && w.entries_in_chunk > 0)
        (void)snap_flush_chunk_header(&w);

    if (fclose(fp) != 0)
        w.failed = true;

    if (w.failed)
        LOG_ERR("utxo", "snapshot serialize write failed for %s", path);

    if (sha3_out)
        sha3_256_finalize(&sha3_ctx, sha3_out);

    return w.total_written;
}

/* ── Relationships ─────────────────────────────────────────────── */

/* belongs_to :transaction */
bool db_utxo_transaction(struct node_db *ndb, const struct db_utxo *u,
                         struct db_tx_index *out)
{
    return db_tx_find(ndb, u->txid, out);
}
