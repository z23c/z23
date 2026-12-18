/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: node.db transaction, readonly-query, and runtime-status operations.
 *
 * ar-validate-skip:connection-handle-not-a-row
 * A node_db is a connection/lifecycle object, not a persisted row. */

#include "models/database.h"
#include "models/ar_after_commit.h"
#include "models/database_internal.h"
#include "models/mesh_pairing.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

static bool sql_touches_mesh_pairings(const char *sql)
{
    static const char table[] = "mesh_pairings";
    if (!sql)
        return false;
    for (const char *p = strpbrk(sql, "mM"); p; p = strpbrk(p + 1, "mM")) {
        if (sqlite3_strnicmp(p, table, sizeof(table) - 1) == 0)
            return true;
    }
    return false;
}

bool node_db_exec(struct node_db *ndb, const char *sql)
{
    if (!ndb->open) return false;
    char *err = NULL;
    sqlite3_mutex *conn = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(conn);
    bool pairing_write = ndb->pairing_write_pending ||
                         sql_touches_mesh_pairings(sql);
    if (pairing_write)
        mesh_pairing_mutation_begin();
    int rc = sqlite3_exec(ndb->db, sql, NULL, NULL, &err);
    if (pairing_write) {
        ndb->pairing_write_pending = !sqlite3_get_autocommit(ndb->db);
        mesh_pairing_mutation_end();
    }
    /* Any statement that leaves the handle in autocommit (COMMIT, ROLLBACK,
     * a raw "COMMIT" through here) ends the recorded transaction owner. */
    node_db_tx_owner_settle(ndb, NULL);
    sqlite3_mutex_leave(conn);
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "db: exec failed: %s", err);
        node_db_note_activity(ndb, sql ? sql : "exec", rc);
        sqlite3_free(err);
        return false;
    }
    node_db_note_activity(ndb, sql ? sql : "exec", rc);
    return true;
}

bool node_db_prepare_readonly_stmt(sqlite3 *db, const char *sql,
                                   sqlite3_stmt **stmt_out)
{
    if (!db || !sql || !stmt_out)
        LOG_FAIL("db", "Cannot prepare this database read: provide a database connection, query text, and a place for the result.");

    *stmt_out = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, stmt_out, NULL);
    if (rc != SQLITE_OK || !*stmt_out) {
        LOG_FAIL("db", "Cannot prepare this database read. Check the query text and database details: rc=%d msg=%s sql=%s",
                 rc, sqlite3_errmsg(db), sql);
    }
    if (!sqlite3_stmt_readonly(*stmt_out)) {
        sqlite3_finalize(*stmt_out);
        *stmt_out = NULL;
        LOG_FAIL("db", "This database read cannot change stored data. Use a read-only query: %s",
                 sql);
    }
    return true;
}

bool node_db_prepare_readonly_query(struct node_db *ndb, const char *sql,
                                    sqlite3_stmt **stmt_out)
{
    if (!ndb || !ndb->open || !sql || !stmt_out)
        LOG_FAIL("db", "Cannot read the database: open it first and provide query text and a place for the result.");

    bool ok = node_db_prepare_readonly_stmt(ndb->db, sql, stmt_out);
    node_db_note_activity(ndb, "prepare_readonly_query",
                          (ok && *stmt_out) ? SQLITE_OK : SQLITE_ERROR);
    return ok;
}

/* Preserve the real SQLite rc on a failed BEGIN/COMMIT/ROLLBACK. Callers use
 * it to distinguish retryable BUSY/LOCKED from terminal errors. */
static bool node_db_tx_op(struct node_db *ndb, const char *sql)
{
    if (!ndb || !ndb->open || !ndb->db)
        LOG_FAIL("db", "Cannot execute %s on a closed database", sql);
    sqlite3_mutex *conn = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(conn);
    bool ok = node_db_exec(ndb, sql);
    int rc = SQLITE_OK;
    if (!ok) {
        struct node_db_status st;
        node_db_get_status(ndb, &st);
        rc = st.last_sqlite_rc;
    }
    node_db_note_tx_state(ndb, !sqlite3_get_autocommit(ndb->db), sql, rc);
    sqlite3_mutex_leave(conn);
    return ok;
}

/* These four are the transaction boundary the after_commit hook queue keys
 * on (models/ar_after_commit.h): a hook registered with
 * ar_register_after_commit fires only when the OUTERMOST transaction commits,
 * and is discarded on rollback, so an external observer is never told about a
 * row a later ROLLBACK erases. A handle with no after_commit hooks anywhere
 * pays one increment. */
/* The owner is recorded BEFORE the BEGIN runs and re-stamped after success (a
 * settle on another thread that ran before the BEGIN may have dropped the
 * early record); the previous record is restored when BEGIN fails.
 * db_service recovery reads it to tell a live caller's transaction from a
 * leaked one. The connection mutex (recursive under FULLMUTEX; taken before
 * state_mutex, the documented order) is held from the claim through the
 * re-stamp or restore, so no statement on another thread, recovery's
 * ROLLBACK included, can run while this transaction is open without its
 * owner, and no other BEGIN can interleave a claim with this restore. */
static bool node_db_begin_owned(struct node_db *ndb, const char *sql)
{
    if (!ndb || !ndb->open || !ndb->db)
        LOG_FAIL("db", "Cannot begin a transaction on a closed database");
    struct node_db_tx_owner prev;
    sqlite3_mutex *conn = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(conn);
    node_db_tx_owner_claim(ndb, &prev);
    bool ok = node_db_tx_op(ndb, sql);
    if (ok)
        node_db_tx_owner_claim(ndb, NULL);
    else
        node_db_tx_owner_settle(ndb, &prev);
    sqlite3_mutex_leave(conn);
    if (ok)
        ar_after_commit_note_begin();
    return ok;
}

bool node_db_begin(struct node_db *ndb)
{
    return node_db_begin_owned(ndb, "BEGIN TRANSACTION");
}

bool node_db_begin_immediate(struct node_db *ndb)
{
    return node_db_begin_owned(ndb, "BEGIN IMMEDIATE");
}

/* If a write VM is abandoned in RUN state, SQLite rejects every later COMMIT
 * with "statements in progress". Reset only busy write VMs; never finalize a
 * cached statement and never disturb an ordinary BUSY/LOCKED failure. */
static _Atomic uint64_t g_commit_recovery_walks = 0;

static int node_db_reset_abandoned_write_vms(struct node_db *ndb)
{
    int reset = 0;
    for (sqlite3_stmt *s = sqlite3_next_stmt(ndb->db, NULL); s;
         s = sqlite3_next_stmt(ndb->db, s)) {
        if (!sqlite3_stmt_busy(s) || sqlite3_stmt_readonly(s))
            continue;
        const char *sql = sqlite3_sql(s);
        LOG_WARN("db", "db: poisoned COMMIT — resetting abandoned write VM: %s",
                 sql ? sql : "(null)");
        sqlite3_reset(s);
        reset++;
    }
    return reset;
}

bool node_db_commit(struct node_db *ndb)
{
    if (node_db_tx_op(ndb, "COMMIT")) {
        /* Durable. If this closed the outermost transaction, the queued
         * after_commit hooks fire here and nowhere earlier. */
        ar_after_commit_note_commit(true);
        return true;
    }
    /* A failed COMMIT can leave the transaction open; keep the queue for the
     * ROLLBACK the caller must now issue. */
    ar_after_commit_note_commit(false);
    const char *msg = ndb && ndb->db ? sqlite3_errmsg(ndb->db) : NULL;
    if (msg && strstr(msg, "statements in progress")) {
        int reset = node_db_reset_abandoned_write_vms(ndb);
        if (reset > 0) {
            atomic_fetch_add(&g_commit_recovery_walks, 1);
            LOG_WARN("db", "db: COMMIT unpoisoned — reset %d abandoned write "
                     "VM(s); caller must ROLLBACK this transaction", reset);
        }
    }
    return false;
}

bool node_db_rollback(struct node_db *ndb)
{
    bool ok = node_db_tx_op(ndb, "ROLLBACK");
    /* Discard the queue whether or not the ROLLBACK statement itself
     * succeeded. Not firing a hook is recoverable; announcing a row that was
     * rolled back is not. */
    ar_after_commit_note_rollback();
    return ok;
}

static void wallet_stmt_drop(sqlite3_stmt **stmt)
{
    sqlite3_finalize(*stmt);
    *stmt = NULL;
}

static bool wallet_stmt_prep(sqlite3 *db, sqlite3_stmt **stmt,
                             const char *sql, const char *label)
{
    int rc = sqlite3_prepare_v2(db, sql, -1, stmt, NULL);
    if (rc == SQLITE_OK && *stmt)
        return true;
    sqlite3_finalize(*stmt);
    *stmt = NULL;
    LOG_FAIL("db", "db: prepare %s: %s", label, sqlite3_errmsg(db));
}

bool node_db_prepare_wallet_statements(struct node_db *ndb)
{
    sqlite3 *db;
    if (!ndb)
        LOG_FAIL("db", "wallet statements need a node database");
    db = node_db_wallet_sqlite(ndb);
    if (!db)
        LOG_FAIL("db", "wallet statements need a sqlite handle");
    wallet_stmt_drop(&ndb->stmt_wallet_utxo_insert);
    wallet_stmt_drop(&ndb->stmt_wallet_utxo_spend);
    wallet_stmt_drop(&ndb->stmt_wallet_balance);
    if (!wallet_stmt_prep(db, &ndb->stmt_wallet_utxo_insert,
                          node_db_wallet_utxo_insert_sql,
                          "stmt_wallet_utxo_insert"))
        return false;
    if (!wallet_stmt_prep(db, &ndb->stmt_wallet_utxo_spend,
                          node_db_wallet_utxo_spend_sql,
                          "stmt_wallet_utxo_spend"))
        return false;
    if (!wallet_stmt_prep(db, &ndb->stmt_wallet_balance,
                          node_db_wallet_balance_sql, "stmt_wallet_balance"))
        return false;
    return true;
}

bool node_db_bind_wallet_db(struct node_db *ndb, sqlite3 *wallet_db)
{
    sqlite3 *prev;
    if (!ndb || !ndb->open)
        LOG_FAIL("db", "wallet bind refused: node database is not open");
    prev = ndb->wallet_db;
    ndb->wallet_db = wallet_db;
    if (node_db_prepare_wallet_statements(ndb))
        return true;
    ndb->wallet_db = prev;
    if (!node_db_prepare_wallet_statements(ndb))
        LOG_WARN("db", "wallet bind could not restore cached statements");
    return false;
}

bool node_db_wallet_exec(struct node_db *ndb, const char *sql)
{
    int rc;
    if (!ndb || !ndb->open)
        return false;
    if (!ndb->wallet_db)
        return node_db_exec(ndb, sql);
    rc = ar_exec_write_sql(ndb->wallet_db, sql);
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "wallet exec failed: %s", sqlite3_errmsg(ndb->wallet_db));
        return false;
    }
    return true;
}

bool node_db_wallet_begin(struct node_db *ndb)
{
    int rc;
    if (!ndb || !ndb->wallet_db)
        return node_db_begin(ndb);
    if (!ndb->open)
        LOG_FAIL("db", "wallet begin refused: node database is not open");
    rc = sqlite3_exec(ndb->wallet_db, "BEGIN TRANSACTION", NULL, NULL, NULL);
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "wallet begin failed: %s", sqlite3_errmsg(ndb->wallet_db));
        return false;
    }
    ar_after_commit_note_begin();
    return true;
}

bool node_db_wallet_commit(struct node_db *ndb)
{
    int rc;
    if (!ndb || !ndb->wallet_db)
        return node_db_commit(ndb);
    if (!ndb->open)
        LOG_FAIL("db", "wallet commit refused: node database is not open");
    rc = sqlite3_exec(ndb->wallet_db, "COMMIT", NULL, NULL, NULL);
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "wallet commit failed: %s", sqlite3_errmsg(ndb->wallet_db));
        ar_after_commit_note_commit(false);
        return false;
    }
    ar_after_commit_note_commit(true);
    return true;
}

bool node_db_wallet_rollback(struct node_db *ndb)
{
    int rc;
    if (!ndb || !ndb->wallet_db)
        return node_db_rollback(ndb);
    if (!ndb->open)
        LOG_FAIL("db", "wallet rollback refused: node database is not open");
    rc = sqlite3_exec(ndb->wallet_db, "ROLLBACK", NULL, NULL, NULL);
    ar_after_commit_note_rollback();
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "wallet rollback failed: %s",
                 sqlite3_errmsg(ndb->wallet_db));
        return false;
    }
    return true;
}

#ifdef ZCL_TESTING
uint64_t node_db_test_commit_recovery_walks(void)
{
    return atomic_load(&g_commit_recovery_walks);
}
#endif

void node_db_set_sync_batch_size(struct node_db *ndb, int batch_size)
{
    if (!ndb) return;
    ndb->sync_batch_size = batch_size > 0 ? batch_size : 1;
    node_db_note_activity(ndb, "set_sync_batch_size", SQLITE_OK);
}

bool node_db_sync_flush(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return false;
    if (ndb->sync_in_batch) {
        bool ok = node_db_commit(ndb);
        if (ok || sqlite3_get_autocommit(ndb->db)) {
            ndb->sync_in_batch = false;
            ndb->sync_pending_blocks = 0;
        }
        return ok;
    }
    return true;
}

void node_db_get_status(struct node_db *ndb, struct node_db_status *out)
{
    struct node_db_status empty = {0};
    if (!out) return;
    *out = empty;
    if (!ndb) return;

    if (ndb->state_mutex_init) zcl_mutex_lock(&ndb->state_mutex);
    out->open = ndb->open;
    out->tx_open = ndb->tx_open;
    out->turbo_mode = ndb->turbo_mode;
    out->sync_batch_size = ndb->sync_batch_size;
    out->sync_pending_blocks = ndb->sync_pending_blocks;
    out->last_activity_time = ndb->last_activity_time;
    out->last_sqlite_rc = ndb->last_sqlite_rc;
    snprintf(out->last_op, sizeof(out->last_op), "%s", ndb->last_op);
    if (ndb->state_mutex_init) zcl_mutex_unlock(&ndb->state_mutex);
}
