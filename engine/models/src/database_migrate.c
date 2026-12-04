/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * node.db key-value state store + schema migration runner.
 *
 * The migration runner is the primary consumer of the node_state KV store: it
 * persists schema_version after each versioned block, so these connection-handle
 * concerns ship together.
 *
 * ar-validate-skip:connection-handle-not-a-row
 *   These functions operate on the struct node_db connection handle and
 *   the node_state KV store / schema_migrations bookkeeping — none of
 *   which are row records. Row-level validation lives on the models that
 *   use this handle (same rationale as database.c). */

#include "util/log_macros.h"
#include "models/database.h"
#include "models/database_internal.h"
#include "models/query_builder.h"
#include "platform/time_compat.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Health evidence retries this fallback. A single attempt must not spend
 * 30 seconds behind a historical writer before the caller can defer. */
#define NODE_DB_DETACHED_BUSY_TIMEOUT_MS 100

/* A detached writer that lost the lock is still waiting between its caller's
 * retries; remember it this long so a long-running writer can hand the lock
 * over. */
#define NODE_DB_DETACHED_WAIT_MEMORY_MS 1000

static _Atomic int g_detached_in_flight = 0;
static _Atomic int64_t g_detached_busy_ms = -1;

bool node_db_detached_writer_waiting(void)
{
    if (atomic_load(&g_detached_in_flight) > 0)
        return true;
    int64_t at = atomic_load(&g_detached_busy_ms);
    return at >= 0 && platform_time_monotonic_ms() - at <
                          NODE_DB_DETACHED_WAIT_MEMORY_MS;
}

#ifdef ZCL_TESTING
void node_db_detached_writer_test_force_waiting(bool on)
{
    atomic_fetch_add(&g_detached_in_flight, on ? 1 : -1);
}

void node_db_detached_writer_test_reset(void)
{
    atomic_store(&g_detached_in_flight, 0);
    atomic_store(&g_detached_busy_ms, -1);
}
#endif

/* The Campaign-C3 newer-schema refusal banner, shared by the open-time
 * preflight in database.c (which fires before anything writes to the
 * datadir) and the migration-runner recheck in node_db_migrate() below.
 * Fires only when the database's own schema_compat_floor is ALSO above
 * NODE_DB_MAX_SCHEMA — a floor at or below it opens READ-COMPATIBLE instead
 * (see node_db_log_read_compatible_open). */
void node_db_log_newer_schema_refusal(int current_ver, int floor)
{
    LOG_WARN("model",
        "\nFATAL: node.db schema_version=%d but this binary only knows up to %d,\n"
        "       and the database's own compat floor is v%d — still newer than\n"
        "       this binary. Refusing to open: writes through this layer would\n"
        "       silently corrupt data this binary cannot fully understand.\n"
        "       Either run a binary that supports schema v%d+ (the floor),\n"
        "       or restore node.db from a backup taken before the upgrade.\n",
        current_ver, NODE_DB_MAX_SCHEMA, floor, floor);
    fflush(stderr);
}

/* The read-compatible open banner: schema_version is above what this binary
 * knows, but the database's own compat floor says an older binary at this
 * exact level is still safe to run against it — every migration block below
 * is skipped (no schema write is attempted) and this binary otherwise opens
 * and runs normally. This is the rollback path Campaign C3 did not have: an
 * operator can downgrade the binary back to schema v<floor>+ and it just
 * works, read/write, without ever touching the schema this binary does not
 * understand. */
void node_db_log_read_compatible_open(int current_ver, int floor)
{
    LOG_WARN("model",
        "db: node.db schema_version=%d is newer than this binary's latest "
        "known schema %d (this binary is OLDER than the database that last "
        "migrated it). Opening READ-COMPATIBLE: the database's own compat "
        "floor is v%d, at or below what this binary understands, so no "
        "schema change will be attempted. This is expected during a rolling "
        "downgrade; upgrade this binary to schema v%d+ when convenient.",
        current_ver, NODE_DB_MAX_SCHEMA, floor, current_ver);
}

void node_db_log_unknown_schema_refusal(const char *detail)
{
    LOG_WARN("model",
        "\nFATAL: SCHEMA_VERSION_UNKNOWN for node.db (%s).\n"
        "       Refusing before any write-capable open because this existing\n"
        "       database cannot be proved fresh or supported. Restore a known\n"
        "       database family or use a binary that understands its schema.\n",
        detail ? detail : "no detail");
    fflush(stderr);
}

bool node_db_state_set(struct node_db *ndb, const char *key,
                       const void *value, size_t len)
{
    if (!ndb->open) return false;

    /* Per-call prepare, NOT the cached ndb->stmt_state_set: SQLite
     * statements are not thread-safe, and state_set is called from the
     * chain_advance worker, the cec persistence service, and boot-state
     * writers concurrently — the same shared-statement race described
     * in state_get applies to writes. The cached stmt_state_set field
     * is intentionally unused. */
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(ndb->db,
            "INSERT OR REPLACE INTO node_state(key,value) VALUES(?,?)",
            -1, &s, NULL) != SQLITE_OK || !s) {
        LOG_WARN("node_db", "state_set prepare failed key=%s: %s",
                 key ? key : "(null)", sqlite3_errmsg(ndb->db));
        return false;
    }
    sqlite3_bind_text(s, 1, key, -1, SQLITE_STATIC);
    sqlite3_bind_blob(s, 2, value, (int)len, SQLITE_STATIC);
    int rc = sqlite3_step(s);  // raw-sql-ok:kv-state-primitive
    sqlite3_finalize(s);
    node_db_note_activity(ndb, "state_set", rc);
    if (rc != SQLITE_DONE)
        LOG_WARN("node_db", "state_set step failed key=%s rc=%d: %s",
                 key ? key : "(null)", rc, sqlite3_errmsg(ndb->db));
    return rc == SQLITE_DONE;
}

/* node_db_state_set_detached's guard conditions and its
 * prepare/bind/step/finalize write sequence, factored out so that
 * function's own cyclomatic complexity stays a flat series of checks on
 * helper results. The LOG_WARN lines stay in node_db_state_set_detached
 * itself (LOG_* prints the enclosing function's name), so the helpers
 * return the guard bool or the sqlite result code and the caller logs. */
static bool node_db_state_set_detached_args_invalid(struct node_db *ndb,
                                                    const char *key,
                                                    const void *value)
{
    return !ndb || !ndb->open || !key || !value;
}

static bool node_db_state_set_detached_path_rejected(struct node_db *ndb)
{
    return !ndb->path[0] || strcmp(ndb->path, ":memory:") == 0;
}

static int node_db_state_set_detached_write(sqlite3 *db, const char *key,
                                            const void *value, size_t len)
{
    sqlite3_stmt *s = NULL;
    int rc = sqlite3_prepare_v2(db,
            "INSERT OR REPLACE INTO node_state(key,value) VALUES(?,?)",
            -1, &s, NULL);
    if (rc == SQLITE_OK && s) {
        sqlite3_bind_text(s, 1, key, -1, SQLITE_STATIC);
        sqlite3_bind_blob(s, 2, value, (int)len, SQLITE_STATIC);
        rc = sqlite3_step(s);  // raw-sql-ok:kv-state-detached-fallback
    }
    if (s)
        sqlite3_finalize(s);
    return rc;
}

static void detached_open_failed(struct node_db *ndb, const char *key,
                                 sqlite3 *db, int rc)
{
    LOG_WARN("node_db",
             "detached state_set open failed key=%s path=%s rc=%d: %s",
             key, ndb->path, rc, db ? sqlite3_errmsg(db) : "no handle");
    if (db)
        sqlite3_close(db);
    node_db_note_activity(ndb, "state_set_detached_open", rc);
}

bool node_db_state_set_detached(struct node_db *ndb, const char *key,
                                const void *value, size_t len)
{
    if (node_db_state_set_detached_args_invalid(ndb, key, value)) {
        LOG_WARN("node_db",
                 "detached state_set skipped invalid args ndb=%d open=%d "
                 "key=%d value=%d",
                 ndb != NULL, ndb && ndb->open, key != NULL, value != NULL);
        if (ndb)
            node_db_note_activity(ndb, "state_set_detached_invalid",
                                  SQLITE_MISUSE);
        return false;
    }
    if (node_db_state_set_detached_path_rejected(ndb)) {
        LOG_WARN("node_db",
                 "detached state_set skipped unsupported path key=%s path=%s",
                 key, ndb->path[0] ? ndb->path : "(empty)");
        node_db_note_activity(ndb, "state_set_detached_path", SQLITE_MISUSE);
        return false;
    }

    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(ndb->path, &db,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
                             NULL);
    if (rc != SQLITE_OK || !db) {
        detached_open_failed(ndb, key, db, rc);
        return false;
    }
    (void)sqlite3_exec(db, qb_schema_sql(QB_S_auxiliary_memory_caps), NULL, NULL, NULL);
    sqlite3_busy_timeout(db, NODE_DB_DETACHED_BUSY_TIMEOUT_MS);

    atomic_fetch_add(&g_detached_in_flight, 1);
    rc = node_db_state_set_detached_write(db, key, value, len);
    if ((rc & 0xff) == SQLITE_BUSY)
        atomic_store(&g_detached_busy_ms, platform_time_monotonic_ms());
    atomic_fetch_sub(&g_detached_in_flight, 1);
    if (rc == SQLITE_DONE)
        atomic_store(&g_detached_busy_ms, -1);
    if (rc != SQLITE_DONE) {
        LOG_WARN("node_db",
                 "detached state_set failed key=%s path=%s rc=%d: %s",
                 key, ndb->path, rc, sqlite3_errmsg(db));
    }
    sqlite3_close(db);
    node_db_note_activity(ndb, "state_set_detached", rc);
    return rc == SQLITE_DONE;
}

/* Copy the stepped row's value, truncated to max_len, into value. An empty or
 * NULL value counts as absent. */
static bool state_read_copy_row(sqlite3_stmt *s, void *value, size_t max_len,
                                size_t *out_len)
{
    const void *blob = sqlite3_column_blob(s, 0);
    int blob_len = sqlite3_column_bytes(s, 0);
    if (!blob || blob_len <= 0)
        return false;  // raw-return-ok:empty-value-is-absent
    size_t copy = (size_t)blob_len < max_len ? (size_t)blob_len : max_len;
    if (value && copy > 0)
        memcpy(value, blob, copy);
    if (out_len)
        *out_len = copy;
    return true;
}

static bool state_key_read(struct node_db *ndb, const char *key, void *value,
                           size_t max_len, size_t *out_len, bool *present, bool row_only)
{
    if (present)
        *present = false;
    if (out_len)
        *out_len = 0;
    if (!ndb || !ndb->open || !key || !present)
        return false;  // raw-return-ok:caller-logs-unreadable-state

    /* Prepare a fresh statement per call rather than reusing the
     * cached ndb->stmt_state_get. SQLite statements are not
     * thread-safe — concurrent calls from chain_advance's worker
     * thread + the wallet/Sapling witness thread + the boot-state
     * logger thread race on the shared statement object, corrupting
     * internal buffers and triggering SIGABRT (FATAL SIGNAL 6 in libc
     * memcpy → stack-canary check).
     *
     * Per-call prepare adds a sub-millisecond cost per lookup; that's
     * fine because state_get is not a hot path (called once per
     * background task, not per block). The cached stmt_state_get
     * field is intentionally unused. */
    sqlite3_stmt *s = NULL;
    int rc = sqlite3_prepare_v2(ndb->db,
            "SELECT value FROM node_state WHERE key=?", -1, &s, NULL);
    if (rc != SQLITE_OK || !s) {
        node_db_note_activity(ndb, "state_get",
                              rc == SQLITE_OK ? SQLITE_ERROR : rc);
        return false;  // raw-return-ok:caller-logs-unreadable-state
    }
    rc = sqlite3_bind_text(s, 1, key, -1, SQLITE_STATIC);
    if (rc == SQLITE_OK)
        rc = sqlite3_step(s);  // raw-sql-ok:kv-state-primitive
    if (rc == SQLITE_ROW)
        *present = row_only || state_read_copy_row(s, value, max_len, out_len);
    sqlite3_finalize(s);
    node_db_note_activity(ndb, "state_get", rc);
    return rc == SQLITE_ROW || rc == SQLITE_DONE;
}

bool node_db_state_read(struct node_db *ndb, const char *key, void *value,
                        size_t max_len, size_t *out_len, bool *present)
{
    return state_key_read(ndb, key, value, max_len, out_len, present, false);
}

bool node_db_state_contains(struct node_db *ndb, const char *key, bool *present)
{
    return state_key_read(ndb, key, NULL, 0, NULL, present, true);
}

bool node_db_state_get(struct node_db *ndb, const char *key,
                       void *value, size_t max_len, size_t *out_len)
{
    bool present = false;
    return node_db_state_read(ndb, key, value, max_len, out_len, &present) &&
           present;
}

bool node_db_state_set_int(struct node_db *ndb,
                           const char *key, int64_t val)
{
    return node_db_state_set(ndb, key, &val, sizeof(val));
}

bool node_db_state_get_int(struct node_db *ndb,
                           const char *key, int64_t *val)
{
    size_t len = 0;
    if (!node_db_state_get(ndb, key, val, sizeof(*val), &len))
        return false;  // raw-return-ok:missing-key-is-a-valid-default (caller treats absence as unset)
    return len == sizeof(*val);
}

bool node_db_state_delete(struct node_db *ndb, const char *key)
{
    if (!ndb || !ndb->open || !key)
        return false;

    /* Per-call prepare, NOT a cached statement: same non-thread-safe-stmt
     * rationale as node_db_state_set (writers run from several threads). */
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(ndb->db,
            "DELETE FROM node_state WHERE key=?",
            -1, &s, NULL) != SQLITE_OK || !s) {
        LOG_WARN("node_db", "state_delete prepare failed key=%s: %s",
                 key, sqlite3_errmsg(ndb->db));
        return false;
    }
    sqlite3_bind_text(s, 1, key, -1, SQLITE_STATIC);
    int rc = sqlite3_step(s);  // raw-sql-ok:kv-state-primitive
    sqlite3_finalize(s);
    node_db_note_activity(ndb, "state_delete", rc);
    if (rc != SQLITE_DONE)
        LOG_WARN("node_db", "state_delete step failed key=%s rc=%d: %s",
                 key, rc, sqlite3_errmsg(ndb->db));
    return rc == SQLITE_DONE;
}

int node_db_schema_version(struct node_db *ndb)
{
    int32_t ver = 0;
    size_t len = 0;
    if (!node_db_state_get(ndb, "schema_version",
                           &ver, sizeof(ver), &len))
        return 0;  // raw-return-ok:missing-key-means-unmigrated-db (fresh datadir)
    return ver;
}

int node_db_schema_compat_floor(struct node_db *ndb)
{
    int32_t floor = 0;
    size_t len = 0;
    if (!node_db_state_get(ndb, "schema_compat_floor",
                           &floor, sizeof(floor), &len) ||
        len != sizeof(floor)) {
        /* No floor recorded — a pre-unit database, or a fresh one mid-boot
         * before its first migration block has stamped one. Never guess a
         * lower floor than what this database is already known to be at. */
        return node_db_schema_version(ndb);
        // raw-return-ok:missing-key-means-floor-equals-own-version
    }
    return floor;
}

/* Schema-downgrade / compat-floor recheck that node_db_migrate() runs
 * before applying any migration block, kept in its own function so that
 * caller's own cyclomatic complexity stays at a single branch on the
 * result. Mirrors (and is independently re-derived from the same
 * node_state keys as) the open-time preflight in database.c, which
 * already decided whether to let this open proceed at all — a runtime
 * reopen does not go through that preflight a second time, so this recheck
 * is the only gate it sees.
 *
 * If schema_version exceeds what this binary knows about AND the
 * database's own schema_compat_floor is also above it, refuse: the newer
 * binary applied at least one BREAKING change (a rename, drop, or a change
 * to what an existing column/row means) that this binary cannot safely
 * read or write through. If the floor is at or below what this binary
 * knows, every change beyond it was ADDITIVE (new tables/columns/indexes
 * this binary simply does not touch) — open and run normally, but skip
 * every migration block: this binary must never attempt a schema write for
 * a version it does not understand.
 *
 * Returns the exact value node_db_migrate() itself should return: -2
 * (refuse, already logged), 0 (read-compatible open, already logged), or
 * DB_MIGRATE_PRECHECK_PROCEED (current_ver is within this binary's known
 * range — the caller's single `if` below lets it fall through to run the
 * migration blocks as normal). DB_MIGRATE_PRECHECK_PROCEED is a sentinel
 * distinct from every value node_db_migrate() ever legitimately returns
 * from THIS check (which is only -2 or 0), so the caller can tell "run the
 * migrations" apart from "already decided, pass this straight through"
 * with the one comparison instead of a comparison per verdict. */
#define DB_MIGRATE_PRECHECK_PROCEED 1

static int db_migrate_precheck_newer_schema(struct node_db *ndb,
                                            int current_ver)
{
    if (current_ver <= NODE_DB_MAX_SCHEMA)
        return DB_MIGRATE_PRECHECK_PROCEED;

    int floor = node_db_schema_compat_floor(ndb);
    if (floor > NODE_DB_MAX_SCHEMA) {
        node_db_log_newer_schema_refusal(current_ver, floor);
        return -2;
    }
    if (!ndb->suppress_migrate_banner)
        node_db_log_read_compatible_open(current_ver, floor);
    return 0;
}

static bool db_migrate_finish_step(struct node_db *ndb, int32_t version, int32_t floor, bool applied)
{
    if (applied && node_db_state_set(ndb, "schema_version", &version, sizeof(version)) &&
        node_db_state_set(ndb, "schema_compat_floor", &floor, sizeof(floor)) &&
        node_db_commit(ndb)) return true;
    if (!node_db_rollback(ndb))
        LOG_ERROR("db", "migrate: rollback failed for schema version %d", (int)version);
    LOG_ERROR("db", "migrate: failed to apply schema version %d with compatibility floor %d", (int)version, (int)floor);
    return false;
}

bool db_migrate_persist_version_floor(struct node_db *ndb, int32_t version, int32_t floor)
{
    if (!node_db_begin(ndb)) {
        LOG_ERROR("db", "Could not start saving database upgrade version %d. Check the database error above before trying again.", (int)version);
        return false;
    }
    return db_migrate_finish_step(ndb, version, floor, true);
}

static int node_db_migrate_feature_error(int feature_applied)
{
    return feature_applied == DB_MIGRATE_BACKUP_FAILED_PROPAGATE
        ? NODE_DB_MIGRATE_ERR_BACKUP_FAILED : -1;
}

/* How one row of k_db_migrate_core_ddl is applied: a plain node_db_exec, a
 * db_exec_tolerant (a re-appliable ALTER that may hit a known-benign error
 * substring), or a db_exec_checked (any other error is logged). */
enum db_migrate_core_ddl_kind {
    DB_MIGRATE_CORE_DDL_EXEC,
    DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
    DB_MIGRATE_CORE_DDL_EXEC_CHECKED
};

struct db_migrate_core_ddl {
    int version;
    enum db_migrate_core_ddl_kind kind;
    const char *sql;
    const char *label;      /* TOLERANT/CHECKED rows: the db_exec_* label */
    const char *tolerated;  /* TOLERANT rows: the tolerated error substring */
};

/* The v2..v13 core migration blocks as data: one row per statement, in the
 * exact order the blocks applied them, stamped with the version whose block
 * ran them. node_db_migrate's versioned-block loop applies the rows of each
 * version below current_ver, then stamps schema_version/schema_compat_floor
 * exactly where the block's own tail did. */
static const struct db_migrate_core_ddl k_db_migrate_core_ddl[] = {
    {2, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('002')",
     NULL, NULL},

    /* Add Sapling commitment tree tracking columns */
    {3, DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
     "ALTER TABLE blocks ADD COLUMN sapling_tree_data BLOB",
     "v3: blocks.sapling_tree_data", "duplicate column name: sapling_tree_data"},
    {3, DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
     "ALTER TABLE wallet_sapling_notes ADD COLUMN witness_data BLOB",
     "v3: wallet_sapling_notes.witness_data", "duplicate column name: witness_data"},
    {3, DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
     "ALTER TABLE wallet_sapling_notes ADD COLUMN witness_height INTEGER DEFAULT 0",
     "v3: wallet_sapling_notes.witness_height", "duplicate column name: witness_height"},
    {3, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('003')",
     NULL, NULL},

    /* Block index cache — enables instant warm restart by skipping
     * the 11s LevelDB block index load. Verified cryptographically
     * via tip hash match with coins DB. */
    {4, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS block_index_cache ("
     "hash BLOB NOT NULL PRIMARY KEY,"
     "prev_hash BLOB NOT NULL,"
     "height INTEGER NOT NULL,"
     "n_bits INTEGER NOT NULL,"
     "n_time INTEGER NOT NULL,"
     "n_version INTEGER NOT NULL DEFAULT 4,"
     "n_status INTEGER NOT NULL DEFAULT 0,"
     "n_file INTEGER NOT NULL DEFAULT 0,"
     "n_data_pos INTEGER NOT NULL DEFAULT 0,"
     "n_undo_pos INTEGER NOT NULL DEFAULT 0,"
     "n_tx INTEGER NOT NULL DEFAULT 0,"
     "chain_work BLOB,"
     "merkle_root BLOB,"
     "final_sapling_root BLOB,"
     "nonce BLOB,"
     "solution BLOB,"
     "n_solution_size INTEGER NOT NULL DEFAULT 0,"
     "n_cached_branch_id INTEGER NOT NULL DEFAULT 0"
     ")",
     NULL, NULL},
    {4, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_bic_height"
     " ON block_index_cache(height)",
     NULL, NULL},
    {4, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('004')",
     NULL, NULL},

    /* v5: Explorer + REST API tables and indexes.
     * Optimized for high-performance read queries. */

    /* Addresses table — aggregated balance cache per address.
     * Rebuilt from UTXO set on demand. */
    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS addresses ("
     "address_hash BLOB PRIMARY KEY,"
     "script_type INTEGER NOT NULL DEFAULT 0,"
     "balance INTEGER NOT NULL DEFAULT 0,"
     "utxo_count INTEGER NOT NULL DEFAULT 0,"
     "first_seen_height INTEGER NOT NULL DEFAULT 0,"
     "last_seen_height INTEGER NOT NULL DEFAULT 0)",
     NULL, NULL},

    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_addr_balance"
     " ON addresses(balance DESC)",
     NULL, NULL},

    /* Chain stats — pre-computed per-block aggregate stats.
     * Used for charts (difficulty, hashrate, supply). */
    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS chain_stats ("
     "height INTEGER PRIMARY KEY,"
     "time INTEGER NOT NULL,"
     "difficulty REAL NOT NULL DEFAULT 0,"
     "tx_count INTEGER NOT NULL DEFAULT 0,"
     "utxo_count INTEGER NOT NULL DEFAULT 0,"
     "total_supply INTEGER NOT NULL DEFAULT 0,"
     "shielded_supply INTEGER NOT NULL DEFAULT 0,"
     "block_size INTEGER NOT NULL DEFAULT 0)",
     NULL, NULL},

    /* ZSLP token registry — discovered from OP_RETURN GENESIS txs */
    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS zslp_tokens ("
     "token_id BLOB PRIMARY KEY,"
     "ticker TEXT NOT NULL DEFAULT '',"
     "name TEXT NOT NULL DEFAULT '',"
     "decimals INTEGER NOT NULL DEFAULT 0,"
     "document_url TEXT DEFAULT '',"
     "genesis_height INTEGER NOT NULL DEFAULT 0,"
     "total_minted INTEGER NOT NULL DEFAULT 0,"
     "total_burned INTEGER NOT NULL DEFAULT 0)",
     NULL, NULL},

    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_zslp_ticker"
     " ON zslp_tokens(ticker)",
     NULL, NULL},

    /* Additional covering index for block queries without status filter */
    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_blocks_height_all"
     " ON blocks(height)",
     NULL, NULL},

    /* Index for timestamp lookups (HODL wave chart) */
    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_blocks_time"
     " ON blocks(time)",
     NULL, NULL},

    /* Composite covering index for UTXO age distribution (HODL waves) */
    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_utxo_height_value"
     " ON utxos(height, value)",
     NULL, NULL},

    {5, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('005')",
     NULL, NULL},

    /* v6: Add address column to wallet_sapling_notes for per-order
     * payment matching.  Tolerate "duplicate column name" on
     * re-apply; any other error refuses this migration step. */
    {6, DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
     "ALTER TABLE wallet_sapling_notes ADD COLUMN address TEXT",
     "v6: add wallet_sapling_notes.address",
     "duplicate column name"},
    {6, DB_MIGRATE_CORE_DDL_EXEC_CHECKED,
     "CREATE INDEX IF NOT EXISTS idx_snote_address"
     " ON wallet_sapling_notes(address) WHERE spent_txid IS NULL",
     "v6: idx_snote_address", NULL},
    {6, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('006')",
     NULL, NULL},

    /* v7: ZSLP token transfer tracking + OP_RETURN index */
    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS zslp_transfers ("
     "txid BLOB NOT NULL,"
     "block_height INTEGER NOT NULL,"
     "token_id BLOB NOT NULL,"
     "tx_type INTEGER NOT NULL," /* 1=GENESIS, 2=MINT, 3=SEND */
     "from_addr BLOB,"
     "to_addr BLOB,"
     "amount INTEGER NOT NULL DEFAULT 0,"
     "vout INTEGER NOT NULL DEFAULT 0,"
     "PRIMARY KEY (txid, vout))",
     NULL, NULL},

    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_zslp_xfer_token"
     " ON zslp_transfers(token_id)",
     NULL, NULL},

    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_zslp_xfer_height"
     " ON zslp_transfers(block_height DESC)",
     NULL, NULL},

    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_zslp_xfer_addr"
     " ON zslp_transfers(to_addr) WHERE to_addr IS NOT NULL",
     NULL, NULL},

    /* OP_RETURN index — stores all OP_RETURN output data for scanning */
    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS op_returns ("
     "txid BLOB PRIMARY KEY,"
     "block_height INTEGER NOT NULL,"
     "script BLOB NOT NULL,"
     "is_slp INTEGER NOT NULL DEFAULT 0)",
     NULL, NULL},

    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_opret_height"
     " ON op_returns(block_height)",
     NULL, NULL},

    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_opret_slp"
     " ON op_returns(is_slp) WHERE is_slp = 1",
     NULL, NULL},

    {7, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('007')",
     NULL, NULL},

    /* v8: Partial indexes on shielded value columns for fast stats queries.
     * Only index non-zero rows — most blocks have zero shielded activity. */
    {8, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_blocks_sprout_value "
     "ON blocks(sprout_value) WHERE sprout_value != 0",
     NULL, NULL},

    {8, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_blocks_sapling_value "
     "ON blocks(sapling_value) WHERE sapling_value != 0",
     NULL, NULL},

    /* Covering index for time-range queries on shielded blocks */
    {8, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_blocks_time_sprout "
     "ON blocks(time, sprout_value) WHERE sprout_value != 0",
     NULL, NULL},

    {8, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_blocks_time_sapling "
     "ON blocks(time, sapling_value) WHERE sapling_value != 0",
     NULL, NULL},

    /* Index for num_tx queries (block records) */
    {8, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_blocks_num_tx "
     "ON blocks(num_tx DESC)",
     NULL, NULL},

    {8, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('008')",
     NULL, NULL},

    /* v9: Full chain indexing — permanent tx inputs/outputs,
     * Sapling spends/outputs, Sprout JoinSplits, SHA3 integrity. */

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS tx_outputs ("
     "txid BLOB NOT NULL, vout INTEGER NOT NULL,"
     "value INTEGER NOT NULL, script_type INTEGER NOT NULL DEFAULT 0,"
     "address_hash BLOB, block_height INTEGER NOT NULL,"
     "PRIMARY KEY (txid, vout))",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_txo_addr"
     " ON tx_outputs(address_hash) WHERE address_hash IS NOT NULL",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_txo_height"
     " ON tx_outputs(block_height)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS tx_inputs ("
     "txid BLOB NOT NULL, vin_index INTEGER NOT NULL,"
     "prev_txid BLOB NOT NULL, prev_vout INTEGER NOT NULL,"
     "block_height INTEGER NOT NULL,"
     "PRIMARY KEY (txid, vin_index))",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_txi_prev"
     " ON tx_inputs(prev_txid, prev_vout)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_txi_height"
     " ON tx_inputs(block_height)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS sapling_spends ("
     "txid BLOB NOT NULL, spend_index INTEGER NOT NULL,"
     "cv BLOB NOT NULL, anchor BLOB NOT NULL,"
     "nullifier BLOB NOT NULL, rk BLOB NOT NULL,"
     "block_height INTEGER NOT NULL,"
     "PRIMARY KEY (txid, spend_index))",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_ss_nf"
     " ON sapling_spends(nullifier)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_ss_height"
     " ON sapling_spends(block_height)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS sapling_outputs ("
     "txid BLOB NOT NULL, output_index INTEGER NOT NULL,"
     "cv BLOB NOT NULL, cm BLOB NOT NULL,"
     "ephemeral_key BLOB NOT NULL, block_height INTEGER NOT NULL,"
     "PRIMARY KEY (txid, output_index))",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_so_height"
     " ON sapling_outputs(block_height)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS joinsplits ("
     "txid BLOB NOT NULL, js_index INTEGER NOT NULL,"
     "vpub_old INTEGER NOT NULL, vpub_new INTEGER NOT NULL,"
     "anchor BLOB NOT NULL, block_height INTEGER NOT NULL,"
     "PRIMARY KEY (txid, js_index))",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_js_height"
     " ON joinsplits(block_height)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS sprout_nullifiers ("
     "nullifier BLOB PRIMARY KEY,"
     "txid BLOB NOT NULL, block_height INTEGER NOT NULL)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_spnf_height"
     " ON sprout_nullifiers(block_height)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS view_integrity ("
     "height INTEGER PRIMARY KEY,"
     "sha3_hash BLOB NOT NULL)",
     NULL, NULL},

    {9, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('009')",
     NULL, NULL},

    /* v10: Add n_chain_tx to block_index_cache for full restart from SQLite.
     * Needed so difficulty validation (17-ancestor walk) works without LevelDB. */
    {10, DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
     "ALTER TABLE block_index_cache ADD COLUMN n_chain_tx INTEGER NOT NULL DEFAULT 0",
     "v10: add block_index_cache.n_chain_tx",
     "duplicate column name"},
    {10, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('010')",
     NULL, NULL},

    /* v11: Peer bandwidth scores + ZCL23 flag for fast reconnection.
     * New nodes should reconnect to fast ZCL23 peers first, enabling
     * instant swarm sync on subsequent starts. */
    {11, DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
     "ALTER TABLE peers ADD COLUMN bandwidth_score INTEGER NOT NULL DEFAULT 0",
     "v11: add peers.bandwidth_score",
     "duplicate column name"},
    {11, DB_MIGRATE_CORE_DDL_EXEC_TOLERANT,
     "ALTER TABLE peers ADD COLUMN is_zcl23 INTEGER NOT NULL DEFAULT 0",
     "v11: add peers.is_zcl23",
     "duplicate column name"},
    /* Index: prioritize fast ZCL23 peers for reconnection */
    {11, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_peers_zcl23_score "
     "ON peers(is_zcl23 DESC, bandwidth_score DESC)",
     NULL, NULL},
    {11, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('011')",
     NULL, NULL},

    /* v12: ZSLP address balances as a first-class model-backed table. */
    {12, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS zslp_balances ("
     "token_id TEXT NOT NULL,"
     "address TEXT NOT NULL,"
     "balance INTEGER NOT NULL DEFAULT 0,"
     "PRIMARY KEY (token_id, address))",
     NULL, NULL},

    {12, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_zslp_balance_token "
     "ON zslp_balances(token_id)",
     NULL, NULL},

    {12, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_zslp_balance_address "
     "ON zslp_balances(address)",
     NULL, NULL},

    {12, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('012')",
     NULL, NULL},

    /* v13: App-facing lightweight models for wallet contacts and
     * onion announcement registry. */
    {13, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS contacts ("
     "address TEXT PRIMARY KEY,"
     "name TEXT NOT NULL,"
     "last_used INTEGER NOT NULL DEFAULT 0)",
     NULL, NULL},

    {13, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_contacts_last_used "
     "ON contacts(last_used DESC)",
     NULL, NULL},

    {13, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE TABLE IF NOT EXISTS onion_announcements ("
     "onion_address TEXT PRIMARY KEY,"
     "announced_at INTEGER NOT NULL,"
     "script_hex TEXT NOT NULL DEFAULT '')",
     NULL, NULL},

    {13, DB_MIGRATE_CORE_DDL_EXEC,
     "CREATE INDEX IF NOT EXISTS idx_onion_announced_at "
     "ON onion_announcements(announced_at DESC)",
     NULL, NULL},

    {13, DB_MIGRATE_CORE_DDL_EXEC,
     "INSERT OR IGNORE INTO schema_migrations(version) VALUES('013')",
     NULL, NULL},
};

/* Apply every k_db_migrate_core_ddl row of one version, in table order —
 * the statements the matching versioned block ran, nothing else. */
static bool db_migrate_apply_core_ddl(struct node_db *ndb, int version)
{
    for (size_t i = 0;
         i < sizeof k_db_migrate_core_ddl / sizeof k_db_migrate_core_ddl[0];
         i++) {
        const struct db_migrate_core_ddl *r = &k_db_migrate_core_ddl[i];
        if (r->version != version)
            continue;
        bool ok;
        if (r->kind == DB_MIGRATE_CORE_DDL_EXEC_TOLERANT)
            ok = db_exec_tolerant(ndb->db, r->sql, r->label, r->tolerated) == SQLITE_OK;
        else if (r->kind == DB_MIGRATE_CORE_DDL_EXEC_CHECKED)
            ok = db_exec_checked(ndb->db, r->sql, r->label) == SQLITE_OK;
        else
            ok = node_db_exec(ndb, r->sql);
        if (!ok) return false;
    }
    return true;
}

int node_db_migrate(struct node_db *ndb, const char *datadir)
{
    (void)datadir;
    if (!ndb->open) return -1;

    /* Checked FIRST, before the schema_migrations bootstrap below: a
     * read-compatible open must never attempt any schema write, not even
     * an idempotent one. See db_migrate_precheck_newer_schema() above. */
    int32_t current_ver = 0;
    bool version_present = false;
    if (!node_db_state_read(ndb, "schema_version", &current_ver,
                            sizeof(current_ver), NULL, &version_present)) {
        LOG_ERR("db", "migrate: schema version read failed; aborting before writes");
    }
    int precheck = db_migrate_precheck_newer_schema(ndb, current_ver);
    if (precheck != DB_MIGRATE_PRECHECK_PROCEED) return precheck;
    if (!sqlite3_get_autocommit(ndb->db))
        LOG_ERR("db", "migrate: caller transaction active before schema bootstrap");

    /* Ensure schema_migrations table exists.  If this fails,
     * node_db_schema_version() will return 0 and every migration will
     * re-apply next boot — silent data corruption risk.  Halt now. */
    if (!node_db_exec(ndb,
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "  version TEXT PRIMARY KEY,"
        "  applied_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))"
        ");"
        "INSERT OR IGNORE INTO schema_migrations(version) VALUES('001');")) {
        LOG_ERR("db", "migrate: schema_migrations bootstrap failed; "
                "aborting to avoid re-applying migrations on next boot");
    }

    int applied = 0;
    int floor = node_db_schema_compat_floor(ndb);
    /* Boot prints the version banner; a runtime reopen suppresses it so the
     * reopen cannot be mistaken for a boot in a filtered log. */
    if (!ndb->suppress_migrate_banner)
        fprintf(node_db_boot_progress_stderr() ? stderr : stdout,
                "db: current schema version %d\n", current_ver);

    /* Future migrations go here as versioned blocks.
     * Each block checks schema_migrations before running.
     *
     * Pattern:
     *   if (current_ver < N) {
     *       node_db_exec(ndb, "ALTER TABLE ... ; ...");
     *       node_db_exec(ndb,
     *           "INSERT OR IGNORE INTO schema_migrations(version) "
     *           "VALUES('00N')");
     *       current_ver = N;
     *       applied++;
     *   }
     * Don't forget to bump NODE_DB_MAX_SCHEMA in
     * engine/models/include/models/database.h when you add a new block.
     */

    /* The v2..v13 versioned blocks are the rows of k_db_migrate_core_ddl:
     * one guard per version applies that version's rows in table order,
     * then stamps schema_version/schema_compat_floor exactly where the
     * block's own tail did. */
    for (int ver = 2; ver <= 13; ver++) {
        if (current_ver < ver) {
            if (!node_db_begin(ndb))
                LOG_ERR("db", "migrate: cannot begin core schema v%d", ver);
            bool applied_ddl = db_migrate_apply_core_ddl(ndb, ver);
            if (!db_migrate_finish_step(ndb, ver, floor, applied_ddl))
                LOG_ERR("db", "migrate: v%d core step failed; version not advanced", ver);
            current_ver = ver;
            applied++;
        }
    }

    /* v14+ app-feature tables (store products/orders, ZCL Market file
     * offers, ZNAM names, ZMSG messages, ZSWP contracts, HODL history,
     * blob store) are applied by node_db_migrate_features() in
     * database_migrate_features.c — same versioned-block pattern, same
     * schema_migrations + schema_version stamping. */
    int feature_applied = node_db_migrate_features(ndb, &current_ver, &floor);
    if (feature_applied < 0)
        return node_db_migrate_feature_error(feature_applied);
    applied += feature_applied;

    if (applied > 0)
        fprintf(node_db_boot_progress_stderr() ? stderr : stdout,
                "db: applied %d migration(s), now at version %d\n",
               applied, node_db_schema_version(ndb));

    return applied;
}
