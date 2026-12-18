/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Standalone wallet.db model implementation. See wallet/wallet_sqlite_db.h
 * for the layer contract and the custody posture.
 *
 * The DDL below is a byte-faithful mirror of the wallet entries in
 * engine/models/src/database_schema.c SCHEMA[] plus the wallet
 * migration steps (v35 wallet_labels, v47 wallet_metadata_key and
 * vault_intents, v52 wallet_identity, v62 market_seller_key, v71
 * wallet_backup_receipts, v72 wallet_keypool). Drift between the two
 * is refused by tests/harness/src/test_wallet_db_separation.c, which
 * opens the standalone schema with the existing wallet_sqlite layer
 * and reads every seeded row back through it. */

#include "wallet/wallet_sqlite_db.h"

#include "platform/private_file.h"
#include "util/log_macros.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#else
#include <process.h>
#endif

/* == Wallet-room table catalog ==
 *
 * The backup authority set (WALLET_TABLES in contexts/wallet/services/
 * src/wallet_backup_run.c: wallet_keys, wallet_keypool,
 * wallet_key_encryption, wallet_sapling_keys, wallet_seed,
 * wallet_scripts, wallet_transactions, wallet_utxos,
 * wallet_sapling_notes, wallet_watch_only, wallet_metadata_key,
 * wallet_labels, vault_intents, market_seller_key) plus the wallet
 * tables only a standalone wallet file owns: the persistence canary,
 * the Sapling diversifier cursor, the once-only send guard, the stable
 * wallet identity and the backup receipt. The test asserts the backup
 * set is a subset of this list, so the two authorities cannot drift.
 *
 * Order: wallet_keys precedes wallet_keypool so a foreign-key-checked
 * copy inserts parents before children. */
static const char *const WALLET_DB_TABLES[] = {
    "wallet_keys",
    "wallet_keypool",
    "wallet_key_encryption",
    "wallet_sapling_keys",
    "wallet_sapling_diversifier",
    "wallet_seed",
    "wallet_scripts",
    "wallet_watch_only",
    "wallet_transactions",
    "wallet_utxos",
    "wallet_sapling_notes",
    "wallet_ironwood_keys",
    "wallet_ironwood_notes",
    "wallet_canary",
    "wallet_send_once",
    "wallet_labels",
    "wallet_metadata_key",
    "vault_intents",
    "market_seller_key",
    "wallet_identity",
    "wallet_backup_receipts",
};

#define WALLET_DB_TABLE_COUNT \
    (sizeof(WALLET_DB_TABLES) / sizeof(WALLET_DB_TABLES[0]))

const char *const *wallet_db_sqlite_tables(size_t *out_count)
{
    if (out_count)
        *out_count = WALLET_DB_TABLE_COUNT;
    return WALLET_DB_TABLES;
}

/* == Schema DDL == */

static const char *const WALLET_DB_SCHEMA[] = {
    "CREATE TABLE IF NOT EXISTS wallet_keys ("
    "pubkey_hash BLOB PRIMARY KEY,pubkey BLOB NOT NULL,"
    "privkey BLOB NOT NULL,compressed INTEGER NOT NULL DEFAULT 1,"
    "created_at INTEGER NOT NULL DEFAULT 0)",

    "CREATE TABLE IF NOT EXISTS wallet_keypool ("
    "pubkey_hash BLOB PRIMARY KEY CHECK(length(pubkey_hash)=20),"
    "generation INTEGER NOT NULL UNIQUE CHECK(generation>=0),"
    "FOREIGN KEY(pubkey_hash) REFERENCES wallet_keys(pubkey_hash) "
    "ON DELETE CASCADE)",

    "CREATE TABLE IF NOT EXISTS wallet_key_encryption ("
    "id INTEGER PRIMARY KEY CHECK (id=1),"
    "wrapped_dek BLOB NOT NULL)",

    "CREATE TABLE IF NOT EXISTS wallet_sapling_keys ("
    "ivk BLOB PRIMARY KEY,xsk BLOB NOT NULL,xfvk BLOB NOT NULL,"
    "diversifier BLOB NOT NULL,pk_d BLOB NOT NULL,"
    "child_index INTEGER NOT NULL,"
    "address TEXT NOT NULL DEFAULT '')",

    "CREATE INDEX IF NOT EXISTS idx_sapling_key_addr"
    " ON wallet_sapling_keys(address)",

    "CREATE TABLE IF NOT EXISTS wallet_sapling_diversifier ("
    "ivk BLOB PRIMARY KEY CHECK(length(ivk)=32),"
    "next_index INTEGER NOT NULL CHECK(next_index>=0))",

    "CREATE TABLE IF NOT EXISTS wallet_seed ("
    "id INTEGER PRIMARY KEY CHECK (id=1),"
    "seed BLOB NOT NULL,next_child INTEGER NOT NULL DEFAULT 0)",

    "CREATE TABLE IF NOT EXISTS wallet_scripts ("
    "script_hash BLOB PRIMARY KEY,redeem_script BLOB NOT NULL)",

    "CREATE TABLE IF NOT EXISTS wallet_watch_only ("
    "address_hash BLOB PRIMARY KEY,address TEXT NOT NULL,"
    "created_at INTEGER NOT NULL)",

    "CREATE TABLE IF NOT EXISTS wallet_transactions ("
    "txid BLOB PRIMARY KEY,raw_tx BLOB NOT NULL,"
    "block_hash BLOB,block_height INTEGER,"
    "time_received INTEGER NOT NULL,"
    "from_me INTEGER NOT NULL DEFAULT 0,fee INTEGER)",

    "CREATE INDEX IF NOT EXISTS idx_wtx_height"
    " ON wallet_transactions(block_height)",

    "CREATE INDEX IF NOT EXISTS idx_wtx_time"
    " ON wallet_transactions(time_received DESC)",

    "CREATE TABLE IF NOT EXISTS wallet_utxos ("
    "txid BLOB NOT NULL,vout INTEGER NOT NULL,"
    "value INTEGER NOT NULL CHECK(value >= 0 AND value <= 2100000000000000),"
    "address_hash BLOB NOT NULL,"
    "script BLOB NOT NULL,height INTEGER NOT NULL CHECK(height >= 0),"
    "spent_txid BLOB,spent_vin INTEGER,"
    "is_coinbase INTEGER NOT NULL DEFAULT 0,"
    "PRIMARY KEY (txid,vout))",

    "CREATE INDEX IF NOT EXISTS idx_wutxo_unspent"
    " ON wallet_utxos(address_hash) WHERE spent_txid IS NULL",

    "CREATE INDEX IF NOT EXISTS idx_wutxo_spent"
    " ON wallet_utxos(spent_txid) WHERE spent_txid IS NOT NULL",

    "CREATE TABLE IF NOT EXISTS wallet_sapling_notes ("
    "txid BLOB NOT NULL,output_index INTEGER NOT NULL,"
    "value INTEGER NOT NULL,rcm BLOB NOT NULL,memo BLOB,"
    "ivk BLOB NOT NULL,diversifier BLOB NOT NULL,"
    "pk_d BLOB NOT NULL,cm BLOB NOT NULL,"
    "nullifier BLOB NOT NULL UNIQUE,"
    "block_height INTEGER,spent_txid BLOB,"
    "address TEXT,"
    "source TEXT NOT NULL DEFAULT 'local',"
    "witness_data BLOB,"
    "witness_height INTEGER DEFAULT 0,"
    "PRIMARY KEY (txid,output_index))",

    "CREATE INDEX IF NOT EXISTS idx_snote_unspent"
    " ON wallet_sapling_notes(ivk) WHERE spent_txid IS NULL",

    "CREATE INDEX IF NOT EXISTS idx_snote_nullifier"
    " ON wallet_sapling_notes(nullifier)",

    "CREATE INDEX IF NOT EXISTS idx_snote_address"
    " ON wallet_sapling_notes(address) WHERE spent_txid IS NULL",

    "CREATE INDEX IF NOT EXISTS idx_snote_view_address"
    " ON wallet_sapling_notes(address) WHERE spent_txid IS NULL"
    " AND source='view'",

    "CREATE TABLE IF NOT EXISTS wallet_ironwood_keys ("
    "ivk BLOB PRIMARY KEY,"
    "sk BLOB NOT NULL,"
    "ak BLOB NOT NULL,"
    "nk BLOB NOT NULL,"
    "rivk BLOB NOT NULL,"
    "dk BLOB NOT NULL,"
    "ovk BLOB NOT NULL,"
    "child_index INTEGER NOT NULL DEFAULT 0,"
    "next_diversifier INTEGER NOT NULL DEFAULT 0,"
    "address TEXT NOT NULL DEFAULT '')",

    "CREATE TABLE IF NOT EXISTS wallet_ironwood_notes ("
    "txid BLOB NOT NULL,action_index INTEGER NOT NULL,"
    "value INTEGER NOT NULL,rho BLOB NOT NULL,"
    "rseed BLOB NOT NULL,memo BLOB,"
    "ivk BLOB NOT NULL,diversifier BLOB NOT NULL,"
    "pk_d BLOB NOT NULL,cmx BLOB NOT NULL,"
    "nullifier BLOB NOT NULL UNIQUE,"
    "block_height INTEGER,spent_txid BLOB,"
    "address TEXT,"
    "witness_data BLOB,"
    "witness_height INTEGER DEFAULT 0,"
    "PRIMARY KEY (txid,action_index))",

    "CREATE INDEX IF NOT EXISTS idx_inote_unspent"
    " ON wallet_ironwood_notes(ivk) WHERE spent_txid IS NULL",

    "CREATE INDEX IF NOT EXISTS idx_inote_nullifier"
    " ON wallet_ironwood_notes(nullifier)",

    "CREATE INDEX IF NOT EXISTS idx_inote_address"
    " ON wallet_ironwood_notes(address) WHERE spent_txid IS NULL",

    "CREATE TABLE IF NOT EXISTS wallet_canary ("
    "id INTEGER PRIMARY KEY CHECK (id=1),"
    "probe BLOB NOT NULL,"
    "ts INTEGER NOT NULL)",

    "CREATE TABLE IF NOT EXISTS wallet_send_once ("
    "key_hash BLOB PRIMARY KEY CHECK(length(key_hash)=32),"
    "digest BLOB NOT NULL CHECK(length(digest)=32),"
    "state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3),"
    "txid BLOB CHECK(txid IS NULL OR length(txid)=32),"
    "created_at INTEGER NOT NULL CHECK(created_at>0),"
    "updated_at INTEGER NOT NULL CHECK(updated_at>=created_at))",

    "CREATE INDEX IF NOT EXISTS idx_wallet_send_once_created"
    " ON wallet_send_once(created_at)",

    "CREATE TABLE IF NOT EXISTS wallet_labels ("
    "address TEXT PRIMARY KEY,"
    "label TEXT NOT NULL DEFAULT '',"
    "updated_at INTEGER NOT NULL DEFAULT 0)",

    "CREATE INDEX IF NOT EXISTS idx_wallet_labels_label "
    "ON wallet_labels(label)",

    "CREATE TABLE IF NOT EXISTS wallet_metadata_key ("
    "id INTEGER PRIMARY KEY CHECK(id=1),"
    "wrapped_dek BLOB NOT NULL)",

    "CREATE TABLE IF NOT EXISTS vault_intents ("
    "plan_id BLOB PRIMARY KEY CHECK(length(plan_id)=32),"
    "digest BLOB NOT NULL CHECK(length(digest)=32),"
    "state INTEGER NOT NULL DEFAULT 0,"
    "route INTEGER NOT NULL,"
    "created_at INTEGER NOT NULL,"
    "expires_at INTEGER NOT NULL,"
    "anchor_height INTEGER NOT NULL,"
    "anchor_hash BLOB NOT NULL CHECK(length(anchor_hash)=32),"
    "encrypted_payload BLOB NOT NULL,"
    "txid BLOB CHECK(txid IS NULL OR length(txid)=32),"
    "confirm_height INTEGER NOT NULL DEFAULT -1,"
    "confirm_hash BLOB CHECK(confirm_hash IS NULL OR length(confirm_hash)=32),"
    "error_code TEXT NOT NULL DEFAULT '',"
    "updated_at INTEGER NOT NULL,"
    "wallet_scope TEXT NOT NULL DEFAULT '' "
    "CHECK(wallet_scope IN ('','dev','prod','test')),"
    "wallet_instance_id TEXT NOT NULL DEFAULT '' "
    "CHECK(length(wallet_instance_id) IN (0,32)),"
    "wallet_genesis TEXT NOT NULL DEFAULT '' "
    "CHECK(length(wallet_genesis) IN (0,64)),"
    "snapshot_root BLOB "
    "CHECK(snapshot_root IS NULL OR length(snapshot_root)=32),"
    "recipient_value_zat INTEGER NOT NULL DEFAULT 0 "
    "CHECK(recipient_value_zat>=0),"
    "max_fee_zat INTEGER NOT NULL DEFAULT 0 CHECK(max_fee_zat>=0),"
    "reserved_zat INTEGER NOT NULL DEFAULT 0 CHECK(reserved_zat>=0),"
    "application_kind TEXT NOT NULL DEFAULT '' "
    "CHECK(length(application_kind)<=32),"
    "idempotency_key TEXT NOT NULL DEFAULT '' "
    "CHECK(length(idempotency_key)<=64),"
    "request_digest BLOB "
    "CHECK(request_digest IS NULL OR length(request_digest)=32),"
    "agent_session_id TEXT NOT NULL DEFAULT '' "
    "CHECK(length(agent_session_id) IN (0,32)),"
    "agent_debited_zat INTEGER NOT NULL DEFAULT 0 "
    "CHECK(agent_debited_zat>=0)) WITHOUT ROWID",

    "CREATE INDEX IF NOT EXISTS idx_vault_intents_state_time "
    "ON vault_intents(state,created_at DESC)",

    "CREATE INDEX IF NOT EXISTS idx_vault_intents_wallet_reserve "
    "ON vault_intents(wallet_scope,wallet_instance_id,state)",

    "CREATE UNIQUE INDEX IF NOT EXISTS idx_vault_intents_application_idempotency "
    "ON vault_intents(wallet_scope,application_kind,idempotency_key) "
    "WHERE application_kind<>'' AND idempotency_key<>''",

    "CREATE TABLE IF NOT EXISTS market_seller_key ("
    "id INTEGER PRIMARY KEY CHECK(id=1),"
    "encrypted_seed BLOB NOT NULL,"
    "seller_pubkey BLOB NOT NULL CHECK(length(seller_pubkey)=32),"
    "created_at INTEGER NOT NULL CHECK(created_at>0))",

    "CREATE TABLE IF NOT EXISTS wallet_identity ("
    "id INTEGER PRIMARY KEY CHECK(id=1),"
    "wallet_instance_id TEXT NOT NULL UNIQUE "
    " CHECK(length(wallet_instance_id)=32),"
    "network_genesis BLOB NOT NULL CHECK(length(network_genesis)=32),"
    "operator_lane TEXT NOT NULL CHECK(length(operator_lane)>0),"
    "created_at INTEGER NOT NULL CHECK(created_at>0))",

    "CREATE TABLE IF NOT EXISTS wallet_backup_receipts("
    "singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),"
    "completed_unix INTEGER NOT NULL CHECK(completed_unix>0),"
    "key_count INTEGER NOT NULL CHECK(key_count>=0),"
    "tables_verified INTEGER NOT NULL CHECK(tables_verified>0),"
    "size_bytes INTEGER NOT NULL CHECK(size_bytes>0),"
    "file_sha3 BLOB NOT NULL CHECK(length(file_sha3)=32),"
    "backup_path TEXT NOT NULL CHECK(length(backup_path) BETWEEN 1 AND 511))",

    /* Wallet-scoped key/value state. In node.db this table is shared
     * with chain state; here it holds only the wallet_ prefixed rows
     * wallet_sqlite persists (wallet_best_block, wallet_scan_height,
     * ...). */
    "CREATE TABLE IF NOT EXISTS node_state ("
    "key TEXT PRIMARY KEY,value BLOB)",

    NULL
};

struct zcl_result wallet_db_sqlite_create_schema(sqlite3 *db)
{
    if (!db)
        return ZCL_ERR(-1, "wallet_db_sqlite_create_schema: db handle is NULL");
    for (size_t i = 0; WALLET_DB_SCHEMA[i]; i++) {
        char *err = NULL;
        int rc = sqlite3_exec(db, WALLET_DB_SCHEMA[i], NULL, NULL, &err);
        if (rc != SQLITE_OK) {
            struct zcl_result r = ZCL_ERR(-2,
                "wallet_db schema statement %zu failed (rc=%d): %s", i, rc,
                err ? err : "(no message)");
            if (err)
                sqlite3_free(err);
            return r;
        }
        if (err)
            sqlite3_free(err);
    }
    return ZCL_OK;
}

/* == Open / close / vacuum == */

static struct zcl_result wdb_exec_pragma(sqlite3 *db, const char *pragma)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, pragma, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        struct zcl_result r = ZCL_ERR(-3, "wallet_db pragma failed: %s",
                                      err ? err : pragma);
        if (err)
            sqlite3_free(err);
        return r;
    }
    if (err)
        sqlite3_free(err);
    return ZCL_OK;
}

static struct zcl_result wdb_apply_pragmas(sqlite3 *db)
{
    static const char *const PRAGMAS[] = {
        "PRAGMA journal_mode=WAL",
        "PRAGMA synchronous=FULL",
        "PRAGMA secure_delete=ON",
        "PRAGMA temp_store=FILE",
        "PRAGMA busy_timeout=5000",
        "PRAGMA foreign_keys=ON",
    };
    for (size_t i = 0; i < sizeof(PRAGMAS) / sizeof(PRAGMAS[0]); i++) {
        struct zcl_result r = wdb_exec_pragma(db, PRAGMAS[i]);
        if (!r.ok)
            return r;
    }
    return ZCL_OK;
}

/* Owner-only permissions on the database file and, when present, its
 * WAL sidecars. SQLite creates these with the process umask, so an
 * explicit tighten is required for a custody-bearing file. POSIX
 * only; Windows applies the owner-only ACL at create time. */
static void wdb_owner_only_posix(const char *path)
{
#if !defined(_WIN32)
    static const char *const SIDECARS[] = { "", "-wal", "-shm" };
    for (size_t i = 0; i < sizeof(SIDECARS) / sizeof(SIDECARS[0]); i++) {
        char full[576];
        int n = snprintf(full, sizeof(full), "%s%s", path, SIDECARS[i]);
        if (n < 0 || (size_t)n >= sizeof(full))
            continue;
        if (chmod(full, 0600) != 0 && errno != ENOENT)
            LOG_WARN("wallet_db", "cannot tighten %s to 0600: %s", full,
                     strerror(errno));
    }
#else
    (void)path;
#endif
}

struct zcl_result wallet_db_sqlite_open(struct wallet_db_sqlite *wdb, const char *path,
                                 bool create_if_missing)
{
    if (!wdb)
        return ZCL_ERR(-1, "wallet_db_sqlite_open: wallet_db pointer is NULL");
    if (!path || !path[0])
        return ZCL_ERR(-1, "wallet_db_sqlite_open: path is NULL or empty");
    if (strlen(path) >= sizeof(wdb->path))
        return ZCL_ERR(-1, "wallet_db_sqlite_open: path is too long");

    memset(wdb, 0, sizeof(*wdb));

    if (!create_if_missing && platform_private_path_absent(path))
        return ZCL_ERR(-4, "wallet_db_sqlite_open: %s does not exist and "
                           "create_if_missing is false", path);

    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI;
    if (create_if_missing)
        flags |= SQLITE_OPEN_CREATE;
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, flags, NULL);
    if (rc != SQLITE_OK) {
        struct zcl_result r = ZCL_ERR(-5, "wallet_db_sqlite_open: cannot open %s: %s",
                                      path, db ? sqlite3_errmsg(db)
                                               : "sqlite3_open_v2 failed");
        if (db)
            sqlite3_close(db);
        return r;
    }

    struct zcl_result r = wdb_apply_pragmas(db);
    if (r.ok)
        r = wallet_db_sqlite_create_schema(db);
    if (!r.ok) {
        sqlite3_close(db);
        return r;
    }

    wdb->db = db;
    snprintf(wdb->path, sizeof(wdb->path), "%s", path);
    wdb->open = true;
    wdb_owner_only_posix(path);
    return ZCL_OK;
}

void wallet_db_sqlite_close(struct wallet_db_sqlite *wdb)
{
    if (!wdb || !wdb->open)
        return;
    wdb_owner_only_posix(wdb->path);
    int rc = sqlite3_close(wdb->db);
    if (rc != SQLITE_OK)
        LOG_WARN("wallet_db", "close of %s returned rc=%d", wdb->path, rc);
    memset(wdb, 0, sizeof(*wdb));
}

struct zcl_result wallet_db_sqlite_vacuum(struct wallet_db_sqlite *wdb)
{
    if (!wdb)
        return ZCL_ERR(-1, "wallet_db_sqlite_vacuum: wallet_db pointer is NULL");
    if (!wdb->open || !wdb->db)
        return ZCL_ERR(-6, "wallet_db_sqlite_vacuum: %s is not open",
                       wdb->path[0] ? wdb->path : "(wallet.db)");

    struct zcl_result r = wdb_exec_pragma(wdb->db, "VACUUM");
    if (!r.ok)
        return r;
    r = wdb_exec_pragma(wdb->db, "PRAGMA wal_checkpoint(TRUNCATE)");
    if (!r.ok)
        return r;
    wdb_owner_only_posix(wdb->path);
    return ZCL_OK;
}
