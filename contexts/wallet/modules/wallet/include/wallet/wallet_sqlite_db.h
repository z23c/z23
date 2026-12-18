/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Standalone wallet.db model -- slice 1 of the physical wallet/node
 * database separation. This layer owns opening (and creating) a
 * self-contained wallet-only SQLite file with strict custody pragmas,
 * so slice 2 can wire `-walletdb=separate` onto it without touching
 * default node boot behavior.
 *
 * The file holds every wallet table and index and NOTHING else: zero
 * chain/block/UTXO/explorer/mesh tables. The wallet-scoped key/value
 * rows the wallet_sqlite layer keeps in `node_state` (wallet_best_block,
 * wallet_scan_height, ...) live in this file's own `node_state` table
 * under their wallet_ prefix; chain keys never land here.
 *
 * The table catalog (wallet_db_sqlite_tables()) is the authoritative wallet-room
 * set for the standalone file: the shared backup authority set exposed by
 * wallet_backup_tables() (services/wallet_backup_run.c) plus the wallet
 * tables a standalone file additionally owns. tests/harness/src/
 * test_wallet_db_separation.c refuses any drift between the two lists. */

#ifndef ZCL_MODELS_WALLET_DB_H
#define ZCL_MODELS_WALLET_DB_H

#include <stdbool.h>
#include <stddef.h>

#include <sqlite3.h>

#include "base/result.h"

/* Owner of one standalone wallet.db connection. path is the on-disk
 * file this handle was opened against (empty when never opened). */
struct wallet_db_sqlite {
    sqlite3 *db;
    char path[512];
    bool open;
};

/* Open the standalone wallet database at `path`.
 *
 * create_if_missing false and an absent file fail closed: a missing
 * wallet is never silently created over operator data (the same
 * doctrine as boot's wallet persistence recovery).
 *
 * Every successful open applies the custody pragmas
 * (journal_mode=WAL, synchronous=FULL, secure_delete=ON,
 * temp_store=FILE, busy_timeout=5000, foreign_keys=ON), enforces
 * owner-only 0600 permissions on the file (and its -wal/-shm
 * sidecars on POSIX) for newly created files, and runs
 * wallet_db_sqlite_create_schema() so all wallet tables and indices exist.
 * The DDL is IF NOT EXISTS throughout, so reopening an existing
 * wallet.db is a no-op for the schema. */
struct zcl_result wallet_db_sqlite_open(struct wallet_db_sqlite *wdb, const char *path,
                                 bool create_if_missing);

/* Close the handle and zero the struct. Safe on a closed/never-opened
 * wallet_db. Closing the last connection checkpoints and removes the
 * -wal/-shm sidecars. */
void wallet_db_sqlite_close(struct wallet_db_sqlite *wdb);

/* VACUUM the standalone wallet.db and truncate its WAL. Safe to run
 * while node.db is in use elsewhere: this handle touches only the
 * wallet file. secure_delete=ON stays in force, so freed content is
 * scrubbed rather than merely unlinked from the b-tree. */
struct zcl_result wallet_db_sqlite_vacuum(struct wallet_db_sqlite *wdb);

/* The wallet-room table catalog for the standalone wallet.db. The
 * returned array is owned by this model and sorted for foreign-key
 * safe copy order; *out_count (may be NULL) receives its length. */
const char *const *wallet_db_sqlite_tables(size_t *out_count);

/* Create every wallet table and index on the given connection with
 * idempotent CREATE ... IF NOT EXISTS DDL mirroring the production
 * node.db schema (engine/models/src/database_schema.c and the wallet
 * migration steps in database_migrate_features_*_up.c). No chain,
 * block, UTXO, explorer or mesh table is ever created. */
struct zcl_result wallet_db_sqlite_create_schema(sqlite3 *db);

#endif /* ZCL_MODELS_WALLET_DB_H */
