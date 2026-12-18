/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Opt-in wallet.db lifecycle for -walletdb=separate. Shared mode
 * (the default) returns without opening, creating, or binding a file.
 * Separate mode prepares wallet.db, binds it onto the open node
 * database, and detaches in reverse order at shutdown. */

#ifndef ZCL_CONFIG_BOOT_WALLET_DB_SEPARATE_H
#define ZCL_CONFIG_BOOT_WALLET_DB_SEPARATE_H

#include "wallet/wallet_sqlite_verify.h"

#include <stdbool.h>
#include <stddef.h>

struct node_db;

struct boot_wallet_db_separate {
    struct wallet_db_sqlite wdb;
    bool active;
};

bool boot_wallet_db_separate_attach(struct boot_wallet_db_separate *state,
                                   enum wallet_db_mode mode,
                                   const char *datadir,
                                   struct node_db *ndb,
                                   char *err, size_t err_cap);

void boot_wallet_db_separate_detach(struct boot_wallet_db_separate *state,
                                   struct node_db *ndb);

const char *boot_wallet_db_mode_label(enum wallet_db_mode mode);

#endif /* ZCL_CONFIG_BOOT_WALLET_DB_SEPARATE_H */
