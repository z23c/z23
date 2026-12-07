/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Separate-wallet boot lifecycle. Shared mode is a pure no-op.
 * Separate mode fails closed: a prepare or bind error closes any
 * wallet.db this call opened and leaves node.db unbound. */

#include "config/boot_wallet_db_separate.h"

#include "models/database.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>

static bool bwd_fail(char *err, size_t cap, const char *msg)
{
    const char *text = msg ? msg : "wallet.db separate boot failed";
    LOG_ERROR("wallet_db", "%s", text);
    if (err && cap > 0)
        snprintf(err, cap, "%s", text);
    return false;
}

static bool bwd_bind(struct boot_wallet_db_separate *state, struct node_db *ndb,
                     char *err, size_t err_cap)
{
    if (!state->wdb.open || !state->wdb.db)
        return bwd_fail(err, err_cap,
                        "wallet_db: separate prepare returned no connection");
    if (!node_db_bind_wallet_db(ndb, state->wdb.db)) {
        wallet_db_sqlite_close(&state->wdb);
        state->active = false;
        return bwd_fail(err, err_cap,
                        "wallet_db: binding wallet.db onto the node database failed");
    }
    state->active = true;
    LOG_INFO("wallet_db", "mode=separate path=%s", state->wdb.path);
    return true;
}

static bool bwd_prepare(struct boot_wallet_db_separate *state, const char *datadir,
                        struct node_db *ndb, char *err, size_t err_cap)
{
    struct wallet_db_extract_report report;
    bool extracted = false;
    struct zcl_result prepared = wallet_db_separate_prepare(
        datadir, &state->wdb, &report, &extracted);
    if (!prepared.ok) {
        memset(&state->wdb, 0, sizeof(state->wdb));
        state->active = false;
        return bwd_fail(err, err_cap, prepared.message[0] ? prepared.message
                        : "wallet_db: separate prepare failed");
    }
    return bwd_bind(state, ndb, err, err_cap);
}

bool boot_wallet_db_separate_attach(struct boot_wallet_db_separate *state,
                                   enum wallet_db_mode mode,
                                   const char *datadir, struct node_db *ndb,
                                   char *err, size_t err_cap)
{
    if (!state)
        return bwd_fail(err, err_cap, "wallet_db: separate state is NULL");
    if (mode == WALLET_DB_MODE_SHARED) {
        if (state->active)
            boot_wallet_db_separate_detach(state, ndb);
        state->active = false;
        return true;
    }
    if (mode != WALLET_DB_MODE_SEPARATE)
        return bwd_fail(err, err_cap, "wallet_db: unknown wallet db mode");
    if (state->active)
        return bwd_fail(err, err_cap,
                        "wallet_db: separate wallet is already attached");
    if (!datadir || !datadir[0] || !ndb || !ndb->open)
        return bwd_fail(err, err_cap,
                        "wallet_db: separate mode needs an open node.db and a datadir");
    return bwd_prepare(state, datadir, ndb, err, err_cap);
}

void boot_wallet_db_separate_detach(struct boot_wallet_db_separate *state,
                                   struct node_db *ndb)
{
    if (!state || !state->active)
        return;
    if (ndb && ndb->open && !node_db_bind_wallet_db(ndb, NULL))
        LOG_ERROR("wallet_db", "unbind of wallet.db failed during shutdown");
    wallet_db_sqlite_close(&state->wdb);
    state->active = false;
}

const char *boot_wallet_db_mode_label(enum wallet_db_mode mode)
{
    if (mode == WALLET_DB_MODE_SEPARATE)
        return "separate";
    if (mode == WALLET_DB_MODE_SHARED)
        return "shared";
    return "unknown";
}
