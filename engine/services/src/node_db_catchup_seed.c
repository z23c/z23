// one-result-type-ok:option-state-and-height-queries — an atomic option flag and pure height queries; an absent seed is reported as -1.
/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Option -catchup-from-seed: start the node.db catchup walk above the
 * shielded seed. See services/node_db_catchup_service.h for the contract. */

#include "services/node_db_catchup_service.h"
#include "node_db_catchup_internal.h"
#include "models/explorer_index.h"

#include "storage/anchor_kv.h"
#include "storage/progress_store.h"
#include "util/util.h"

#include <sqlite3.h>
#include <stdatomic.h>

static _Atomic bool g_from_seed;
static _Atomic bool g_from_seed_effective;
static _Atomic int g_explorer_index_enabled = -1;

void node_db_catchup_configure_explorer_index(bool enabled)
{
    atomic_store(&g_explorer_index_enabled, enabled ? 1 : 0);
}

bool node_db_catchup_explorer_index_enabled(void)
{
    int configured = atomic_load(&g_explorer_index_enabled);
    return configured < 0 ? GetBoolArg("-explorer", true) : configured == 1;
}

void node_db_catchup_set_from_seed(bool enabled)
{
    atomic_store(&g_from_seed, enabled);
    atomic_store(&g_from_seed_effective, enabled);
}

bool node_db_catchup_from_seed(void)
{
    return atomic_load(&g_from_seed);
}

bool node_db_catchup_from_seed_effective(void)
{
    return atomic_load(&g_from_seed_effective);
}

int node_db_catchup_seed_height(void)
{
    sqlite3 *rdb = progress_store_open_reader();
    if (!rdb)
        return -1; // raw-return-ok:no reducer store open; there is no seed to read
    int64_t activation = 0;
    bool found = false;
    bool ok = anchor_kv_activation_cursor(rdb, ANCHOR_POOL_SAPLING, &activation,
                                          &found);
    sqlite3_close(rdb);
    return ok && found && activation > 0 && activation < INT32_MAX
               ? (int)activation
               : -1;
}

int node_db_catchup_first_height(int next, int seed_height, bool from_seed)
{
    if (!from_seed || seed_height < 0 || seed_height + 1 <= next)
        return next;
    return seed_height + 1;
}

bool node_db_catchup_prefix_needed(int seed_height, int wallet_keys,
                                  int wallet_floor)
{
    return seed_height >= 0 && wallet_keys > 0 && wallet_floor <= seed_height;
}

int node_db_catchup_start_height(int next, bool wallet_needs_prefix)
{
    bool on = node_db_catchup_from_seed() && !wallet_needs_prefix;
    atomic_store(&g_from_seed_effective, on);
    return node_db_catchup_first_height(
        next, on ? node_db_catchup_seed_height() : -1, on);
}

bool node_db_catchup_seed_prefix_expected(void)
{
    return node_db_catchup_from_seed_effective() &&
           node_db_catchup_seed_height() >= 0;
}

int node_db_catchup_next_height(int db_tip)
{
    int start = db_tip + 1;
    if (start < 0) start = 0;
    return start;
}

bool node_db_catchup_receipt_store_ok(struct node_db *ndb, bool valid, bool stored, int height)
{
    return !valid || stored || db_integrity_receipt_delete_above(ndb, height - 1);
}
