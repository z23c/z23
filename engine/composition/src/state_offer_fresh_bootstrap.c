/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Fresh-node (walletless) compiled-checkpoint install eligibility and
 * P2P-discovered header-seed acquisition for state_offer_service. */
#include "config/state_offer_fresh_bootstrap.h"

#include "chain/checkpoints.h"
#include "config/boot_bundle_fetch.h"
#include "config/boot_consensus_bundle_marker.h"
#include "models/database.h"
#include "models/wallet_key.h"
#include "models/wallet_tx.h"
#include "net/rom_fetch.h"
#include "platform/file_metadata.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SOFB_SUBSYS "state_offer"
#define SOFB_DIR_JSON_MAX (64u * 1024u)

static bool sofb_file_missing(const char *datadir, const char *rel)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", datadir, rel);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return false; // raw-return-ok:path-overflow-fails-closed
    return platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_MISSING;
}

static bool sofb_wallet_files_clear(const char *datadir, bool db_open,
                                    bool separate_wallet_attached)
{
    if (!sofb_file_missing(datadir, "wallet.dat") ||
        !sofb_file_missing(datadir, "wallets/wallet.dat") ||
        !sofb_file_missing(datadir, "wallets/wallet.db"))
        return false; // raw-return-ok:uninspected-wallet-file-present
    if (!separate_wallet_attached && !sofb_file_missing(datadir, "wallet.db"))
        return false; // raw-return-ok:uninspected-wallet-db-present
    if (!db_open && !sofb_file_missing(datadir, "node.db"))
        return false; // raw-return-ok:uninspected-node-db-present
    return true;
}

bool state_offer_fresh_wallet_absent(const char *datadir, struct node_db *ndb)
{
    if (!datadir || !datadir[0])
        return false; // raw-return-ok:missing-datadir-fails-closed
    if (boot_consensus_bundle_marker_exists(datadir))
        return false; // raw-return-ok:already-sovereign
    bool db_open = ndb && ndb->open;
    bool separate_wallet = db_open && node_db_wallet_sqlite(ndb) != NULL &&
        node_db_wallet_sqlite(ndb) != ndb->db;
    if (!sofb_wallet_files_clear(datadir, db_open, separate_wallet))
        return false; // raw-return-ok:wallet-file-present
    if (db_open) {
        if (db_wallet_key_count(ndb) != 0 ||
            db_sapling_key_count(ndb) != 0 ||
            db_wallet_tx_count(ndb) != 0)
            return false; // raw-return-ok:wallet-state-present-or-db-error
    }
    return true;
}

bool state_offer_fresh_may_arm_without_history(const char *datadir,
                                               struct node_db *ndb,
                                               int32_t bundle_height)
{
    if (bundle_height <= 0)
        return false; // raw-return-ok:invalid-height
    if (get_baked_rom_state_checkpoint_at_height(bundle_height) == NULL)
        return false; // raw-return-ok:not-a-baked-checkpoint
    return state_offer_fresh_wallet_absent(datadir, ndb);
}

/* The root <datadir>/block_index.bin the header-seed importer writes: a
 * NON-EMPTY regular file. A 0-byte root is not a seed (a fresh fetch must
 * still run); neither a directory nor a symlink counts. */
static bool sofb_root_index_present(const char *datadir)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/block_index.bin", datadir);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return false; // raw-return-ok:path-overflow-fails-closed
    struct platform_file_metadata md;
    if (platform_file_metadata_read(path, &md) != PLATFORM_FILE_METADATA_OK)
        return false; // raw-return-ok:root-index-absent-or-not-regular
    return md.size > 0;
}

bool state_offer_fresh_fetch_header_seed(const char *datadir,
                                         const char *host, uint16_t port)
{
    if (!datadir || !datadir[0] || !host || !host[0] || port == 0)
        return false; // raw-return-ok:invalid-endpoint
    if (boot_consensus_bundle_marker_exists(datadir)) {
        LOG_INFO(SOFB_SUBSYS,
                 "consensus bundle already installed; header-seed fetch skipped");
        return false; // raw-return-ok:already-sovereign
    }
    /* Skip the download when a seed is already local: the root index
     * boot_header_seed_import wrote after importing (and consuming) the
     * staged copy, or the staged copy itself. Without the root check a node
     * that already imported the 576 MB block_index.bin re-downloaded the
     * whole artifact over RLS a second time. */
    if (sofb_root_index_present(datadir)) {
        LOG_INFO(SOFB_SUBSYS,
                 "root block_index.bin already present; "
                 "header-seed download skipped");
        return true;
    }
    if (!sofb_file_missing(datadir, "bundles/block_index.bin")) {
        LOG_INFO(SOFB_SUBSYS,
                 "staged bundles/block_index.bin already present; "
                 "header-seed download skipped");
        return true;
    }

    char *body = zcl_malloc(SOFB_DIR_JSON_MAX + 1, "sofb_dir_json");
    if (!body) {
        LOG_WARN(SOFB_SUBSYS, "header-seed probe skipped: out of memory");
        return false;
    }
    bool listed = rom_fetch_get_directory(host, port, body, SOFB_DIR_JSON_MAX + 1);
    struct rom_fetch_manifest hs;
    memset(&hs, 0, sizeof(hs));
    bool have_hs = listed && boot_bundle_pick_header_seed_manifest(body, &hs);
    free(body);
    if (!have_hs) {
        LOG_INFO(SOFB_SUBSYS,
                 "header-seed probe on %s:%u: no header-seed manifest advertised",
                 host, (unsigned)port);
        return false; // raw-return-ok:non-fatal-fallback-to-p2p-headers
    }

    struct rom_fetch_peer peer;
    memset(&peer, 0, sizeof(peer));
    if (strlen(host) >= sizeof(peer.addr)) {
        LOG_WARN(SOFB_SUBSYS, "header-seed probe: peer host too long");
        return false;
    }
    snprintf(peer.addr, sizeof(peer.addr), "%s", host);
    peer.port = port;
    if (!boot_bundle_fetch_download(datadir, &peer, 1, &hs)) {
        LOG_WARN(SOFB_SUBSYS,
                 "header-seed download from %s:%u did not complete",
                 host, (unsigned)port);
        return false;
    }
    LOG_INFO(SOFB_SUBSYS,
             "P2P-discovered header-chain seed landed from %s:%u (h=%lld)",
             host, (unsigned)port, (long long)hs.height);
    return true;
}
