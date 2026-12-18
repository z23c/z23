/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Fresh-node (walletless) compiled-checkpoint install eligibility and
 * P2P-discovered header-seed acquisition for state_offer_service. */
#include "config/state_offer_fresh_bootstrap.h"

#include "chain/checkpoints.h"
#include "config/boot_bundle_fetch.h"
#include "config/boot_consensus_bundle_marker.h"
#include "config/flysync_island.h"
#include "event/event.h"
#include "jobs/reducer_frontier.h"
#include "jobs/refold_progress.h"
#include "models/database.h"
#include "models/wallet_key.h"
#include "models/wallet_tx.h"
#include "net/rom_fetch.h"
#include "platform/file_metadata.h"
#include "services/chain_tip_watchdog.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"

#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SOFB_SUBSYS "state_offer"
#define SOFB_DIR_JSON_MAX (64u * 1024u)

#ifdef ZCL_TESTING
static _Atomic bool g_sofb_test_suppress_respawn;
void state_offer_fresh_test_set_suppress_seed_respawn(bool suppress)
{
    atomic_store(&g_sofb_test_suppress_respawn, suppress);
}
#endif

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

/* A non-empty regular file at <datadir>/<rel>. A 0-byte file, directory, or
 * symlink does not qualify. */
static bool sofb_regular_nonempty(const char *datadir, const char *rel)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", datadir, rel);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return false; // raw-return-ok:path-overflow-fails-closed
    struct platform_file_metadata md;
    if (platform_file_metadata_read(path, &md) != PLATFORM_FILE_METADATA_OK)
        return false; // raw-return-ok:file-absent-or-not-regular
    return md.size > 0;
}

/* Read the row count from a Z23 flat block_index.bin header (embedded BIIE
 * envelope at offset 48 or raw ZCLI header at offset 0). Returns true when
 * the file carries a valid Z23 flat header and writes *count_out. */
static bool sofb_flat_header_count(const char *path, uint32_t *count_out)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return false; // raw-return-ok:unreadable-root-fails-closed-in-caller
    uint8_t hdr[56];
    size_t n = fread(hdr, 1, sizeof(hdr), fp);
    (void)fclose(fp);
    uint32_t magic = 0, count = 0;
    if (n >= 56u && memcmp(hdr, "BIIE", 4) == 0) {
        memcpy(&magic, hdr + 48, 4);
        memcpy(&count, hdr + 52, 4);
    } else if (n >= 8u) {
        memcpy(&magic, hdr, 4);
        memcpy(&count, hdr + 4, 4);
    } else {
        return false; // raw-return-ok:short-non-flat-file
    }
    if (magic != 0x5A434C49u)
        return false; // raw-return-ok:non-flat-magic
    *count_out = count;
    return true;
}

/* True when the root <datadir>/block_index.bin already holds a complete
 * header index (at least the baked checkpoint height when it is a Z23 flat
 * block_index.bin). A 0-byte root is not a seed; a partial pre-offer P2P
 * crawl saved on shutdown (count < baked checkpoint height) must NOT block
 * fetching or respawning onto bundles/block_index.bin. An opaque non-empty
 * file without flat magic fails closed (treated as present). */
static bool sofb_root_index_present(const char *datadir)
{
    if (!sofb_regular_nonempty(datadir, "block_index.bin"))
        return false; // raw-return-ok:absent-or-empty-root
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/block_index.bin", datadir);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return true; // raw-return-ok:path-overflow-fails-closed
    uint32_t count = 0;
    if (!sofb_flat_header_count(path, &count))
        return true; // raw-return-ok:opaque-non-empty-root-fails-closed
    const struct sha3_utxo_checkpoint *cp = get_sha3_utxo_checkpoint();
    if (cp && cp->height > 0 && count < (uint32_t)cp->height)
        return false; // raw-return-ok:partial-crawl-below-checkpoint
    return true;
}

static bool sofb_bundle_fetch_disabled(void)
{
    const char *v = getenv("ZCL_NO_BUNDLE_FETCH");
    return v != NULL && v[0] != '\0';
}

/* One-shot durable sibling marker written before requesting a header-seed
 * respawn so a skipped or rejected import can never trigger a respawn loop. */
static bool sofb_mark_header_seed_respawned(const char *datadir)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/bundles/block_index.bin.respawned",
                     datadir);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return false; // raw-return-ok:path-overflow-fails-closed
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        LOG_WARN(SOFB_SUBSYS,
                 "could not write header-seed respawn marker %s; skipping respawn",
                 path);
        return false;
    }
    bool ok = fputc('1', fp) != EOF;
    if (fclose(fp) != 0)
        ok = false;
    if (!ok)
        LOG_WARN(SOFB_SUBSYS,
                 "failed to flush header-seed respawn marker %s; skipping respawn",
                 path);
    return ok;
}

bool state_offer_fresh_header_seed_needs_respawn(const char *datadir)
{
    if (!datadir || !datadir[0])
        return false; // raw-return-ok:missing-datadir-fails-closed
    if (sofb_bundle_fetch_disabled() || flysync_island_requested())
        return false; // raw-return-ok:header-seed-import-disabled-this-mode
    if (boot_consensus_bundle_marker_exists(datadir))
        return false; // raw-return-ok:already-sovereign
    if (sofb_root_index_present(datadir))
        return false; // raw-return-ok:header-seed-already-imported
    if (!sofb_regular_nonempty(datadir, "bundles/block_index.bin"))
        return false; // raw-return-ok:no-staged-header-seed
    if (!sofb_file_missing(datadir, "bundles/block_index.bin.failed"))
        return false; // raw-return-ok:staged-header-seed-previously-failed
    if (!sofb_file_missing(datadir, "bundles/block_index.bin.respawned"))
        return false; // raw-return-ok:one-shot-header-seed-respawn-already-used
    return true;
}

bool state_offer_fresh_maybe_respawn_for_header_seed(const char *datadir,
                                                     int32_t bundle_height)
{
    if (bundle_height <= 0 || refold_in_progress() ||
        reducer_frontier_external_tip_height() >= bundle_height ||
        !state_offer_fresh_header_seed_needs_respawn(datadir))
        return false; // raw-return-ok:header-seed-respawn-not-needed
    if (!sofb_mark_header_seed_respawned(datadir))
        return false; // raw-return-ok:marker-write-failed-logged-above
    LOG_WARN(SOFB_SUBSYS,
             "P2P-discovered header seed bundles/block_index.bin and bundle "
             "(h=%d) landed on a fresh node; requesting a one-shot supervised "
             "respawn so boot_header_seed_import consumes the seed immediately",
             (int)bundle_height);
    event_emitf(EV_RECOVERY_ACTION, 0,
                "action=state_offer_header_seed_respawn height=%d",
                (int)bundle_height);
#ifdef ZCL_TESTING
    if (!atomic_load(&g_sofb_test_suppress_respawn))
#endif
    {
        chain_tip_watchdog_request_respawn();
        thread_registry_request_shutdown();
    }
    return true;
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
