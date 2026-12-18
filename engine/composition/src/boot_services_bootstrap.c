/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Prepare file-sync bootstrap state and register node RPC endpoints. */
#include "boot_services_internal.h"
#include "config/boot_internal.h"
#include "config/boot_background_workers.h"
#include "platform/time_compat.h"
#include "config/bundle_fetch_seeds.h"
#include "config/boot_snapshot_import.h"
#include "config/boot_snapshot_offer.h"
#include "net/file_service.h"
#include "storage/disk_block_io.h"
#include "util/log_macros.h"
#include "controllers/blockchain_controller.h"
#include "controllers/chain_segment_controller.h"
#include "controllers/diagnostics_controller.h"
#include "controllers/hodl_controller.h"
#include "controllers/repair_controller.h"
#include "controllers/chain_inspect_controller.h"
#include "controllers/misc_controller.h"
#include "controllers/network_controller.h"
#include "controllers/mining_controller.h"
#include "controllers/file_controller.h"
#include "controllers/transaction_controller.h"
#include "controllers/api_controller.h"
#include "controllers/explorer_controller.h"
#include "controllers/wallet_controller.h"
#include "controllers/zslp_controller.h"
#include "controllers/event_controller.h"
#include "controllers/game_controller.h"
#include "controllers/health_controller.h"
#include "controllers/file_market_controller.h"
#include "controllers/name_controller.h"
#include "controllers/anchor_controller.h"
#include "controllers/identity_controller.h"
#include "controllers/mesh_pairing_controller.h"
#include "controllers/zdir_controller.h"
#include "controllers/op_return_index_controller.h"
#include "controllers/utxo_mirror_controller.h"
#include "controllers/messaging_controller.h"
#include "controllers/swap_controller.h"
#include "controllers/blog_post_controller.h"
#include "config/boot_zcode_dht.h"
#include "config/boot_mesh_pairing.h"
#include "config/boot_mesh_status.h"
#include "config/boot_mesh_drop.h"
#include "config/mesh_vpn.h"
#include "config/boot_mesh_terminal.h"
#include "config/boot_fleet_board.h"
#include "config/mesh_tunnel.h"
#include "config/boot_mesh_machines.h"
#include "config/boot_zcode_async_proof.h"
#include "services/block_source_policy.h"
#include "services/block_index_loader.h"
#include "services/sync_monitor.h"
#include "net/download.h"
#include "command/native_dev_hotswap.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* A rollback permits ordinary IBD. A committed pending import must finish
 * recovery before the service boot can proceed. */
static bool boot_receive_utxo_snapshot(struct node_db *ndb, const char *path,
    off_t source_size, bool *has_snapshot)
{
    int64_t existing_utxos = 0;
    /* Unknown is neither "imported" nor "empty": stop here, keep the datadir. */
    if (!node_db_utxo_count_checked(ndb, &existing_utxos)) {
        LOG_WARN("boot_snapshot_import", "cannot read the utxo row count; "
            "refusing to decide whether the snapshot is imported");
        return false;
    }
    if (existing_utxos > 1000) {
        printf("=== UTXO snapshot already imported (%lld UTXOs, %.0f MB on disk) ===\n",
            (long long)existing_utxos, (double)source_size / (1024.0 * 1024.0));
        *has_snapshot = true;
        return true;
    }
    int64_t imported = 0, snap_h = 0;
    uint8_t snap_hash[32];
    if (boot_import_snapshot_db(ndb, path, &imported, &snap_h, snap_hash)) {
        printf("=== UTXO snapshot imported: %lld UTXOs at h=%lld (%.0f MB) ===\n",
            (long long)imported, (long long)snap_h, (double)source_size / (1024.0 * 1024.0));
        *has_snapshot = true;
        return true;
    }
    if (boot_snapshot_import_pending_or_error(ndb)) {
        LOG_WARN("boot_snapshot_import", "committed snapshot import is pending or unreadable; "
            "preserve this datadir and restart for recovery");
        return false;
    }
    printf("=== consensus_snapshot.db (%.0f MB) import failed \u2014 falling back to IBD ===\n",
        (double)source_size / (1024.0 * 1024.0));
    return true;
}

static bool boot_fs_sync_timed(const struct app_context *ctx, const char *host, uint8_t *utxo_root)
{
    int64_t t0 = (int64_t)platform_time_wall_time_t();
    if (fs_client_sync(host, FS_PORT, ctx->datadir, utxo_root)) {
        int64_t elapsed = (int64_t)platform_time_wall_time_t() - t0;
        printf("=== File sync complete from %s: %llds ===\n", host, (long long)elapsed);
        return true;
    }
    return false;
}

static bool boot_fs_try_clearnet_seeds(const struct app_context *ctx,
    uint8_t *utxo_root, bool file_sync_ok)
{
    /* Fall back to hardcoded clearnet seeds ONLY if the operator
     * explicitly opted in with -allow-clearnet-snapshot-fetch.
     *
     * SECURITY: these seeds are unauthenticated (clearnet, no TLS, no
     * ZClassic state commitment). The file_service per-chunk SHA3 only
     * proves the bytes match the SERVING PEER's own manifest, NOT that
     * the chainstate is the real consensus set - and boot_import_snapshot_db
     * refuses peer snapshots above the compiled checkpoint and checks its
     * compiled UTXO commitment at that checkpoint. Transport chunk hashes
     * do not supply independent state authority.
     * Default OFF: a fresh node falls back to safe P2P IBD or the
     * operator bundle (its height/hash check remains assisted state).
     * An explicit -fileservice=PEER
     * above is always honored (the operator chose that peer).
     *
     * Also skipped in connect-only mode, where all bootstrap data must
     * come from the explicit peer set. */
    const char *const *file_seeds = ZCL_BUNDLE_FETCH_CLEARNET_SEEDS;
    if (!ctx->allow_clearnet_snapshot_fetch && !file_sync_ok)
        printf("=== Auto-fetch of chainstate from hardcoded clearnet "
               "seeds is DISABLED (unauthenticated; pass "
               "-allow-clearnet-snapshot-fetch to opt in) \u2014 using P2P "
               "snapshot sync / operator bundle ===\n");
    for (int round = 0;
         ctx->allow_clearnet_snapshot_fetch && !ctx->connect_only && round < 3 && !file_sync_ok;
         round++) {
        if (round > 0) {
            printf("File sync: no seed reachable, retrying in 10s "
                   "(optional, round %d/3)...\n", round + 1);
            sleep(10);
        }
        for (int i = 0; file_seeds[i] && !file_sync_ok; i++) {
            printf("Probing optional file-sync seed %s:%d...\n", file_seeds[i], FS_PORT);
            if (boot_fs_sync_timed(ctx, file_seeds[i], utxo_root))
                file_sync_ok = true;
        }
    }
    return file_sync_ok;
}

static bool boot_fs_download(const struct app_context *ctx)
{
    uint8_t utxo_root[32];
    memset(utxo_root, 0, 32);
    bool file_sync_ok = false;
    /* Try -fileservice= peer first (e.g., localhost speedrun) */
    if (ctx->file_service_peer && !file_sync_ok) {
        printf("Trying file service at %s:%d "
               "(from -fileservice=)...\n", ctx->file_service_peer, FS_PORT);
        file_sync_ok = boot_fs_sync_timed(ctx, ctx->file_service_peer, utxo_root);
    }
    file_sync_ok = boot_fs_try_clearnet_seeds(ctx, utxo_root, file_sync_ok);
    if (!ctx->connect_only && !file_sync_ok)
        printf("=== Optional file sync unavailable \u2014 continuing "
               "with P2P snapshot sync (this is normal) ===\n");
    return file_sync_ok;
}

static bool boot_fs_have_block_files(const struct app_context *ctx)
{
    /* Check if we have any block files at all */
    char blk0[576];
    snprintf(blk0, sizeof(blk0), "%s/blocks/blk00000.dat", ctx->datadir);
    struct stat blk0_st;
    return stat(blk0, &blk0_st) == 0 && blk0_st.st_size > 100000;
}

static void boot_fs_mark_existing_block_files(const struct app_context *ctx, bool file_ok[256])
{
    for (int fi = 0; fi < 256; fi++) {
        char bp[576];
        snprintf(bp, sizeof(bp), "%s/blocks/blk%05d.dat", ctx->datadir, fi);
        struct stat bst;
        if (stat(bp, &bst) == 0 && bst.st_size > 0)
            file_ok[fi] = true;
    }
}

static void boot_fs_clear_empty_block_refs(struct boot_svc_ctx *svc, const struct app_context *ctx)
{
    /* Validate block file references - clear HAVE_DATA for
     * entries pointing to empty/missing block files. The flat
     * file from the server may reference blk00000.dat which
     * is empty (genesis has no on-disk data). */
    if (svc->state->map_block_index.size > 1000) {
        int cleared = 0;
        /* Build a quick lookup: which block files exist+nonempty */
        bool file_ok[256] = {false};
        boot_fs_mark_existing_block_files(ctx, file_ok);
        size_t vi = 0;
        struct block_index *vp;
        while (block_map_next(&svc->state->map_block_index, &vi, NULL, &vp)) {
            if (!vp) continue;
            if (!(vp->nStatus & BLOCK_HAVE_DATA)) continue;
            if (vp->nFile >= 0 && vp->nFile < 256 && !file_ok[vp->nFile]) {
                vp->nStatus &= ~BLOCK_HAVE_DATA;
                cleared++;
            }
        }
        if (cleared > 0)
            printf("Cleared HAVE_DATA from %d entries "
                   "referencing empty block files\n", cleared);
    }
}

static void boot_fs_scan_block_files(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params)
{
    /* If no flat file, scan block files from disk */
    if (svc->state->map_block_index.size < 1000) {
        printf("Scanning downloaded block files...\n");
        fflush(stdout);
        int marked = scan_block_files_mark_data(svc->state, ctx->datadir, params);
        if (marked > 0) {
            printf("Block file scan: %d blocks indexed\n", marked);
            save_block_index_flat(ctx->datadir, svc->state);
        } else {
            fprintf(stderr, "Block file scan: 0 blocks\n");
        }
    }
}

static bool boot_fs_import_snapshot(struct boot_svc_ctx *svc,
    const struct app_context *ctx, bool *has_utxo_snapshot)
{
    /* Check if we received consensus_snapshot.db (file_index=254).
     * If so, import its UTXOs into node.db so the chain tip can
     * be promoted to the snapshot height. Without this step the
     * snapshot bytes sit on disk unused and the node falls back
     * to block-by-block IBD from genesis. */
    if (svc->state->map_block_index.size > 1000 &&
        svc->node_db && svc->node_db->open && svc->node_db->db) {
        char db_check[576];
        snprintf(db_check, sizeof(db_check), "%s/consensus_snapshot.db", ctx->datadir);
        struct stat db_st;
        if (stat(db_check, &db_st) == 0 && db_st.st_size > 10000000) {
            if (!boot_receive_utxo_snapshot(svc->node_db, db_check,
                db_st.st_size, has_utxo_snapshot))
                return false;
        }
    }
    return true;
}

static void boot_fs_choose_snapshot_mode(struct boot_svc_ctx *svc, bool has_utxo_snapshot)
{
    if (svc->state->map_block_index.size > 1000) {
        /* Block-file count on disk - NOT a coin-set verification. */
        printf("=== Data synced: %zu blocks on disk ===\n", svc->state->map_block_index.size);
        if (has_utxo_snapshot) {
            /* UTXO set already on disk from power node.
             * Only need delta replay from snapshot height
             * to current tip. This is fast - typically
             * just the last few hundred blocks. */
            printf("=== UTXO snapshot imported \u2014 "
                   "delta replay only ===\n");
            /* Fresh receivers should not also start the store
             * payment scanner. It opens a second node.db handle
             * and can race the secure snapshot receive path. */
            svc->defer_payment_service = true;
            /* Fresh receivers should not also start the local
             * snapshot/export builder on the shared DB during
             * bootstrap. That work contends with secure
             * snapshot receive and can lock the node DB right
             * when FlyClient verification hands off to receive. */
            svc->defer_offer_service = true;
            /* Address aggregation is advisory and can be
             * rebuilt later; snapshot receive is on the critical
             * path. Keep bootstrap receivers single-writer until
             * secure snapshot handoff completes. */
            svc->want_address_backfill = false;
        } else {
            /* Skip full replay - ZCL23 peers will provide
             * a UTXO snapshot in ~6 seconds. Replaying 3M
             * blocks would take ~10 min and starve the P2P
             * socket, preventing snapshot receipt. */
            printf("=== No UTXO snapshot \u2014 waiting for P2P "
                   "snapshot from ZCL23 peers ===\n");
        }
        fflush(stdout);
        /* Only replay if we have a UTXO snapshot from file
         * service (delta replay). Otherwise, wait for P2P
         * snapshot which is much faster than full replay. */
        if (has_utxo_snapshot) {
            if (!boot_start_replay_service(svc)) {
                fprintf(stderr, "WARNING: failed to start tracked UTXO replay thread\n");
            }
        }
    } else if (active_chain_height(&svc->state->chain_active) <= 1) {
        /* Fresh bootstrap receivers with no usable local chain
         * data should consume secure sync, not waste startup time
         * building local export/serve state they cannot use yet. */
        svc->defer_payment_service = true;
        svc->defer_offer_service = true;
        svc->want_address_backfill = false;
        printf("Fresh bootstrap receiver mode: deferring local serve/build work\n");
    }
}

static bool boot_fs_index_downloaded(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params)
{
    /* Load block index from flat file if downloaded */
    char dl_flat[576];
    snprintf(dl_flat, sizeof(dl_flat), "%s/block_index.bin", ctx->datadir);
    struct stat flat_st;
    if (stat(dl_flat, &flat_st) == 0 && flat_st.st_size > 1000000) {
        printf("Loading downloaded block_index.bin...\n");
        fflush(stdout);
        (void)load_block_index_flat(ctx->datadir, svc->state);
    }
    boot_fs_clear_empty_block_refs(svc, ctx);
    boot_fs_scan_block_files(svc, ctx, params);
    bool has_utxo_snapshot = false;
    if (!boot_fs_import_snapshot(svc, ctx, &has_utxo_snapshot))
        return false;
    boot_fs_choose_snapshot_mode(svc, has_utxo_snapshot);
    return true;
}

/* File sync BEFORE P2P - download block files first, then start P2P.
 * This prevents concurrent writes to block files (file sync + P2P
 * both writing to blk*.dat caused crashes). */
bool boot_file_sync_phase(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params)
{
    int chain_height = active_chain_height(&svc->state->chain_active);
    if (chain_height > 0)
        return true;
    if (ctx->no_file_sync) {
        printf("=== Fresh node \u2014 file sync disabled (-nofilesync), "
               "using P2P snapshot sync ===\n");
        return true;
    }
    printf("=== Fresh node \u2014 probing optional fast file sync "
           "(P2P sync is the fallback) ===\n");
    bool file_sync_ok = boot_fs_download(ctx);
    /* After file download: scan block files to populate block
     * index with BLOCK_HAVE_DATA + nChainTx. Without this,
     * 6 GB of blocks sit unused on disk.
     *
     * NOTE: blocks cannot be connected without a UTXO set. The file
     * service only downloads block files, not chainstate. Blocks are
     * indexed so they don't need to be re-downloaded via P2P - once
     * headers arrive and a UTXO snapshot is received, the blocks on
     * disk will be used automatically. */
    /* Run scan even on partial downloads - 94% of blocks is
     * still useful. Blocks on disk can serve headers + delta sync. */
    if (!boot_fs_have_block_files(ctx) && !file_sync_ok)
        return true;
    return boot_fs_index_downloaded(svc, ctx, params);
}

static void boot_register_chain_rpcs(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params, const char *body_datadir)
{
    rpc_blockchain_set_ballot_catalog_pin(
        ctx->ballot_catalog_pin_present ? &ctx->ballot_catalog_pin : NULL);
    register_blockchain_rpc_commands(svc->rpc_table);
    rpc_hodl_set_state(svc->state, svc->coins_tip, boot_node_db(svc), ctx->datadir);
    register_hodl_rpc_commands(svc->rpc_table);
    rpc_repair_set_state(svc->state, svc->coins_tip, boot_node_db(svc), ctx->datadir, params);
    register_repair_rpc_commands(svc->rpc_table);
    register_rebuild_recent_rpc_commands(svc->rpc_table);
    register_backfill_header_solutions_rpc_commands(svc->rpc_table);
    register_chain_segment_rpc_commands(svc->rpc_table);
    rpc_chain_inspect_set_state(svc->state, body_datadir, NULL, svc->coins_tip, boot_node_db(svc));
    register_chain_inspect_rpc_commands(svc->rpc_table);
    if (boot_profile_has_explorer(ctx)) {
        explorer_set_state(svc->state, svc->mempool, svc->coins_tip,
                            boot_node_db(svc), ctx->datadir);
    }
    api_set_state(svc->state, svc->mempool, svc->coins_tip, boot_node_db(svc), ctx->datadir);
    rpc_rawtx_set_state(svc->state, svc->mempool, svc->coins_tip, body_datadir);
    rpc_rawtx_set_keystore(&svc->wallet->keystore);
    rpc_rawtx_set_connman(svc->connman);
    register_rawtransaction_rpc_commands(svc->rpc_table);
    rpc_mining_set_state(svc->state, svc->mempool, svc->coins_tip);
    register_mining_rpc_commands(svc->rpc_table);
}

static void boot_register_node_rpcs(struct boot_svc_ctx *svc, const struct app_context *ctx)
{
    rpc_misc_set_state(svc->state);
    rpc_misc_set_wallet(svc->wallet);
    register_misc_rpc_commands(svc->rpc_table);
    rpc_net_set_connman(svc->connman);
    rpc_net_set_boot_context(ctx->datadir, ctx->load_snapshot_at_own_height);
    block_source_policy_init(svc->connman, svc->state, boot_node_db(svc));
    register_net_rpc_commands(svc->rpc_table);
    /* Game platform RPC - latency measurement, game types */
    rpc_game_set_connman(svc->connman);
    register_game_rpc_commands(svc->rpc_table);
    sync_monitor_init();
    sync_monitor_set_context(svc->connman, msg_get_download_mgr(), svc->state);
    sync_monitor_set_msg_processor(svc->msg_processor);
    /* Service health and sync detail RPCs */
    rpc_health_set_state(svc->state, &svc->bg_validation, &svc->bg_hash_verify, svc->connman);
    register_health_rpc_commands(svc->rpc_table);
    /* Diagnostics RPCs - dumpstate, getnodelog, dbquery */
    diagnostics_controller_set_state(svc->state, ctx->datadir);
    register_diagnostics_rpc_commands(svc->rpc_table);
    register_mesh_pairing_rpc_commands(svc->rpc_table, boot_node_db(svc));
    boot_zcode_dht_register_rpc(svc->rpc_table);
    boot_mesh_status_register_rpc(svc->rpc_table, boot_node_db(svc), boot_db_service(svc));
    boot_mesh_terminal_register_rpc(svc->rpc_table);
    boot_mesh_drop_register_rpc(svc->rpc_table);
    mesh_tunnel_register_rpc(svc->rpc_table);
    mesh_vpn_register_rpc(svc->rpc_table);
    boot_mesh_pairing_register_rpc(svc->rpc_table);
    boot_mesh_machines_register_rpc(svc->rpc_table);
    boot_fleet_board_register_rpc(svc->rpc_table);
    boot_fleet_board_ingest_register_rpc(svc->rpc_table);
    boot_zcode_async_proof_register_rpc(svc->rpc_table);
    /* File transfer service - SHA3-verified chunk serving */
    if (boot_profile_has_file_service(ctx)) {
        file_controller_init(ctx->datadir);
        register_file_rpc_commands(svc->rpc_table);
    }
    /* ZCL Market - crypto-incentivized file sharing */
    if (boot_profile_has_store(ctx)) {
        rpc_market_set_state(boot_node_db(svc));
        register_market_rpc_commands(svc->rpc_table);
    }
}

static void boot_register_overlay_rpcs(struct boot_svc_ctx *svc)
{
    /* On-chain overlays - ZCL Names, ZCL Anchors, identities (ZID), node
     * directory (ZDIR). Wiring only; every write is an operator command. */
    rpc_name_set_state(boot_node_db(svc));
    rpc_name_set_wallet(svc->wallet, svc->mempool, svc->state, svc->coins_tip);
    register_name_rpc_commands(svc->rpc_table);
    rpc_anchor_set_state(boot_node_db(svc));
    rpc_anchor_set_wallet(svc->wallet, svc->mempool, svc->state, svc->coins_tip);
    register_anchor_rpc_commands(svc->rpc_table);
    register_blog_post_rpc_commands(svc->rpc_table);
    rpc_identity_set_state(boot_node_db(svc));
    rpc_identity_set_wallet(svc->wallet, svc->mempool, svc->state, svc->coins_tip);
    register_identity_rpc_commands(svc->rpc_table);
    register_zdir_rpc_commands(svc->rpc_table, boot_node_db(svc), svc->wallet, svc->mempool, svc->state, svc->coins_tip);
    /* OP_RETURN catalog - every OP_RETURN output ever seen, by lokad tag */
    rpc_op_return_index_set_state(boot_node_db(svc));
    register_op_return_index_rpc_commands(svc->rpc_table);
    /* utxo mirror operator repair (CLI ops recovery utxo_mirror forwards here) */
    register_utxo_mirror_rpc_commands(svc->rpc_table);
    /* ZCL Messaging - P2P messages (plaintext on the wire) */
    rpc_msg_set_state(boot_node_db(svc), svc->connman);
    register_msg_rpc_commands(svc->rpc_table);
    /* Atomic Swaps - HTLC contracts (settlement is ZCL-leg only) */
    rpc_swap_set_context(boot_node_db(svc), svc->wallet, svc->mempool,
                         svc->state, svc->coins_tip, svc->connman);
    register_swap_rpc_commands(svc->rpc_table);
}

static bool boot_register_wallet_rpcs(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const char *body_datadir)
{
    /* blk_sync.dat from file service is on disk; P2P re-requests are
     * served fast from the OS cache the file-sync download warmed. The
     * deferred scanner SIGABRTed on concurrent block_index access. */
    rpc_wallet_set_state(svc->wallet, svc->state, body_datadir,
                         svc->wallet_sqlite, svc->mempool, svc->connman);
    rpc_wallet_set_coins_tip(svc->coins_tip);
    rpc_wallet_set_node_db(boot_node_db(svc));
    register_wallet_rpc_commands(svc->rpc_table);
    register_event_rpc_commands(svc->rpc_table);
    zslp_rpc_set_datadir(ctx->datadir);
    register_zslp_rpc_commands(svc->rpc_table);
    boot_register_store_buyer_rpc(svc);
    return register_dev_native_hotswap_rpc(svc->rpc_table, ctx->datadir, ctx->rpc_port);
}

void boot_start_offer_if_ready(struct boot_svc_ctx *svc)
{
    /* Pre-compute fast sync snapshot offer in background */
    int chain_tip_h = active_chain_height(&svc->state->chain_active);
    int best_header = svc->state->pindex_best_header ?
        svc->state->pindex_best_header->nHeight : chain_tip_h;
    bool behind_ibd = (best_header - chain_tip_h) > 1000;
    if (svc->defer_offer_service) {
        printf("Fast sync offer build deferred during bootstrap receiver mode\n");
    } else if (behind_ibd) {
        printf("Fast sync offer build deferred during IBD "
               "(chain=%d, headers=%d, behind=%d)\n",
               chain_tip_h, best_header, best_header - chain_tip_h);
    } else if (!boot_start_offer_service(svc)) {
        fprintf(stderr, "WARNING: failed to start tracked snapshot-offer thread\n");
    }
}

bool boot_register_service_rpcs(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params,
    const char *body_datadir)
{
    boot_register_chain_rpcs(svc, ctx, params, body_datadir);
    boot_register_node_rpcs(svc, ctx);
    boot_register_overlay_rpcs(svc);
    return boot_register_wallet_rpcs(svc, ctx, body_datadir);
}
