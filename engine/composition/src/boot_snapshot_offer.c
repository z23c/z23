/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Builds fast-sync snapshot offers and block-piece manifests.
 *
 * UTXO snapshot export stays opt-in (ZCL_PUBLISH_FASTSYNC_ON_BOOT) because
 * it takes live DB read locks. Block-piece swarm publishing is default-on
 * once bodies are within BOOT_BLOCK_SWARM_MAX_HEADER_LAG of the header tip,
 * so caught-up z23 peers can feed IBD without a RAM snapshot cache.
 */

#include "config/boot_internal.h"
#include "config/wallet_history_provider.h"
#include "config/boot_background_workers.h"
#include "config/boot_snapshot_offer.h"
#include "services/consensus_snapshot_export_service.h"
#include "services/snapshot_offer_anchor.h"
#include "models/mmb_leaf_store.h"
#include "chain/mmb.h"
#include "controllers/blockchain_controller.h"
#include "controllers/file_controller.h"
#include "jobs/mint_skip_crypto.h"
#include "jobs/reducer_frontier.h"
#include "net/file_service.h"
#include "net/fast_sync.h"
#include "storage/anchor_kv.h"
#include "storage/coins_kv.h"
#include "storage/coins_ram.h"
#include "storage/nullifier_kv.h"
#include "storage/progress_store.h"
#include "supervisors/domains.h"
#include "models/block.h"
#include "util/supervisor.h"
#include "validation/chainstate.h"
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
/* The worker owns its thread. The supervisor monitors its heartbeat. */
#define SNAPSHOT_OFFER_SUPERVISOR_DEADLINE_SEC      1800

static struct liveness_contract g_offer_contract;
static _Atomic supervisor_child_id g_offer_sup_id = SUPERVISOR_INVALID_ID;

static void *build_snapshot_offer_thread(void *arg);

bool boot_start_offer_service(struct boot_svc_ctx *svc)
{
    if (!svc)
        return false;
    boot_register_worker_supervisor(&g_offer_sup_id, &g_offer_contract,
                                    &g_op_sup, "op.build_snapshot_offer",
                                    SNAPSHOT_OFFER_SUPERVISOR_DEADLINE_SEC, 0);
    return boot_start_thread_service(&svc->offer_thread,
                                     &svc->offer_thread_started,
                                     build_snapshot_offer_thread, svc);
}

void boot_join_offer_service(struct boot_svc_ctx *svc)
{
    if (!svc)
        return;
    boot_join_thread_service_named(&svc->offer_thread,
                                   &svc->offer_thread_started,
                                   "snapshot_offer", 5);
}

/* One-shot-checkpointed heartbeat for the snapshot-offer worker. It has no
 * polling loop, so it ticks + advances its progress marker at each phase
 * boundary (export, offer build, chunk manifest, block manifest) — enough
 * forward signal for the supervisor to distinguish "working" from "wedged"
 * across the worker's slow I/O phases. */
static void offer_checkpoint(int64_t *checkpoint)
{
    supervisor_child_id sup_id = atomic_load(&g_offer_sup_id);
    if (sup_id == SUPERVISOR_INVALID_ID)
        return;
    supervisor_tick(sup_id);
    supervisor_progress(sup_id, ++(*checkpoint));
}

static bool env_flag_enabled(const char *name)
{
    const char *value = getenv(name);
    if (!value)
        return false;
    return strcmp(value, "1") == 0 ||
           strcmp(value, "true") == 0 ||
           strcmp(value, "yes") == 0 ||
           strcmp(value, "on") == 0;
}

bool boot_publish_block_swarm(int32_t body_height, int32_t header_height,
                              int32_t blocks_per_piece)
{
    int32_t lag;

    if (blocks_per_piece <= 0)
        return false;
    if (body_height <= blocks_per_piece)
        return false;
    if (header_height < body_height)
        return false;
    lag = header_height - body_height;
    if (lag > BOOT_BLOCK_SWARM_MAX_HEADER_LAG)
        return false;
    return true;
}

static void boot_try_publish_block_swarm(struct boot_svc_ctx *svc,
                                         const char *datadir)
{
    int32_t body_h = 0;
    int32_t header_h = 0;
    struct block_piece_manifest block_manifest;

    if (svc && svc->state) {
        body_h = active_chain_height(&svc->state->chain_active);
        if (svc->state->pindex_best_header)
            header_h = svc->state->pindex_best_header->nHeight;
    }
    if (header_h < body_h)
        header_h = body_h;
    if (!boot_publish_block_swarm(body_h, header_h, BLOCKS_PER_PIECE))
        return;
    if (!datadir || datadir[0] == '\0')
        return;

    printf("Building block piece manifest...\n");
    memset(&block_manifest, 0, sizeof(block_manifest));
    if (svc && svc->state &&
        block_piece_manifest_build_active_chain(&svc->state->chain_active, 1,
                                                body_h, &block_manifest)) {
        int32_t start_height = block_manifest.start_height;
        int32_t end_height = block_manifest.end_height;
        uint32_t num_pieces = block_manifest.num_pieces;
        msg_processor_publish_block_manifest(&block_manifest, body_h);
        printf("Block manifest ready: h=%d..%d, %u pieces\n",
               start_height, end_height, num_pieces);
    } else {
        /* SQLite's blocks table is a derived corpus, not active-chain trust
         * authority. Missing trusted bodies leave the optional service
         * unavailable; boot and ordinary P2P continue independently. */
        printf("Block manifest: trusted active-chain build unavailable\n");
    }
}

bool boot_snapshot_offer_trust_policy(
    bool hstar_known, bool transparent_self_derived,
    bool sprout_cursor_found, int64_t sprout_cursor,
    bool sapling_cursor_found, int64_t sapling_cursor,
    bool nullifier_cursor_found, int64_t nullifier_cursor)
{
    return hstar_known && transparent_self_derived && sprout_cursor_found &&
           sprout_cursor == 0 && sapling_cursor_found &&
           sapling_cursor == 0 && nullifier_cursor_found &&
           nullifier_cursor == 0;
}

#ifdef ZCL_TESTING
static _Atomic int g_snapshot_offer_trust_override = -1;
static _Atomic int g_snapshot_offer_publication_override = -1;

void boot_snapshot_offer_test_set_trust_override(int value)
{
    int normalized = value < 0 ? -1 : value != 0 ? 1 : 0;
    atomic_store(&g_snapshot_offer_trust_override, normalized);
    atomic_store(&g_snapshot_offer_publication_override, normalized);
}

void boot_snapshot_offer_test_set_publication_override(int value)
{
    atomic_store(&g_snapshot_offer_publication_override,
                 value < 0 ? -1 : value != 0 ? 1 : 0);
}

/* Test-only trust override for snapshot_offer_state_has_replayed_history_at.
 * Returns -1 when no override is set and the caller must evaluate the real
 * trust state; otherwise performs the override's out_hstar/reason side
 * effects and returns 0 (not sovereign) or 1 (sovereign). */
static int snapshot_offer_trust_override_apply(int32_t *out_hstar,
                                               char *reason,
                                               size_t reason_size)
{
    int override = atomic_load(&g_snapshot_offer_trust_override);
    if (override < 0)
        return -1;
    if (!override) {
        if (out_hstar)
            *out_hstar = -1;
        if (reason && reason_size)
            (void)snprintf(reason, reason_size,
                           "test_override_not_sovereign");
        return 0;
    }
    if (out_hstar)
        *out_hstar = INT32_MAX;
    return 1;
}
#endif

/* Phase-0 containment. The serving codecs still read node.db.utxos, while the
 * live sovereignty proof is over coins_kv. Until export streams from coins_kv
 * and binds its root/count/supply plus the exact active H* hash, no payload is
 * eligible even when the node's consensus state itself is sovereign. */
static bool snapshot_offer_payload_authority_is_bound(char *reason,
                                                       size_t reason_size)
{
#ifdef ZCL_TESTING
    int override = atomic_load(&g_snapshot_offer_publication_override);
    if (override >= 0) {
        if (!override && reason && reason_size)
            (void)snprintf(reason, reason_size,
                           "test_override_payload_unbound");
        return override != 0;
    }
#endif
    /* Before this can ever return true, besides the binding above:
     * - a size bound on chunks of long scripts sent by
     *   msgprocessor_snapshot_serve.c;
     * - the MMB root read inside the anchor's transaction, and the MMR rows
     *   below the anchor checked against the active chain;
     * - a partial read of the mirror fails the SHA3 root rather than hashing
     *   what it got (utxo_commitment.c);
     * - the anchor's mirror read, a row in the reader freeze list by way of
     *   utxo_mirror_sync_service.c, moved to the kernel coins store;
     * - a real check of the genesis row's status; the two-fixture proof seeds
     *   its rows by hand. */
    if (reason && reason_size)
        (void)snprintf(reason, reason_size,
                       "snapshot_payload_authority_binding_incomplete");
    return false;
}

/* The seed-bundle capability is equivalent to transparent self-derivation.
 * Read its authority once and keep read completeness separate from trust. */
static bool snapshot_offer_transparent_self_derived(
    sqlite3 *db, bool hstar_known, int32_t hstar, bool *self_derived,
    char *reason, size_t reason_size)
{
    *self_derived = false;
    return hstar_known && coins_kv_read_tip_self_derived(
        db, hstar, self_derived, reason, reason_size);
}

/* Reads the three shielded-pool activation cursors; true only when all three
 * reads succeeded. Called under the caller's progress-store transaction. */
static bool snapshot_offer_read_activation_cursors(
    sqlite3 *db, int64_t *sprout_cursor, bool *sprout_found,
    int64_t *sapling_cursor, bool *sapling_found,
    int64_t *nullifier_cursor, bool *nullifier_found)
{
    return anchor_kv_activation_cursor(db, ANCHOR_POOL_SPROUT,
                                       sprout_cursor, sprout_found) &&
           anchor_kv_activation_cursor(db, ANCHOR_POOL_SAPLING,
                                       sapling_cursor, sapling_found) &&
           nullifier_kv_activation_cursor(db, nullifier_cursor,
                                          nullifier_found);
}

static void snapshot_offer_write_withhold_reason(
    bool hstar_known, bool transparent_self_derived,
    const char *transparent_reason, bool cursors_read,
    bool sprout_found, bool sapling_found, bool nullifier_found,
    char *reason, size_t reason_size)
{
    if (!hstar_known)
        (void)snprintf(reason, reason_size, "hstar_unavailable");
    else if (!transparent_self_derived)
        (void)snprintf(reason, reason_size, "transparent_%s",
                       transparent_reason[0] ? transparent_reason
                                             : "not_self_derived");
    else if (!cursors_read || !sprout_found || !sapling_found ||
             !nullifier_found)
        (void)snprintf(reason, reason_size,
                       "shielded_history_provenance_unknown");
    else
        (void)snprintf(reason, reason_size,
                       "shielded_history_incomplete");
}

struct replay_key {
    sqlite3 *db;
    uint64_t store_epoch, verification_epoch;
    int64_t total_changes, data_version;
    unsigned int pager_version;
    int32_t floor, verified_prefix;
};

struct replay_verdict {
    bool allowed;
    int32_t hstar;
    char reason[128];
};

static struct {
    struct replay_key key;
    struct replay_verdict verdict;
    bool valid;
} g_replay_cache;  /* guarded by progress_store_tx_lock */

static bool replay_key_read(sqlite3 *db, struct replay_key *key)
{
    if (!progress_store_read_data_version(&key->data_version,
                                          &key->pager_version))
        return false;
    key->db = db;
    key->store_epoch = progress_store_epoch();
    key->total_changes = sqlite3_total_changes64(db);
    key->floor = reducer_frontier_floor();
    key->verification_epoch =
        reducer_frontier_verification_state(db, &key->verified_prefix);
    return true;
}

static bool replay_key_equal(const struct replay_key *a,
                             const struct replay_key *b)
{
    return a->store_epoch == b->store_epoch && a->db == b->db &&
           a->total_changes == b->total_changes &&
           a->data_version == b->data_version &&
           a->pager_version == b->pager_version && a->floor == b->floor &&
           a->verification_epoch == b->verification_epoch &&
           a->verified_prefix == b->verified_prefix;
}

static bool replay_verdict_compute(sqlite3 *db, struct replay_verdict *verdict,
                                   int32_t *floor)
{
    int32_t hstar = -1;
    int32_t served_floor = -1;
    int64_t sprout_cursor = -1;
    int64_t sapling_cursor = -1;
    int64_t nullifier_cursor = -1;
    bool sprout_found = false;
    bool sapling_found = false;
    bool nullifier_found = false;
    char transparent_reason[96] = {0};

    bool frontier_reads_complete = false;
    bool hstar_known = reducer_frontier_compute_hstar_observed(
        db, &hstar, &served_floor, floor, &frontier_reads_complete);
    if (!frontier_reads_complete) {
        *verdict = (struct replay_verdict){
            .hstar = -1,
            .reason = "frontier_read_incomplete",
        };
        return false;
    }
    bool transparent_self_derived;
    bool transparent_read_ok = snapshot_offer_transparent_self_derived(
        db, hstar_known, hstar, &transparent_self_derived, transparent_reason,
        sizeof(transparent_reason));
    bool cursors_read = snapshot_offer_read_activation_cursors(
        db, &sprout_cursor, &sprout_found,
        &sapling_cursor, &sapling_found,
        &nullifier_cursor, &nullifier_found);
    verdict->allowed = cursors_read && boot_snapshot_offer_trust_policy(
        hstar_known, transparent_self_derived,
        sprout_found, sprout_cursor, sapling_found, sapling_cursor,
        nullifier_found, nullifier_cursor);
    if (!verdict->allowed) {
        snapshot_offer_write_withhold_reason(
            hstar_known, transparent_self_derived, transparent_reason,
            cursors_read, sprout_found, sapling_found, nullifier_found,
            verdict->reason, sizeof(verdict->reason));
    }
    verdict->hstar = verdict->allowed ? hstar : -1;
    return transparent_read_ok && cursors_read;
}

static bool replay_key_stable(sqlite3 *db, struct replay_key before,
                               struct replay_key *after, int32_t floor)
{
    if (!replay_key_read(db, after))
        return false;
    /* The fold can advance its own verified prefix. The reset epoch and
     * underlying database version still have to match. A failed fold may
     * leave the observed floor unset. */
    before.verified_prefix = after->verified_prefix;
    return (floor < 0 || floor == before.floor) && replay_key_equal(&before, after);
}

static struct replay_verdict replay_verdict_read(sqlite3 *db, bool use_cache)
{
    struct replay_verdict verdict = {0};
    if (!sqlite3_get_autocommit(db) || sqlite3_txn_state(db, "main") != SQLITE_TXN_NONE) {
        int32_t floor = -1;
        (void)replay_verdict_compute(db, &verdict, &floor);
        return verdict;
    }

    for (int attempt = 0; attempt < 2; attempt++) {
        struct replay_key before, after;
        if (!replay_key_read(db, &before))
            continue;
        if (use_cache && g_replay_cache.valid &&
            replay_key_equal(&before, &g_replay_cache.key))
            return g_replay_cache.verdict;

        int32_t floor = -1;
        bool read_ok = replay_verdict_compute(db, &verdict, &floor);
        if (!replay_key_stable(db, before, &after, floor)) {
            reducer_frontier_forget_verified_prefix(db);
            continue;
        }
        if (use_cache && read_ok) {
            g_replay_cache.key = after;
            g_replay_cache.verdict = verdict;
            g_replay_cache.valid = true;
        }
        return verdict;
    }

    return (struct replay_verdict){
        .hstar = -1,
        .reason = "state_changed_during_check",
    };
}

static bool snapshot_offer_state_has_replayed_history_at(int32_t *out_hstar,
                                                          char *reason,
                                                          size_t reason_size)
{
#ifdef ZCL_TESTING
    int override = snapshot_offer_trust_override_apply(out_hstar, reason,
                                                       reason_size);
    if (override >= 0)
        return override != 0;
#endif
    progress_store_tx_lock();
    sqlite3 *db = progress_store_db();
    if (!db) {
        progress_store_tx_unlock();
        if (reason && reason_size)
            (void)snprintf(reason, reason_size, "progress_store_unavailable");
        return false;
    }
    /* These callers can see a mutable RAM overlay or different log evidence. */
    bool use_cache = !coins_ram_writer_thread() &&
        !coins_ram_mint_drive_thread() && !mint_skip_crypto_get();
    struct replay_verdict verdict = replay_verdict_read(db, use_cache);
    progress_store_tx_unlock();
    if (!verdict.allowed && reason && reason_size)
        (void)snprintf(reason, reason_size, "%s", verdict.reason);
    if (out_hstar)
        *out_hstar = verdict.hstar;
    return verdict.allowed;
}

bool boot_block_swarm_state_can_serve(char *reason, size_t reason_size)
{
    return snapshot_offer_state_has_replayed_history_at(NULL, reason,
                                                         reason_size);
}

static bool snapshot_offer_state_is_sovereign_at(int32_t *out_hstar,
                                                  char *reason,
                                                  size_t reason_size)
{
    int32_t hstar = -1;
    if (!snapshot_offer_state_has_replayed_history_at(&hstar, reason,
                                                       reason_size)) {
        if (out_hstar)
            *out_hstar = -1;
        return false;
    }
    if (!snapshot_offer_payload_authority_is_bound(reason, reason_size)) {
        if (out_hstar)
            *out_hstar = -1;
        return false;
    }
    if (out_hstar)
        *out_hstar = hstar;
    return true;
}

bool boot_snapshot_offer_state_is_sovereign(char *reason,
                                             size_t reason_size)
{
    return snapshot_offer_state_is_sovereign_at(NULL, reason, reason_size);
}

bool boot_snapshot_offer_artifact_is_eligible(const char *datadir,
                                               char *reason,
                                               size_t reason_size)
{
    int32_t hstar = -1;
    if (!snapshot_offer_state_is_sovereign_at(&hstar, reason, reason_size))
        return false;
    struct zcl_result result = consensus_snapshot_export_artifact_check(
        datadir, hstar);
    if (!result.ok && reason && reason_size)
        (void)snprintf(reason, reason_size, "%s", result.message);
    return result.ok;
}

/* Export phase of the offer worker: resolves the sovereign block hash and
 * runs the bounded consensus-snapshot exporter, reporting either outcome. */
static void snapshot_offer_export_consensus_snapshot(const char *datadir,
                                                     int32_t sovereign_height)
{
    printf("Exporting consensus snapshot (no wallet data)...\n");
    uint8_t sovereign_hash[32] = {0};
    struct zcl_result export_result = ZCL_ERR(
        -1, "sovereign block hash unavailable at h=%d",
        sovereign_height);
    if (db_block_read_connected_hash(datadir, sovereign_height, sovereign_hash)) {
        export_result = consensus_snapshot_export_service_run_bound(
            datadir, sovereign_height, sovereign_hash);
    }
    if (export_result.ok) {
        file_controller_refresh_manifest();
        fs_server_refresh_manifest();
        printf("Consensus snapshot ready for file service\n");
    } else {
        printf("Consensus snapshot export skipped/failed (%s)\n",
               export_result.message);
    }
}

#ifdef ZCL_TESTING
static void (*g_offer_root_hook)(void);
void boot_snapshot_offer_test_root_hook(void (*hook)(void))
{
    g_offer_root_hook = hook;
}
#endif

/* Embed MMB root — replayed from leaf hash store via
 * mmb_append_hash(), guaranteeing identical merge logic
 * as mmb_prove() uses internally. */
static void snapshot_offer_embed_replayed_mmb_root(struct snapshot_offer *offer, const struct active_chain *chain)
{
    if (boot_mmb_leaf_store_available(chain) && g_mmb_leaf_store.num_leaves > 0) {
        const uint8_t (*lh)[32] = mmb_leaf_store_all(&g_mmb_leaf_store);
        /* Replay through the snapshot anchor.  Heights are zero-based,
         * so a snapshot at height H needs H+1 MMB leaves and a
         * FlyClient chain_length of H+1. */
        uint64_t replay_count = (uint64_t)offer->height + 1;
        if (g_mmb_leaf_store.num_leaves < replay_count) {
            printf("Fast sync: MMB leaf store short (%llu/%llu); "
                   "snapshot offer unavailable\n",
                   (unsigned long long)g_mmb_leaf_store.num_leaves,
                   (unsigned long long)replay_count);
            memset(offer->mmb_root, 0, 32);
        } else if (lh && replay_count > 0) {
            struct mmb replay;
            mmb_init(&replay);
            for (uint64_t i = 0; i < replay_count; i++)
                mmb_append_hash(&replay, lh[i]);
            mmb_root(&replay, offer->mmb_root);
            /* The replay is the last full read of the leaf map on this boot
             * (the offer service starts after the boot validation released
             * it once already); drop what it faulted before the map idles. */
            (void)mmb_leaf_store_release_residency(&g_mmb_leaf_store);
#ifdef ZCL_TESTING
            if (g_offer_root_hook) g_offer_root_hook();
#endif
            if (!boot_mmb_leaf_store_available(chain)) {
                memset(offer->mmb_root, 0, 32);
                return;
            }
            printf("Fast sync: MMB root at h=%d (%llu/%llu leaves, "
                   "%u peaks)\n", offer->height,
                   (unsigned long long)replay.num_leaves,
                   (unsigned long long)g_mmb_leaf_store.num_leaves,
                   replay.num_mountains);
        } else {
            memset(offer->mmb_root, 0, 32);
        }
    } else {
        memset(offer->mmb_root, 0, 32);
        printf("Fast sync: WARNING — no MMB leaf store\n");
    }
}

#ifdef ZCL_TESTING
void boot_snapshot_offer_test_embed_mmb(struct snapshot_offer *offer, const struct active_chain *chain)
{
    snapshot_offer_embed_replayed_mmb_root(offer, chain);
}
#endif

/* Pre-serializes the snapshot file through the node DB. False unless the file
 * hashes to the anchor: it is written apart from the anchor's read transaction,
 * and a mirror that moved between them has no offer to make. */
static bool snapshot_offer_prebuild_serving_snapshot(
    struct node_db *ndb, const char *datadir,
    const struct snapshot_offer_anchor *anchor, bool *serving_ready)
{
    uint8_t snap_sha3[32];
    uint64_t snap_n = 0;
    int64_t snap_buf_size = 0;

    if (fast_sync_prebuild_snapshot(datadir, boot_serialize_utxo_snapshot,
                                    ndb) <= 0 ||
        !fast_sync_get_snapshot_sha3(snap_sha3, &snap_n))
        return false;
    if (!snapshot_offer_anchor_check_payload(anchor, snap_sha3, snap_n).ok) {
        printf("Fast sync: snapshot moved past the anchor at h=%d, "
               "withholding the offer\n", anchor->height);
        fast_sync_reset_snapshot_cache();
        return false;
    }
    printf("Snapshot: %llu UTXOs, SHA3 from file\n",
           (unsigned long long)snap_n);
    *serving_ready = fast_sync_get_snapshot_buf(&snap_buf_size) != NULL &&
                     snap_buf_size > 0;
    return true;
}

/* The anchor names a block on the chain this node follows, not only one it
 * validated. A branch it has left can still have a row. */
static bool snapshot_offer_anchor_is_active(
    struct main_state *state, const struct snapshot_offer_anchor *anchor)
{
    bool active;

    zcl_mutex_lock(&state->cs_main);
    const struct block_index *bi =
        active_chain_at(&state->chain_active, anchor->height);
    active = bi && bi->phashBlock &&
             memcmp(bi->phashBlock->data, anchor->block_hash, 32) == 0;
    zcl_mutex_unlock(&state->cs_main);
    return active;
}

bool boot_snapshot_offer_build_from_mirror(struct node_db *ndb,
                                           struct main_state *state,
                                           const char *datadir,
                                           struct snapshot_offer *offer,
                                           bool *serving_ready)
{
    struct snapshot_offer_anchor anchor;
    struct zcl_result read;

    *serving_ready = false;
    if (!ndb || !ndb->open || !state)
        return false;
    read = snapshot_offer_anchor_read(ndb->path, &anchor);
    if (!read.ok) {
        printf("Fast sync: no offer from the mirror: %s\n", read.message);
        return false;
    }
    if (!snapshot_offer_anchor_is_active(state, &anchor)) {
        printf("Fast sync: mirror anchor h=%d is off the active chain\n",
               anchor.height);
        return false;
    }
    snapshot_offer_from_anchor(offer, &anchor);
    snapshot_offer_embed_replayed_mmb_root(offer, &state->chain_active);
    return snapshot_offer_prebuild_serving_snapshot(ndb, datadir, &anchor,
                                                    serving_ready);
}

/* True when the offer carries any non-zero byte in its root field. */
static bool snapshot_offer_has_mmb_root(const struct snapshot_offer *offer)
{
    for (size_t i = 0; i < sizeof(offer->mmb_root); i++) {
        if (offer->mmb_root[i] != 0)
            return true;
    }
    return false;
}

/* Publishes the offer, or states exactly why it is withheld. */
static void snapshot_offer_announce_publication(struct snapshot_offer *offer,
                                                bool have_mmb_root,
                                                bool snapshot_serving_ready)
{
    if (have_mmb_root && snapshot_serving_ready) {
        msg_processor_update_offer(offer);
        printf("Fast sync ready: h=%d, %llu UTXOs, MMB+MMR secured\n",
               offer->height, (unsigned long long)offer->num_utxos);
    } else if (have_mmb_root) {
        printf("Fast sync: snapshot offer withheld "
               "(disk-backed snapshot serving not enabled)\n");
    } else {
        printf("Fast sync: snapshot offer withheld (MMB root unavailable)\n");
    }
}

/* Chunk-manifest phase of the offer worker; no-op without file service. */
static void snapshot_offer_publish_chunk_manifest(const char *datadir,
                                                  bool file_service_enabled)
{
    if (!file_service_enabled)
        return;
    printf("Building chunk sync manifest...\n");
    struct sync_manifest chunk_manifest;
    memset(&chunk_manifest, 0, sizeof(chunk_manifest));
    if (fast_sync_build_manifest(datadir, &chunk_manifest)) {
        int32_t manifest_height = chunk_manifest.height;
        uint32_t num_chunks = chunk_manifest.num_chunks;
        uint64_t num_utxos = chunk_manifest.num_utxos;
        msg_processor_publish_manifest(&chunk_manifest);
        printf("Chunk manifest ready: h=%d, %u chunks (%llu UTXOs)\n",
               manifest_height, num_chunks,
               (unsigned long long)num_utxos);
    } else {
        printf("Chunk manifest: not available yet\n");
    }
}

static void *build_snapshot_offer_thread(void *arg)
{
    struct boot_svc_ctx *svc = arg;
    const char *datadir = svc ? svc->datadir : NULL;
    int64_t checkpoint = 0;

    if (!datadir || datadir[0] == '\0')
        goto done;

    offer_checkpoint(&checkpoint);

    bool file_service_enabled =
        svc && boot_profile_has_file_service(svc->app_ctx);

    wallet_history_provider_boot(svc, &checkpoint, offer_checkpoint);

    /* Fast-sync publishing is peer service work, not node liveness work.
     * The exporter, offer builder, pre-serialized snapshot, and manifests all
     * walk large live tables. During boot that competes with chain-evidence,
     * UTXO-mirror, and wallet durability writes, so the daily-driver default is
     * to skip it. Operators that intentionally run a snapshot supplier can opt
     * in after they are willing to spend those DB read locks on peer service. */
    if (!env_flag_enabled("ZCL_PUBLISH_FASTSYNC_ON_BOOT")) {
        printf("Fast sync snapshot publish skipped on boot "
               "(set ZCL_PUBLISH_FASTSYNC_ON_BOOT=1 to build offers)\n");
        (void)file_service_enabled;
        boot_try_publish_block_swarm(svc, datadir);
        goto done;
    }

    char trust_reason[128] = {0};
    int32_t sovereign_height = -1;
    if (!snapshot_offer_state_is_sovereign_at(&sovereign_height, trust_reason,
                                               sizeof(trust_reason))) {
        printf("Fast sync snapshot publish withheld: node trust state is "
               "not sovereign (%s)\n",
               trust_reason[0] ? trust_reason : "unknown");
        boot_try_publish_block_swarm(svc, datadir);
        goto done;
    }

    /* Sticky/global-sync: when enabled, any SOVEREIGN at-tip
     * z23 node may build and offer a snapshot, not only file-service
     * profile nodes. Assisted nodes were rejected above before export or
     * manifest construction. The
     * offer is still only PUBLISHED once a disk-backed serving buffer is ready
     * (see snapshot_serving_ready below), so this only widens who BUILDS,
     * never who falsely advertises.
     *
     * Cost: SQLite vacuum allocates transiently -- typically a few GB on
     * archival nodes, sub-second to a few seconds on healthy hosts. Operators
     * running a supplier can still opt out of the export phase by setting
     * ZCL_EXPORT_CONSENSUS_SNAPSHOT_ON_BOOT=0. */
    const char *export_snapshot =
        getenv("ZCL_EXPORT_CONSENSUS_SNAPSHOT_ON_BOOT");
    bool export_opt_out = export_snapshot &&
                          strcmp(export_snapshot, "0") == 0;
    /* Build on any profile unless explicitly opted out. */
    if (!export_opt_out) {
        snapshot_offer_export_consensus_snapshot(datadir,
                                                 sovereign_height);
    } else {
        printf("Consensus snapshot export skipped on boot "
               "(ZCL_EXPORT_CONSENSUS_SNAPSHOT_ON_BOOT=0 — opt-out)\n");
    }
    (void)file_service_enabled;

    offer_checkpoint(&checkpoint);

    printf("Building fast sync snapshot offer...\n");

    /* Pre-serialize the snapshot file and publish its SHA3 metadata. The legacy
     * zsnapshot offer is only advertised when an explicit bounded RAM serving
     * cache exists; otherwise peers should use the chunk/file manifests below. */
    struct snapshot_offer offer = {0};
    bool snapshot_serving_ready = false;
    if (boot_snapshot_offer_build_from_mirror(boot_node_db(svc), svc->state,
                                              datadir, &offer,
                                              &snapshot_serving_ready)) {
        bool have_mmb_root = snapshot_offer_has_mmb_root(&offer);
        snapshot_offer_announce_publication(&offer, have_mmb_root,
                                            snapshot_serving_ready);
    } else {
        printf("Fast sync: no snapshot available yet\n");
    }

    offer_checkpoint(&checkpoint);

    snapshot_offer_publish_chunk_manifest(datadir, file_service_enabled);

    offer_checkpoint(&checkpoint);
    boot_try_publish_block_swarm(svc, datadir);
    offer_checkpoint(&checkpoint);
done:
    boot_complete_worker_supervisor(&g_offer_sup_id);
    return NULL;
}
