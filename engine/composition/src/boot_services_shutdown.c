/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Graceful-shutdown pipeline for the runtime services boot_services.c
 * starts: staged, deadline-watched teardown (emergency coins flush ->
 * frontend -> network quiesce -> runtime persist -> durability marker ->
 * best-effort release). Split from boot_services.c along the
 * app_shutdown_svc seam. */
#include "config/boot_internal.h"
#include "boot_timing_marks_internal.h"
#include "config/boot_rpc_retry.h"
#include "config/boot_background_workers.h"
#include "config/boot_snapshot_offer.h"
#include "config/boot_shutdown_marker.h"
#include "config/boot_fast_restart.h"
#include "config/boot_loop_guard.h"
#include "config/db_service.h"
#include "config/runtime.h"
#include "util/shutdown_stagewatch.h"
#include "util/supervisor.h"
#include "util/thread_registry.h"
#include "util/log_macros.h"
#include "health/heartbeat.h"
#include "controllers/wallet_private_broadcast.h"
#include "supervisors/self_heal.h"
#include "services/node_db_catchup_service.h"
#include "services/sync_monitor.h"
#include "supervisors/staged_sync_supervisor.h"
#include "services/block_index_loader.h"
#include "services/block_index_flat_anchor.h"
#include "services/chain_evidence_authority_service.h"
#include "controllers/blockchain_controller.h"
#include "controllers/diagnostics_controller.h"
#include "controllers/network_controller.h"
#include "event/event.h"
#include "net/msgprocessor.h"
#include "net/tor_integration.h"
#include "net/onion_service.h"
#include "validation/process_block.h"
#include "validation/process_block_invalidate.h"
#include "validation/txmempool.h"
#include "validation/main_state.h"
#include "wallet/wallet.h"
#include "sapling/params_init.h"
#include "keys/pubkey.h"
#include "storage/txdb.h"
#include "storage/coins_view_sqlite.h"
#include "storage/progress_store.h"
#include "storage/disk_block_io.h"
#include "storage/block_index_projection.h"
#include "coins/utxo_commitment.h"
#include "coins/coins_view.h"
#include "kernel/service_kernel.h"
#include "models/database.h"
#include <signal.h>
#include <stdio.h>
#include <stdatomic.h>
#include <unistd.h>

/* Append the parked chain-evidence maintenance run's tid (if one is still in
 * flight) to an exclusion list the caller sized for it. */
static size_t shutdown_exclude_parked_maint(pthread_t *excluded, size_t count)
{
    pthread_t parked;
    if (chain_evidence_maintain_parked_tid(&parked))
        excluded[count++] = parked;
    return count;
}

static void shutdown_stop_frontend_services(struct boot_svc_ctx *svc)
{
    printf("[shutdown] stopping remote commands, the block explorer, and Tor services\n");
    boot_frontend_async_stop(); /* join the start thread before the kernel stops */
    boot_rpc_retry_disarm(&svc->frontend_kernel);
    zcl_service_kernel_stop_all(&svc->frontend_kernel);
    boot_rpc_http_stop_if_running();
    boot_configure_frontend_rpc(NULL);
    /* No frontend RPC can retain this boot-owned pointer after shutdown. */
    rpc_blockchain_set_ballot_catalog_pin(NULL);
    printf("[shutdown] remote commands, the block explorer, and Tor services stopped\n");
}

/* One indented shutdown sub-stage line, same shape as the [boot] sub-marks. */
static int64_t shutdown_submark_ex(const char *name, int64_t since,
                                   const char *suffix)
{
    int64_t ms = boot_clock_ms() - since;
    printf("[shutdown]   %-28s %lldms%s\n", name, (long long)ms, suffix);
    return boot_clock_ms();
}

int64_t shutdown_submark(const char *name, int64_t since)
{
    return shutdown_submark_ex(name, since, "");
}

/* flat_save also reports which save path ran and how many bytes it wrote. */
static void shutdown_flat_save_mark(int64_t since)
{
    const char *path = "none"; uint64_t bytes = 0;
    char suffix[96] = "";
    if (block_index_flat_last_save_stats(&path, &bytes))
        snprintf(suffix, sizeof(suffix), " path=%s rewritten_bytes=%llu",
                 path, (unsigned long long)bytes);
    (void)shutdown_submark_ex("shutdown.flat_save", since, suffix);
}

/* Bind the saved flat snapshot to the projection and time it with the row
 * count and throughput (rows/s). */
static void shutdown_bind_saved_flat_timed(
    block_index_projection_t *bip, const struct block_index_flat_identity *id,
    struct main_state *state)
{
    int64_t t0 = boot_clock_ms();
    bool bound = block_index_projection_bind_saved_flat_state(bip, id, state);
    int64_t ms = boot_clock_ms() - t0;
    printf("[shutdown]   %-28s %lldms rows=%llu checked=%llu rows/s=%llu "
           "threads=%u\n", "shutdown.flat_bind", (long long)ms,
           (unsigned long long)id->row_count,
           (unsigned long long)block_index_projection_last_bind_rows(bip),
           (unsigned long long)(ms > 0
               ? id->row_count * 1000ULL / (uint64_t)ms : id->row_count),
           block_index_projection_last_bind_threads(bip));
    if (!bound)
        LOG_WARN("shutdown", "Could not match the saved block index to the database; "
                 "the next startup will check its integrity with a full scan. This may take longer.");
}

/* PASSIVE checkpoint right after the flat bind, so the TRUNCATE in the later
 * projection close copies little. Timed; a BUSY result is logged by the call. */
static void shutdown_wal_passive_timed(block_index_projection_t *bip)
{
    int64_t t0 = boot_clock_ms();
    (void)block_index_projection_checkpoint_passive(bip);
    (void)shutdown_submark("shutdown.wal_passive", t0);
}

struct shutdown_flat_confirm {
    bool confirmed;
    int64_t row_count;
};

/* NULL when the saved flat file may receive an arena sidecar. */
static const char *shutdown_arena_skip_reason(
    bool have, const struct fast_restart_shutdown_facts *held,
    int64_t row_count)
{
    if (!have)
        return "peek failed";
    if (held->tip_height < 0 || held->tip_height > INT32_MAX)
        return "tip out of range";
    if (held->block_index_count != row_count)
        return "row count mismatch";
    return NULL;
}

/* Matching saves go through arena persist (its failure path unlinks a bad
 * sidecar). Peek failure, a tip outside int32, or a count that is not the
 * saved row count skips persist and drops any sidecar already on disk. */
static void shutdown_arena_after_confirmed_save(
    struct boot_svc_ctx *svc,
    const struct block_index_flat_identity *identity,
    int64_t row_count)
{
    struct fast_restart_shutdown_facts held;
    int64_t t_arena = boot_clock_ms();
    bool have = boot_shutdown_marker_peek_held_fast_restart(&held);
    const char *skip = shutdown_arena_skip_reason(have, &held, row_count);
    if (skip) {
        LOG_WARN("shutdown", "arena persist skipped: %s", skip);
        block_index_arena_sidecar_remove(svc->datadir);
        return;
    }
    (void)block_index_arena_persist(
        svc->datadir, svc->state, identity,
        (int32_t)held.tip_height, held.tip_hash, /*live_boot=*/false);
    (void)shutdown_submark("shutdown.arena_persist", t_arena);
}

#ifdef ZCL_TESTING
void boot_test_shutdown_arena_gate(struct boot_svc_ctx *svc,
    const struct block_index_flat_identity *identity, int64_t row_count)
{
    shutdown_arena_after_confirmed_save(svc, identity, row_count);
}
#endif

static struct shutdown_flat_confirm shutdown_persist_fast_restart_state(
    struct boot_svc_ctx *svc)
{
    struct shutdown_flat_confirm out = {.confirmed = false, .row_count = -1};
    printf("[shutdown] persisting fast restart state\n");
    /* >1 not >1000: persist small reducer chains (regtest generate) too, else the map restores empty and the finalized-tip seed no-op's (getblockcount=0). */
    if (svc->state->map_block_index.size > 1) {
        printf("Saving block index flat file (%zu entries)...\n",
               svc->state->map_block_index.size);
        block_index_projection_t *bip = block_index_projection_singleton();
        struct block_index_flat_identity identity;
        int64_t t_sub = boot_clock_ms();
        uint64_t covered = bip ? block_index_projection_catch_up(bip) : 0;
        t_sub = shutdown_submark("shutdown.projection_catch_up", t_sub);
        struct zcl_result saved = save_block_index_flat_identity(
            svc->datadir, svc->state, &identity);
        shutdown_flat_save_mark(t_sub);
        if (saved.ok && identity.row_count <= (uint64_t)INT64_MAX) {
            out.confirmed = true;
            out.row_count = (int64_t)identity.row_count;
            shutdown_arena_after_confirmed_save(svc, &identity, out.row_count);
        } else {
            block_index_arena_sidecar_remove(svc->datadir);
        }
        if (bip && covered == UINT64_MAX)
            LOG_WARN("shutdown", "projection catch-up failed; flat saved "
                     "without binding so next boot uses the full scan");
        if (saved.ok && bip && covered != UINT64_MAX) {
            shutdown_bind_saved_flat_timed(bip, &identity, svc->state);
            shutdown_wal_passive_timed(bip);
        }
    }
    printf("[shutdown] fast restart state persisted\n");
    return out;
}

static bool shutdown_flush_coins_to_sqlite(struct boot_svc_ctx *svc,
                                           const char *label)
{
    const char *flush_label = label ? label : "shutdown";
    if (!svc || !svc->coins_sqlite || !svc->coins_tip) {
        LOG_WARN("shutdown",
                 "%s coins flush skipped: svc=%p coins_sqlite=%p "
                 "coins_tip=%p",
                 flush_label, (void *)svc,
                 svc ? (void *)svc->coins_sqlite : NULL,
                 svc ? (void *)svc->coins_tip : NULL);
        return false;
    }

    bool ok = coins_view_sqlite_batch_write( // one-write-path-ok:shutdown-single-writer
        svc->coins_sqlite, &svc->coins_tip->cache_coins,
        &svc->coins_tip->hash_block, &svc->coins_tip->commitment);
    if (!ok) {
        LOG_WARN("shutdown",
                 "%s coins flush failed; retaining %zu dirty entries",
                 flush_label, svc->coins_tip->cache_coins.size);
        return false;
    }

    coins_map_free(&svc->coins_tip->cache_coins);
    coins_map_init(&svc->coins_tip->cache_coins);
    utxo_commitment_init(&svc->coins_tip->commitment);
    return true;
}

static bool shutdown_quiesce_network_and_flush_coins(struct boot_svc_ctx *svc,
                                                     bool diagnostics_drained)
{
    /* Drain disk-completion callbacks admitted before the registration clear
     * so no callback outlives the lifetime boundary of its consumer context.
     * The wait releases the storage hook mutex and never invokes a callback
     * while holding it. */
    disk_block_io_quiesce_have_data_hook();
    printf("[shutdown] disk-completion hook drained\n");

    /* LIFETIME RULE: no thread that can dereference connman may still run
     * when connman_free() runs. The self-heal condition runner is one: its
     * remedies reach connman through sync_monitor_connman() and one
     * (connman_kick_onion_seeds) blocks up to 60 s in a Tor fetch, then
     * saves the addrman. Signal it now (non-blocking) so it winds down while
     * the flush below runs; it is joined before connman_join(). */
    self_heal_request_stop();

    /* Stop P2P entrypoints before flush; any in-flight reducer sees
     * g_shutdown_requested and returns before mutating coins further. */
    printf("[shutdown] stopping network services\n");
    zcl_service_kernel_stop_all(&svc->network_kernel);
    printf("[shutdown] joining replay service\n");
    boot_join_replay_service(svc);
    msg_processor_stop_block_intake(svc->msg_processor);

    /* The message thread is finishing its current iteration; reducer
     * activation already handles shutdown persistence. */
    printf("Flushing coins cache to SQLite...\n");
    if (shutdown_flush_coins_to_sqlite(svc, "network-quiesce")) {
        printf("Coins cache flushed.\n");
    } else {
        fprintf(stderr, "WARNING: Coins cache flush FAILED during shutdown!\n");
    }
    /* Join the self-heal runner BEFORE connman_join()/connman_free(). The
     * coins flush above does not depend on it; main_state and the progress
     * store are still live, so it still cannot outlive them. */
    self_heal_stop();
    /* Now join threads — safe, coins already persisted */
    printf("[shutdown] joining connman threads\n");
    connman_join(svc->connman);
    /* Revoke the globally published diagnostics/RPC handle before destroying
     * connman.  The diagnostics worker is already joined, but this makes any
     * late read fail closed instead of retaining a stale process-lifetime
     * pointer. */
    rpc_net_set_connman(NULL);
    /* Same for the condition-engine handle (sync_monitor_connman()), read by
     * conditions, catchup cadence, mesh sampling and network monitor. */
    sync_monitor_clear_connman();
    /* connman is joined but deliberately NOT freed here: the supervisor
     * (sticky escalator, net supervisor children) and other runtime workers
     * still run until the worker-drain stage and can read it. It is freed in
     * shutdown_release_owned_resources(), after every such thread is joined. */

    /* Final flush in case message thread connected blocks before exit. */
    bool final_flush_ok = shutdown_flush_coins_to_sqlite(svc, "final");
    /* The FLUSH above is unconditional -- durability never waits on a
     * diagnostics capture. The CLOSE below is not: an undrained capture is
     * still an owned reader of these views, exactly as it is of connman.
     * Closing under a live reader is a use-after-free. */
    if (diagnostics_drained) {
        coins_view_cache_free(svc->coins_tip);
        coins_view_sqlite_close(svc->coins_sqlite);
    } else {
        printf("[shutdown] coins views retained: an undrained diagnostics "
               "capture still owns them\n");
    }

    /* Close cached block file handles */
    disk_block_io_close_cache();
    printf("[shutdown] network quiesced and coins closed\n");
    return final_flush_ok;
}

/* Bound on a chain-evidence maintenance run at shutdown. A run parked longer
 * is behind a stalled node.db read; shutdown then keeps node.db and owned
 * state open instead of waiting on the disk (see readers_drained). */
#define SHUTDOWN_CEC_MAINT_WAIT_MS 10000

/* Returns false when a chain-evidence maintenance run is still parked, so
 * node.db and owned state must stay open. */
static bool shutdown_stop_runtime_and_drain_workers(struct boot_svc_ctx *svc)
{
    printf("[shutdown] stopping runtime services\n");
    /* Signal the NAT probe worker FIRST (non-blocking): a worker sitting in
     * its renewal wait wakes immediately and can be finishing its exit
     * while the stops below run. Its join is with the other runtime
     * workers below — an in-flight probe cannot be cancelled (nat.c has no
     * cancel seam) but is bounded by its per-socket timeouts (~25 s worst
     * case), which the join waits out rather than detaching. Skipped when
     * boot never initialized the worker (-private-listeners or
     * -no-portmap): its mutex and condvar were never made; the join below
     * self-guards on the worker's `started` flag. */
    if (svc->nat_worker_ready) {
        peer_strategy_worker_stop(&svc->nat_probe_worker);
        svc->nat_worker_ready = false;
    }
    /* The heartbeat sweeper owns periodic callbacks into runtime services,
     * including node-health collection. It does not poll the registry's
     * global shutdown flag because health_stop() is its explicit lifecycle
     * boundary. Stop and join it while the supervisor and node DB are still
     * live; otherwise a periodic health callback can race the DB close below
     * and dereference closed runtime state. */
    health_stop();
    /* Stop + join the self-heal condition runner FIRST, while main_state and
     * the progress store are still live: the runner dereferences both inside a
     * condition tick, so it must never outlive them (they are freed in
     * shutdown_release_owned_resources). It was already joined in the
     * network-quiesce stage (before connman_free); this idempotent call only
     * covers paths that skip that stage. */
    self_heal_stop();
    /* The wallet private-broadcast ticker is caller-joined (not registry-owned);
     * join it before the registry drain and before the node DB closes. */
    wallet_private_broadcast_stop();
    /* The sweeper (health_stop above) was the last periodic
     * node_health_collect caller (RPC and diagnostics stopped earlier). Stop
     * the chain-evidence maintenance helper it fed. A run parked behind
     * node.db or CSR still holds raw pointers to both, so a false here keeps
     * them open downstream. */
    bool maint_drained = chain_evidence_maintain_stop(SHUTDOWN_CEC_MAINT_WAIT_MS);
    if (!maint_drained)
        fprintf(stderr,
                "[shutdown] chain-evidence maintenance run still parked after "
                "%d ms; node.db and owned state retained\n",
                SHUTDOWN_CEC_MAINT_WAIT_MS);
    zcl_service_kernel_stop_all(&svc->runtime_kernel);
    /* The base service kernel currently owns mempool_limits. Its stop hook is
     * the only authority that sets zcl_mempool_lim's stop token, so it must run
     * before the generic registry join below. More generally, service kernels
     * stop their consumers while DB/progress dependencies are still live; the
     * registry then verifies ownership instead of trying to invent a stop
     * protocol for an otherwise-running service. */
    zcl_service_kernel_stop_all(&svc->service_kernel);
    /* Stop the supervisor AFTER runtime services so any stall-detection
     * callbacks they emit at teardown are still delivered. */
    supervisor_stop();
    /* The supervisor is now joined, so no stage callback can be in flight.
     * Quiesce the staged-sync pipeline while progress storage, node.db, and
     * main_state are still valid. In particular validate_headers owns the
     * vh.worker pool: deferring this call until after thread_registry_join_all
     * makes shutdown wait on workers that have not yet been told to stop. */
    staged_sync_supervisor_shutdown_stages();
    printf("[shutdown] joining runtime workers\n");
    peer_strategy_worker_join(&svc->nat_probe_worker);
    boot_join_address_backfill_service(svc);
    boot_join_hodl_history_service(svc);
    boot_join_tx_index_service(svc);
    boot_join_offer_service(svc);
    boot_join_projection_backfill_service(svc);
    boot_join_catchup_service(svc);
    /* Warm-up opens projection stores: join it before anything can close them. */
    boot_projection_warmup_stop();

    /* Diagnostic timeout first, then retain ownership until every remaining
     * CONSUMER exits. The DB worker/checkpointer are dependency providers for
     * the persistence stage below, so joining them here creates a lifecycle
     * cycle: the registry waits for zcl_db_worker, but db_service_stop() cannot
     * signal that worker until after the final queued flush/checkpoint. Exclude
     * those exact pthread identities (not names), drain every consumer with
     * dependencies live, then let shutdown_persist_runtime_state() stop the DB
     * provider and run a final all-thread ownership audit. */
    pthread_t db_threads[3];
    size_t db_thread_count = 0;
    if (svc->db_service) {
        if (svc->db_service->worker_started)
            db_threads[db_thread_count++] = svc->db_service->worker_thread;
        if (svc->db_service->ckpt_started)
            db_threads[db_thread_count++] = svc->db_service->ckpt_thread;
    }
    /* A maintenance run that did not drain is parked behind node.db or CSR
     * and is registry-registered: joining it here would wait on the stalled
     * disk and defeat the bounded stop above. Exclude it exactly like the DB
     * tids; node.db stays retained for it. */
    if (!maint_drained)
        db_thread_count = shutdown_exclude_parked_maint(
            db_threads, db_thread_count);
    int stragglers = thread_registry_join_all_except(
        2, db_threads, db_thread_count);
    if (stragglers > 0) {
        fprintf(stderr,
                "[shutdown] %d worker(s) exceeded their join budget; "
                "waiting with dependencies retained\n",
                stragglers);
        thread_registry_join_all_owned_except(db_threads, db_thread_count);
    }
    printf("[shutdown] runtime consumers drained; DB provider retained\n");
    return maint_drained;
}

/* progress.kv may have run synchronous=OFF during IBD. Restore its safe
 * mode and prove its WAL checkpoint before closing the handle. */
static void shutdown_persist_progress_store(bool *ok)
{
    if (progress_store_db()) {
        if (!progress_store_set_sync_mode(false))
            *ok = false;
        if (!progress_store_checkpoint())
            *ok = false;
        progress_store_close();
    }
}

/* node.db durability barrier and gated close: flush, mempool save,
 * synchronous=FULL, WAL checkpoint; the handle itself is closed only when
 * no undrained diagnostics capture may still be reading it. */
static void shutdown_persist_node_db(struct boot_svc_ctx *svc,
                                     bool diagnostics_drained, bool *ok)
{
    if (svc->node_db->open) {
        /* A catchup pass that yielded inside another writer's transaction
         * owes the turbo-mode restore (synchronous, index rebuild). */
        if (!node_db_catchup_service_restore_owed(svc->node_db))
            LOG_WARN("shutdown", "catchup turbo restore still owed at shutdown");
        if (!db_service_flush_write(svc->db_service))
            *ok = false;
        node_db_sync_mempool_save(svc->node_db, svc->mempool);
        /* IBD paths may have selected synchronous=OFF. The last authoritative
         * commit and checkpoint must run behind SQLite's strongest barrier. */
        if (!db_service_exec_write(svc->db_service,
                                   "PRAGMA synchronous=FULL"))
            *ok = false;
        if (db_service_wal_checkpoint_shutdown(svc->db_service))
            printf("[shutdown] WAL checkpoint complete\n");
        else {
            fprintf(stderr, "[shutdown] WAL checkpoint failed or left "
                    "node.db-wal non-empty\n");
            *ok = false;
        }
        /* Flush, PRAGMA and checkpoint above are unconditional: they are
         * durability. Only the close is gated: app_runtime_node_db() hands
         * this handle to diagnostics dumpers, and node_db_close() flips
         * ndb->open and calls sqlite3_close() with no lock, so closing while
         * an undrained capture is inside a dumper races that reader. */
        if (diagnostics_drained) {
            if (!db_service_close_write(svc->db_service))
                *ok = false;
        } else {
            printf("[shutdown] node.db handle retained: an undrained "
                   "diagnostics capture may still be reading it\n");
        }
    }
}

/* True only after the runtime-persist peer-state save succeeded; the release
 * step clears connman's datadir (suppressing connman_free's own save) solely
 * then. False (the default) lets connman_free save as before. */
static bool g_peer_state_saved;

/* The runtime-persist peer-state save. Returns whether it succeeded (a NULL
 * connman has nothing to save and counts as success); a failure is logged. */
bool shutdown_save_peer_state(struct connman *cm)
{
    if (!cm || connman_save_addrman(cm))
        return true;
    LOG_WARN("shutdown", "peer state save (banlist, peers.dat, anchors) "
             "failed before the clean marker; connman_free will retry");
    return false;
}

/* Called just before connman_free: after a successful save, clear the
 * datadir so connman_free does not repeat the fsync-heavy save in the
 * cuttable stage; after a failed one leave it set so connman_free retries. */
void shutdown_peer_state_before_free(struct connman *cm, bool saved)
{
    if (saved)
        cm->datadir = NULL;
}

static bool shutdown_persist_runtime_state(struct boot_svc_ctx *svc,
                                          bool diagnostics_drained)
{
    bool ok = true;

    /* Peer state (banlist incl. its debounced tail, peers.dat + sidecar,
     * anchors.dat) is durable operator state: save it here, in the
     * durability-critical stage that precedes the clean marker. connman_free
     * used to be its only saver, inside release-resources, a stage the
     * watchdog may cut under load. Every connman thread is joined by now and
     * the handles are still live.
     *
     * DELIBERATE: a failed save does NOT clear `ok` and so never blocks the
     * clean marker. That marker attests chain, wallet and node.db durability;
     * an unclean marker only triggers recovery work that cannot help
     * peers.dat. Peer state is best-effort by design (see the anchors comment
     * in connman_save_addrman). A failure is logged and remembered so the
     * release step leaves connman_free to retry the save. */
    g_peer_state_saved = shutdown_save_peer_state(svc->connman);

    rpc_blockchain_mmr_save(boot_node_db(svc));
    rpc_blockchain_mmb_save(boot_node_db(svc));
    rpc_blockchain_commitment_mmr_save(boot_node_db(svc));

    /* block_index.bin is intentionally published only after the clean marker,
     * when node.db has already closed. Retain its one complete, hash-bound
     * checkpoint header now so that durability ordering does not strip the
     * Equihash solution from the swarm bootstrap artifact. */
    struct zcl_result anchor = block_index_flat_anchor_prepare(svc->state);
    if (!anchor.ok)
        LOG_WARN("shutdown", "flat anchor prepare failed: %s", anchor.message);

    if (svc->block_tree_open) {
        block_tree_db_close(svc->block_tree);
        svc->block_tree_open = false;
    }

    if (svc->wallet_sqlite->open) {
        struct zcl_result wallet_flush =
            wallet_sqlite_flush_r(svc->wallet_sqlite, svc->wallet);
        if (!wallet_flush.ok) {
            LOG_WARN("shutdown", "wallet flush failed: code=%d message=%s",
                     wallet_flush.code,
                     wallet_flush.message[0] ? wallet_flush.message
                                             : "unspecified");
            ok = false;
        }
        wallet_sqlite_close(svc->wallet_sqlite);
    }
    boot_wallet_db_separate_shutdown();

    shutdown_persist_progress_store(&ok);
    if (diagnostics_drained) app_runtime_close_mesh_db();
    shutdown_persist_node_db(svc, diagnostics_drained, &ok);
    printf("[shutdown] stopping DB provider kernel\n");
    boot_stop_db_service_kernel();

    /* db_service_stop() has now signalled and joined the only intentionally
     * excluded provider threads. No registered thread may survive the final
     * durability barrier or observe the resource-release phase. */
    /* A maintenance run still parked behind node.db (shutdown retained node.db
     * for it) is excluded from the join, or this stage would wait on the
     * stalled disk; the audit below still reports it live. */
    pthread_t parked_threads[1];
    size_t parked_count =
        shutdown_exclude_parked_maint(parked_threads, 0);
    int stragglers = thread_registry_join_all_except(
        2, parked_threads, parked_count);
    if (stragglers > 0) {
        fprintf(stderr,
                "[shutdown] %d final worker(s) exceeded their join budget; "
                "retaining ownership before durability\n",
                stragglers);
        thread_registry_join_all_owned_except(parked_threads, parked_count);
    }
    int live_threads = thread_registry_live_count();
    int unreaped_threads = thread_registry_unreaped_count();
    if (live_threads != 0 || unreaped_threads != 0) {
        fprintf(stderr,
                "[shutdown] final worker ownership audit failed: "
                "live=%d unreaped=%d\n",
                live_threads, unreaped_threads);
        ok = false;
    }
    printf("[shutdown] runtime state persisted\n");
    return ok;
}

static void shutdown_release_owned_resources(struct boot_svc_ctx *svc,
                                             bool diagnostics_drained)
{
    printf("[shutdown] releasing owned resources\n");
    /* Revoking the published runtime handle is fail-CLOSED, so it happens
     * either way; everything below it is destructive. The one reader that may
     * still be live is an undrained diagnostics capture (debug_bundle_shutdown
     * returned false), and every reset/free below is state its dumpers read —
     * so retain it all instead. Durability is already secured by now, so
     * retaining costs nothing but address space in a process that _exit()s
     * within milliseconds. */
    app_runtime_set_current(NULL);
    if (!diagnostics_drained) {
        printf("[shutdown] owned resources RETAINED: a diagnostics capture "
               "did not drain\n");
        return;
    }
    int64_t t = boot_clock_ms();
    zcl_service_kernel_reset(&svc->frontend_kernel);
    t = shutdown_submark("release.kernel_frontend", t);
    zcl_service_kernel_reset(&svc->runtime_kernel);
    t = shutdown_submark("release.kernel_runtime", t);
    zcl_service_kernel_reset(&svc->network_kernel);
    t = shutdown_submark("release.kernel_network", t);
    zcl_service_kernel_reset(&svc->service_kernel);
    t = shutdown_submark("release.kernel_service", t);
    /* LIFETIME RULE: connman is freed only after every thread that can reach
     * it or its addrman is joined: the maintenance kernel (network crawler,
     * network monitor) in boot_stop_platform_services before app_shutdown_svc,
     * the network kernel and connman_join in network-quiesce, the self-heal
     * runner, supervisor (sticky escalator, net supervisor children) and the
     * thread registry in worker-drain / runtime-persist. An undrained
     * diagnostics capture returned early above and keeps it. */
    /* Peer state was saved before the clean marker (runtime-persist).
     * connman_save_addrman returns at once without a datadir, so this keeps
     * connman_free from repeating that fsync-heavy save in the cuttable
     * stage. Every thread that read the field is joined. */
    shutdown_peer_state_before_free(svc->connman, g_peer_state_saved);
    connman_free(svc->connman);
    t = shutdown_submark("release.connman_free", t);
    printf("[shutdown] connman stopped\n");
    /* Stages were quiesced before persistence and the final registry join;
     * the state they read can now go. proof_validate uses the Sapling params. */
    wallet_free(svc->wallet);
    t = shutdown_submark("release.wallet_free", t);
    tx_mempool_free(svc->mempool);
    t = shutdown_submark("release.mempool_free", t);
    main_state_free(svc->state);
    t = shutdown_submark("release.main_state_free", t);
    sapling_free_params();
    t = shutdown_submark("release.sapling_params", t);
    boot_stop_projection_storage();
    t = shutdown_submark("release.projections", t);

    ecc_verify_destroy();
    ecc_stop();
    (void)shutdown_submark("release.ecc_stop", t);
    printf("[shutdown] owned resources released\n");
}

/* Pure clean-marker gate: only the durability barrier decides. See
 * boot_internal.h — abandoning a diagnostics capture retains owned readers
 * but must never cost the next boot its quick_check. */
bool shutdown_clean_marker_permitted(bool durability_ok,
                                     bool diagnostics_drained)
{
    (void)diagnostics_drained;
    return durability_ok;
}

/* Pure gate consulted by the offline-worker-drain deadline (pure; unit-
 * tested in test_debug_bundle). A completed one-shot (-mint-anchor /
 * -full-fold) already fsyncs its bundle and WAL-checkpoints node.db BEFORE
 * app_shutdown_offline is ever called (boot_mint_anchor.c's pre-export
 * durability restore; boot_mint_anchor_bundle_export.c's atomic publish), so
 * if that stage's deadline still fires (e.g. an unrelated straggler worker),
 * it must be treated as an already-durable, truthful success rather than a
 * false failure. False (the default, non-one-shot offline path) leaves the
 * existing pre-durability handling unchanged. */
bool boot_offline_shutdown_durable_already(bool one_shot_output_durable)
{
    return one_shot_output_durable;
}

/* app_shutdown_offline's call site: arms the offline-worker-drain deadline
 * (never skipped — a genuinely wedged worker must still be
 * bounded), and records the durable-already gate so a fired deadline on
 * THIS stage is decided as an already-durable success (shutdown_stagewatch_
 * set_stage_durable_override), never a global durability override for any
 * later stage. */
void boot_offline_arm_worker_drain_stage(bool output_already_durable)
{
    shutdown_stagewatch_enter("offline-worker-drain", 15, false, true);
    shutdown_stagewatch_set_stage_durable_override(
        boot_offline_shutdown_durable_already(output_already_durable));
}

void app_shutdown_svc(struct boot_svc_ctx *svc)
{
    extern volatile sig_atomic_t g_shutdown_requested;

    /* Per-stage deadlines (shutdown_stagewatch_enter below): each stage is
     * timed + budgeted, a fired deadline names its stage, and a datadir
     * receipt records the verdict so a forced-but-durable stop is not
     * reported as failure. See util/shutdown_stagewatch.h. */
    shutdown_stagewatch_begin(svc->datadir);
    boot_loop_guard_note_shutdown_intent();   /* exit-reason breadcrumb */

    atomic_store(svc->running, false);
    process_block_set_gap_fill_kick(NULL, NULL);
    disk_block_io_set_have_data_hook(NULL, NULL);
    process_block_set_mempool_restore_hook(NULL, NULL);
    process_block_set_tip_publication_hooks(NULL, NULL, NULL);
    g_shutdown_requested = 1;
    thread_registry_request_shutdown();
    /* Stop the block-body read-ahead worker before main_state teardown (it
     * reads active_chain_at + preads blk*.dat). Idempotent + safe if never
     * started. */
    boot_block_prefetch_stop();
    /* Stop the proof pre-verification pool before main_state teardown (its
     * workers read active_chain_at + block bodies). Idempotent; belt and
     * braces, since proof_validate_stage_shutdown also stops it. */
    boot_pv_lookahead_stop();
    /* Same for the script pre-verification pool (also stopped by
     * script_validate_stage_shutdown). */
    boot_sv_lookahead_stop();
    event_emitf(EV_NODE_SHUTDOWN, 0, "graceful");
    event_async_stop();

    printf("Shutting down...\n");

    /* Emergency coins flush FIRST — minimize UTXO loss window.
     * SIGKILL from OOM killer / systemd timeout can arrive at any time
     * during shutdown. Flushing coins before anything else ensures the
     * UTXO state is safe even if the rest of shutdown is interrupted.
     * Durability-critical: a fired deadline grants a grace, never a skip. */
    shutdown_stagewatch_enter("emergency-coins-flush", 30, true, true);
    if (svc->coins_tip) {
        printf("Emergency coins flush...\n");
        (void)shutdown_flush_coins_to_sqlite(svc, "emergency");
        printf("Emergency flush done.\n");
    }

    /* Debug capture is an owned reader of connman, node.db and main_state.
     * Revoke new automatic AND RPC captures, then wait — inside a BOUNDED
     * budget — for every active capture before the first dumper dependency is
     * quiesced.
     *
     * A capture that does not drain is never detached and nothing it reads
     * is freed (see the diagnostics_drained guards in
     * shutdown_quiesce_network_and_flush_coins and
     * shutdown_release_owned_resources). A blocked dumper must not cost the
     * node its durability, so shutdown logs loudly and continues. */
    shutdown_stagewatch_enter("diagnostics-drain", 60, false, true);
    bool diagnostics_drained = diagnostics_controller_shutdown();
    if (!diagnostics_drained)
        fprintf(stderr,
                "[shutdown] diagnostics capture did not drain inside its "
                "budget; retaining every dependency it reads and continuing "
                "to durability\n");

    /* Detach hot path observers from the feeder while
     * the network is still draining. New block_msg arrivals between
     * here and quiesce will short-circuit at the global hook. */

    shutdown_stagewatch_enter("frontend-stop", 15, false, true);
    shutdown_stop_frontend_services(svc);
    /* Discovery waits are interruptible; the 120s diagnostic budget covers
     * legitimate socket/message cleanup and final coins I/O, below the
     * service manager's 300s hard stop. */
    shutdown_stagewatch_enter("network-quiesce", 120, true, true);
    bool durability_ok =
        shutdown_quiesce_network_and_flush_coins(svc, diagnostics_drained);
    /* Consumer ownership is part of the durability barrier: dependencies may
     * not be closed while a consumer is live. A legitimate slow callback gets
     * bounded graces; a true wedge still exits loudly and unclean. */
    shutdown_stagewatch_enter("worker-drain", 60, true, true);
    if (!boot_params_join_owned(svc)) {
        fprintf(stderr, "[shutdown] parameter loader join failed; exiting unclean\n");
        _exit(1);
    }
    /* A parked chain-evidence maintenance run is an owned reader of node.db
     * and owned state, like an undrained diagnostics capture: either keeps
     * them open below. Durability (flush, checkpoint, marker) is unchanged. */
    bool readers_drained =
        shutdown_stop_runtime_and_drain_workers(svc) && diagnostics_drained;
    /* Capture while state and progress.kv are still live, after every writer
     * that could move their frontier has been joined. */
    boot_fast_restart_capture_shutdown_facts(svc->state);
    /* Durability marker stays free of fr_block_index_count until the flat
     * rewrite below confirms that count. A kill during the rewrite then
     * cannot leave a clean marker naming a file the next boot will not load. */
    boot_shutdown_marker_withhold_fast_restart();
    /* runtime-persist holds the final WAL checkpoint + wallet flush + mempool
     * save. Durability-critical: never skipped, only graced. */
    shutdown_stagewatch_enter("runtime-persist", 45, true, true);
    if (!shutdown_persist_runtime_state(svc, readers_drained))
        durability_ok = false;

    /* The gate is durability-only by construction: an abandoned diagnostics
     * capture (diagnostics_drained=false) retains owned readers downstream
     * but never refuses the marker. shutdown_clean_marker_permitted pins
     * that decision where the shutdown harness can test it. */
    if (!shutdown_clean_marker_permitted(durability_ok,
                                         diagnostics_drained)) {
        fprintf(stderr,
                "[shutdown] durability barrier failed; refusing clean marker\n");
        (void)boot_shutdown_marker_remove_clean(svc->datadir);
        (void)shutdown_stagewatch_complete_unclean();
        fflush(stdout);
        fflush(stderr);
        _exit(1);
    }

    /* Write the verified-clean marker only after every authoritative writer is
     * joined and node.db is WAL-checkpointed and closed. */
    if (!boot_shutdown_marker_write_clean(svc->datadir)) {
        fprintf(stderr,
                "[shutdown] clean marker durability failed; exiting unclean\n");
        (void)boot_shutdown_marker_remove_clean(svc->datadir);
        (void)shutdown_stagewatch_complete_unclean();
        fflush(stdout);
        fflush(stderr);
        _exit(1);
    }

    /* THE durability point: coins flushed, node.db WAL-checkpointed + closed,
     * clean marker written. Everything past here is resumable at next boot, so
     * a fired deadline now forces a TRUTHFUL clean exit (0), not a false fail. */
    shutdown_stagewatch_mark_durable();

    /* Durability secured; only best-effort teardown follows. The block-index flat cache is written after the marker. */
    /* Best-effort cache; the 120 s deadline lets slow rotating media finish
     * the projection binding while staying below systemd's 300 s stop
     * ceiling. */
    shutdown_stagewatch_enter("fast-restart-persist", 120, false, true);
    struct shutdown_flat_confirm flat =
        shutdown_persist_fast_restart_state(svc);
    if (!boot_shutdown_marker_commit_fast_restart_count(
            svc->datadir, flat.confirmed, flat.row_count))
        printf("[shutdown] fast-restart binding withheld (see stderr for "
               "reason)\n");
    /* Every worker was joined before persistence; destructive release is now
     * ownership-safe and cannot race a timed-out background callback. */
    shutdown_stagewatch_enter("release-resources", 15, false, true);
    shutdown_release_owned_resources(svc, readers_drained);

    printf("Shutdown complete.\n");
    /* Closes the last stage, cancels the alarm, writes the CLEAN receipt. */
    if (!shutdown_stagewatch_complete_clean()) {
        fprintf(stderr,
                "[shutdown] receipt durability failed; revoking clean marker\n");
        if (!boot_shutdown_marker_remove_clean(svc->datadir))
            fprintf(stderr,
                    "[shutdown] CRITICAL: failed to revoke clean marker\n");
        fflush(stdout);
        fflush(stderr);
        _exit(1);
    }
}

/* The OFFLINE teardown must obey the same ownership rule. The registry's
 * shutdown request only SETS a flag;
 * some background workers spawned during boot — notably the deferred Sapling-
 * tree rebuild (sapling_tree_rebuild_start_deferred), which the seed one-shot
 * arms on a root-mismatch and which replays h≈activation..tip reading g_state /
 * g_node_db WITHOUT polling that flag — are still live here. Running the
 * destructive frees while such a worker reads that state is a use-after-free.
 * Diagnose bounded-join overruns, then retain dependencies and ownership until
 * every worker actually exits. */
void boot_offline_join_workers_or_exit(const char *datadir)
{
    (void)datadir;
    tor_integration_stop();
    onion_service_stop();
    /* The heartbeat sweeper only obeys its OWN lifecycle boundary
     * (health_stop), never the registry's global shutdown flag (see
     * shutdown_stop_runtime_and_drain_workers above) -- every offline one-
     * shot (-mint-anchor, -full-fold, -coldstart-seed-oneshot) starts it via
     * boot_phase's lazy health_start(), so it must be stopped here or it
     * loops forever and the plain pthread_join below never returns. */
    health_stop();
    int stragglers = thread_registry_join_all(2);
    if (stragglers > 0) {
        fprintf(stderr,
                "[shutdown] %d offline worker(s) exceeded join budget; "
                "waiting with dependencies retained\n",
                stragglers);
        thread_registry_join_all_owned();
    }
}

bool boot_offline_persist_runtime(struct node_db *ndb)
{
    bool ok = true;
    shutdown_stagewatch_enter("offline-persist", 45, true, true);
    boot_projection_warmup_stop();
    if (progress_store_db()) {
        if (!progress_store_set_sync_mode(false) ||
            !progress_store_checkpoint()) {
            LOG_WARN("shutdown", "offline progress-store checkpoint failed");
            ok = false;
        }
        progress_store_close();
    }
    boot_stop_projection_storage();
    app_runtime_close_mesh_db();
    if (ndb && ndb->open) {
        if (!node_db_sync_flush(ndb) ||
            !node_db_exec(ndb, "PRAGMA synchronous=FULL") ||
            !node_db_wal_checkpoint_shutdown(ndb)) {
            LOG_WARN("shutdown", "offline node.db durability barrier failed");
            ok = false;
        }
        node_db_close(ndb);
    }
    return ok;
}

void boot_offline_complete_durability_or_exit(const char *datadir,
                                               bool durability_ok)
{
    if (!durability_ok || !boot_shutdown_marker_write_clean(datadir)) {
        fprintf(stderr,
                "[shutdown] offline durability barrier failed; exiting unclean\n");
        (void)boot_shutdown_marker_remove_clean(datadir);
        (void)shutdown_stagewatch_complete_unclean();
        fflush(stdout);
        fflush(stderr);
        _exit(1);
    }
    shutdown_stagewatch_mark_durable();
    if (shutdown_stagewatch_complete_clean())
        return;
    fprintf(stderr,
            "[shutdown] offline receipt durability failed; revoking marker\n");
    (void)boot_shutdown_marker_remove_clean(datadir);
    fflush(stdout);
    fflush(stderr);
    _exit(1);
}
