/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Internal header shared between boot.c, boot_index.c, boot_services.c.
 * Not for use outside engine/composition/src/. */

#ifndef ZCL_BOOT_INTERNAL_H
#define ZCL_BOOT_INTERNAL_H

#include "net/netbase.h"
#include "config/boot.h"
#include "config/boot_error.h"
#include "config/boot_flyclient.h"
#include "config/boot_tor_watch.h"
#include "config/db_service.h"
#include "config/runtime.h"
#include "validation/main_state.h"
#include "storage/coins_view_sqlite.h"
#include "coins/coins_view.h"
#include "validation/txmempool.h"
#include "net/connman.h"
#include "net/msgprocessor.h"
#include "rpc/server.h"
#include "wallet/wallet.h"
#include "wallet/wallet_sqlite.h"
#include "mining/gen.h"
#include "metrics/metrics.h"
#include "storage/block_index_db.h"
#include "models/database.h"
#include "controllers/sync_controller.h"
#include "controllers/snapshot_controller.h"
#include "net/snapshot_sync_contract.h"
#include "net/peer_strategy_worker.h"
#include "services/bg_validation_service.h"
#include "services/bg_hash_verification_service.h"
#include "services/block_index_loader.h"
#include "services/chain_state_validator.h"
#include "kernel/service_kernel.h"
#include "event/event.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <sqlite3.h>

bool boot_params_thread_failure_is_fatal(const struct app_context *ctx, const char *network_id);

/* Registers the net_budgets service on svc->service_kernel; full contract in
 * config/boot_net_budgets.h. Call BEFORE boot_start_mempool_limits_service
 * so the kernel's first start_all starts it (env defaults precede peers). */
bool boot_start_net_budgets_service(struct boot_svc_ctx *svc);

/* Registers the parse_cache service on svc->service_kernel; full contract
 * in config/boot_parse_cache.h. Call right after
 * boot_start_net_budgets_service and BEFORE
 * boot_start_mempool_limits_service: the same start_all starts it, and the
 * ceiling env default must precede the cache's lazy first-use read. */
bool boot_start_parse_cache_service(struct boot_svc_ctx *svc);

/* True only for the real boot node database during pre-service cutover. */
bool boot_wallet_cutover_startup_node_db_matches(const struct node_db *ndb);
bool boot_wallet_cutover_recovery_context_matches(const struct node_db *ndb,
    const struct wallet_sqlite *ws);
bool boot_wallet_cutover_stop_context_matches(const struct node_db *ndb,
    const struct wallet_sqlite *ws);
#if !defined(_WIN32)
bool boot_wallet_cutover_stop_identity(struct wallet_sqlite *wallet, struct node_db *node, int dir_fd);
#endif
bool boot_wallet_cutover_startup_context_matches(const struct node_db *ndb,
    const struct wallet_sqlite *ws, const struct wallet *wallet,
    const struct main_state *main);
/* Exact stage and boot-owned identities for pending replay only. */
bool boot_wallet_cutover_replay_context_matches(const struct node_db *ndb,
    const struct wallet_sqlite *ws, const struct wallet *wallet,
    const struct main_state *main);
bool boot_wallet_allows_coin_repair(void);
/* After wallet_sqlite_close and before node_db_close. No-op when shared. */
void boot_wallet_db_separate_shutdown(void);
struct consensus_state_install_runtime_result;
struct zcl_result boot_install_startup_bundle(struct node_db *ndb,
    struct main_state *ms, const char *bundle_path, const char *datadir,
    struct consensus_state_install_runtime_result *out);
struct zcl_result boot_install_terminal_bundle(struct node_db *ndb,
    struct main_state *ms, const char *bundle_path, const char *datadir,
    struct consensus_state_install_runtime_result *out);
#ifdef ZCL_TESTING
bool boot_wallet_cutover_preflight_test(const char *datadir, bool *pending);
void boot_wallet_read_persisted_test(const char *datadir);
void boot_wallet_mode_test_set(enum wallet_db_mode mode);
void boot_wallet_open_persistence_test(const char *datadir, int64_t *rows, bool *opened);
void boot_wallet_separate_cleanup_test(void);
bool boot_chain_tip_resolved_test(void);
void boot_wallet_cutover_test_slots(struct node_db **ndb, struct wallet_sqlite **ws,
                                    struct wallet **wallet, struct main_state **main);
#endif

/* All boot globals remain static in boot.c to avoid LTO conflicts
 * with pointer aliases in wallet_helpers.c. Functions in boot_index.c
 * and boot_services.c receive what they need via parameters. */

void boot_wallet_migrate_envelopes_or_exit(
    const char *datadir, struct wallet_sqlite *wallet_db,
    struct wallet *wallet);
void boot_wallet_read_keypool_or_exit(struct wallet_sqlite *wallet_db,
                                      struct wallet *wallet);
/* True when the wallet booted locked: encrypted rows exist on disk but no
 * passphrase was loaded, so their secrets are sealed rather than missing.
 * Nothing may mint, import or generate in this state; the stored seed and
 * keys stay byte-identical until a real unlock. */
bool boot_wallet_is_sealed(const struct wallet *wallet);
/* True when existing key rows are stored in the clear: rows exist, no passphrase
 * policy applies, and no row carries an at-rest envelope. A wallet that booted
 * locked has sealed rows and is not plaintext. */
bool boot_wallet_keys_plaintext_at_rest(int64_t pre_open_key_rows);
bool boot_start_wallet_broadcast(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params);
void boot_wallet_top_up_legacy_keypool_or_exit(
    int64_t pre_open_key_rows, struct wallet_sqlite *wallet_db,
    struct wallet *wallet);

/* ── boot_index.c ───────────────────────────────────────────── */

/* Block index load/save moved to services/block_index_loader.{h,c}.
 * Coins/chain validation moved to services/chain_state_validator.{h,c}.
 * Remaining boot_index.c functions: chainstate rebuild, reindex,
 * address backfill, block file scanning. */

bool fast_rebuild_chainstate(struct coins_view_sqlite *cvs,
                              struct coins_view_cache *cvtip,
                              const char *datadir);
bool reindex_chainstate(struct main_state *ms,
                          struct coins_view_sqlite *cvs,
                          struct coins_view_cache *cvtip,
                          struct node_db *ndb,
                          const char *datadir,
                          const char *body_datadir);

/* Clear the persisted coins state (utxos + coins_best_block + commitments) so
 * the UTXO set can be rebuilt from block data. Used by reindex_chainstate and
 * by the pre-integrity-gate path in app_init (a torn anchor would otherwise
 * FATAL boot before -reindex-chainstate can run). Idempotent. */
bool boot_index_clear_coins_state(struct node_db *ndb);
bool boot_index_research_reindex_valid(bool reindex, const struct block_index *tip, const struct chain_params *params);
bool boot_index_research_startup_valid(const struct block_index *tip, const struct chain_params *params);

/* True iff a from-genesis replay has its initial inputs in the body datadir.
 * The loaded active chain accepts only the compiled canonical genesis at h=0,
 * then requires a real body at h=1 when present. At the early
 * boot-storage gates — which run before the in-memory index is loaded — it
 * resolves genesis from the block tree DB (btdb, open iff btdb_open) and
 * attempts the real body read, since a cold-import datadir can persist
 * BLOCK_HAVE_DATA with no body. Returns false when genesis readability cannot be
 * proven in that unloaded branch — the caller must then NOT wipe the coins
 * state / arm a reindex. */
bool boot_index_reindex_replay_executable(struct main_state *ms,
                                          struct block_tree_db *btdb,
                                          bool btdb_open,
                                          const char *datadir);

struct shielded_replay_session;
/* Boot-only, before coin writers start: prove every indexed body and the
 * exact target ancestry before an unfinished replay may replace state. */
bool boot_index_pending_replay_preflight(struct block_index *tip,
    const struct shielded_replay_session *session, const char *body_datadir);
bool boot_index_pending_replay_unchanged(
    const struct shielded_replay_session *session);

/* Fail-closed reset used only by the immutable anchor producer lane. */
bool boot_mint_anchor_genesis_reset(struct node_db *ndb);

/* -full-fold (GENESIS-FOLD-TO-TIP) setup. Runs at the boot.c mint-anchor reset
 * site when ctx->full_fold. Determines the local header TIP (highest connected
 * block that has a body on disk), resolves the fold ceiling against
 * requested_target (ctx->full_fold_target: <= 0 means no pin, use the tip; a
 * positive value pins the ceiling there iff it does not exceed the tip —
 * otherwise this FATALs, fail closed), sets the header_admit fold ceiling to
 * the resolved value, and ARMS the mint driver's full-fold override (target =
 * the resolved ceiling, skip the terminal checkpoint ceremony). Resumable by
 * default: continues from the persisted utxo_apply cursor; ZCL_FULL_FOLD_FROM_
 * GENESIS=1 forces a genesis reset first. No compiled-checkpoint requirement —
 * the fold reaches whatever height local headers+bodies allow, naming a typed
 * blocker if a body is missing. */
void boot_full_fold_reset(struct node_db *ndb, struct main_state *state,
                          int32_t requested_target);

/* Pure -full-fold ceiling decision, factored out of boot_full_fold_reset so it
 * is testable without a database: header_tip is the local header tip;
 * requested_target is ctx->full_fold_target (<= 0 means "no pin"). On success
 * (true), *out_target is what to arm at — header_tip when unpinned, or
 * requested_target when it is positive and <= header_tip. Returns false
 * (never writes *out_target) when requested_target is positive but exceeds
 * header_tip: fail closed, the caller must refuse rather than clamp. */
bool boot_full_fold_resolve_target(int32_t header_tip, int32_t requested_target,
                                   int32_t *out_target);

/* full-fold driver override, consumed by boot_mint_anchor_run. When armed, the
 * mint driver folds toward *out_target (the header tip) instead of the compiled
 * SHA3 checkpoint and returns success at the target WITHOUT the checkpoint
 * snapshot/assert/export ceremony. Default disarmed (a normal -mint-anchor run
 * never calls _arm, so its behavior is unchanged). */
void boot_full_fold_arm(int32_t tip_target);
bool boot_full_fold_is_armed(int32_t *out_target);

/* Terminal -full-fold verdict, called by boot_mint_anchor_run in place of the
 * checkpoint ceremony (boot_full_fold.c). Returns true iff the fold reached the
 * tip target; otherwise names the walled stage via the typed-blocker reporter. */
bool boot_full_fold_finish(struct sqlite3 *pdb, int32_t through, int64_t count,
                           int32_t target, int stall_limit);

/* One-shot tip-height consensus-state bundle export at the end of a REACHED
 * -full-fold run (boot_full_fold.c): the checkpoint mint's producer-END
 * sequence — source receipt finalize, earned sovereign markers, bundle export —
 * bound to the header TIP the fold reached instead of cp->height. Callable only
 * by the binary that ran the fold (the receipt's running-binary binding);
 * refuses (false, fail-loud) on any gate so main.c surfaces a non-zero exit. */
bool boot_full_fold_export_bundle(struct sqlite3 *pdb, const char *datadir,
                                  int32_t target);

/* Drive the trailing tip_finalize stage to the -full-fold target before the tip
 * bundle export (boot_full_fold.c): tip_finalize finalizes N only with N+1 as
 * witness, so when utxo_apply lands on the target H* reads target-1 and the
 * export proof (H* == target) would refuse. Kicks the reducer to convergence,
 * then publishes the fully-applied target as the trusted tip. Must run inside
 * the mint drive bracket. Returns true iff H* == target afterwards; the export
 * proof stays the fail-closed authority either way. */
struct chain_activation_controller;
bool boot_full_fold_drain_trailing(struct chain_activation_controller *ctl,
                                   struct sqlite3 *pdb, int32_t target,
                                   const uint8_t target_hash[32]);
bool boot_full_fold_drain_for_export(struct chain_activation_controller *ctl,
                                     struct sqlite3 *pdb, int32_t target);

/* The whole -full-fold terminal path (verdict + conditional tip bundle
 * export), called by boot_mint_anchor_run in place of the checkpoint
 * ceremony. Returns the REACHED verdict; an export refusal turns it false. */
bool boot_full_fold_conclude(struct sqlite3 *pdb, const char *datadir,
                             int32_t through, int64_t count, int32_t target,
                             int stall_limit);

/* Seed a verified Sapling frontier after snapshot/refold reset. */
void boot_seed_sapling_anchor_frontier_after_reset(struct main_state *state);

/* -reindex-explorer driver: truncate every explorer projection + on-chain
 * ZNAM table and rewind the shared node.db catchup tip to the "no tip"
 * sentinel so the existing 0..tip backfill walk re-emits every projection
 * row (all INSERT OR REPLACE). node.db ONLY — touches no coins_kv /
 * progress.kv / block-index / consensus state; worst case is an incomplete
 * explorer table, never a divergence. Logs and continues on error. */
bool boot_reindex_explorer(struct node_db *ndb);

/* -backfill-zslp one-shot: re-derive the zslp_* tables from the existing
 * op_returns(is_slp=1) rows, resolving recipients from tx_outputs — no full
 * genesis..tip re-walk. node.db ONLY. Logs and continues on error. */
bool boot_backfill_zslp(struct node_db *ndb);

/* CSR-gated boot tip promotion (defined in boot.c; shared with
 * boot_index.c). Commits `tip` as the active tip + coins-best through the
 * chain_state_repository under a boot-repair rollback authorization. */
bool boot_promote_tip_via_csr(struct block_index *tip,
                              const char *reason,
                              bool persist_coins_best);
bool boot_promote_tip_preserving_header_via_csr(
    struct block_index *tip,
    const char *reason,
    bool persist_coins_best);

/* The legacy coins/tip consistency safety check (post-restore): promote a
 * durable UTXO anchor when the coins cursor proves a higher snapshot, and
 * reconcile coins_best vs the active tip — every real-block promotion
 * gated by utxo_recovery_block_trust_rooted (Invariant A index half). */
void boot_index_verify_coins_tip_consistency(struct main_state *ms,
                                             struct coins_view_sqlite *cvs,
                                             struct node_db *ndb);
void *backfill_addresses_thread(void *arg);

/* Scan block files (blk*.dat), parse ZClassic block headers,
 * create block_index entries for unknown blocks, mark BLOCK_HAVE_DATA,
 * set nTx, and propagate nChainTx. If params is NULL, only marks
 * blocks already in the index (no creation). */
int scan_block_files_mark_data(struct main_state *ms, const char *datadir,
                                const struct chain_params *params);

/* Highest height h with an unbroken genesis-to-h BLOCK_HAVE_DATA chain,
 * walking down from best_header. Returns -1 when no body coverage exists.
 * Used to detect lower-span body gaps hidden by a high max-HAVE_DATA height. */
int scan_compute_contiguous_data_height(struct block_index *best_header,
                                        size_t map_size);

/* What the single-pass block-index scan learns, so the tip-resolution,
 * coverage and block-file-scan steps below need no further O(chain) pass. */
struct boot_index_scan {
    struct block_index *best_header;   /* most chain work */
    struct block_index *fallback;      /* most work w/ data */
    struct block_index *reindex_best;  /* highest w/ pprev+nChainTx */
    int cleared_failed;
    int max_have_data_h;
    int have_data_count;
    int missing_header_data;
    int contiguous_data_h;
};

/* Run the single-pass block-index scan over ms->map_block_index using
 * batched rwlock reads and, when a clean boot cold-span summary is live,
 * merging the cold prefix without dereferencing cold arena pages. */
void boot_scan_block_index_map(struct main_state *ms,
                               struct boot_index_scan *scan);
#ifdef ZCL_TESTING
void boot_scan_block_index_map_full_for_test(struct main_state *ms,
                                             struct boot_index_scan *scan);
bool boot_scan_block_index_last_used_cold_for_test(void);
#endif

/* Propagate nChainTx and nChainWork for all blocks in the index.
 * Call after scan_block_files_mark_data or any operation that sets
 * BLOCK_HAVE_DATA. Returns count of blocks updated. */
int propagate_nchaintx(struct main_state *ms);

/* ── boot_block_index_ancestry.c ────────────────────────────── */
/* Block-index ancestry repair, called only by the block-file scan
 * (boot_block_file_scan.c). Shared across those two engine/composition/src TUs. */

/* Recompute every reachable block's height + cumulative metadata from the
 * genesis pprev chain, ignoring existing (possibly stale) height labels.
 * Returns the number of fields fixed (heights + chain_work + chain_tx). */
int recompute_index_from_genesis(struct main_state *ms,
                                 const struct chain_params *params);

/* After all block files are scanned and every block is in the map, resolve
 * orphan pprev links by reading hashPrevBlock from disk, then propagate
 * heights from genesis outward. Returns the number of pprev links resolved. */
int resolve_orphan_pprev_from_disk(struct main_state *ms,
                                   const char *datadir,
                                   const struct chain_params *params);

/* ── boot_services.c ────────────────────────────────────────── */

struct boot_svc_ctx {
    struct main_state *state;
    struct coins_view_sqlite *coins_sqlite;
    struct coins_view_cache *coins_tip;
    struct tx_mempool *mempool;
    struct rpc_table *rpc_table;
    struct msg_processor *msg_processor;
    struct connman *connman;
    struct wallet *wallet;
    struct gen_context *gen;
    struct wallet_sqlite *wallet_sqlite;
    struct node_db *node_db;
    struct node_db *mesh_db;
    struct db_service *db_service;
    struct metrics_context *metrics;
    _Atomic bool *running;
    const char *datadir;
    const struct app_context *app_ctx;
    const struct chain_params *params;
    pthread_t params_thread;
    bool params_thread_started;
    _Atomic bool *params_loaded;
    bool block_tree_open;
    struct block_tree_db *block_tree;
    struct zcl_service_kernel service_kernel;
    struct zcl_service_kernel network_kernel;
    struct zcl_service_kernel runtime_kernel;
    struct zcl_service_kernel frontend_kernel;
    /* Composition-owned runtime passed into long-lived services. */
    struct app_runtime_context runtime;
    struct snapshot_sync_service snapshot_sync;
    struct node_db_sync_catchup_job catchup_job;
    pthread_t payment_thread;
    bool payment_thread_started;
    pthread_t replay_thread;
    bool replay_thread_started;
    pthread_t offer_thread;
    bool offer_thread_started;
    pthread_t address_backfill_thread;
    bool address_backfill_thread_started;
    pthread_t hodl_history_thread;
    bool hodl_history_thread_started;
    _Atomic bool hodl_history_thread_stop;
    pthread_t projection_backfill_thread;
    bool projection_backfill_thread_started;
    _Atomic bool projection_backfill_thread_stop;
    /* Background NAT-PMP/UPnP probe + mapping lease renewal
     * (core/modules/net/src/peer_strategy_worker.c). Spawned where the synchronous
     * probe used to run; stop is signaled at the top of the worker drain,
     * join happens with the other runtime workers. nat_worker_ready is set
     * only after init ran: -private-listeners and -no-portmap return before
     * it, so shutdown must not touch the never-made mutex/condvar. */
    struct peer_strategy_worker nat_probe_worker;
    bool nat_worker_ready;
    struct snapshot_tx_index_job tx_index_job;
    bool want_address_backfill;
    bool want_snapshot_tx_index;
    bool defer_payment_service;
    bool defer_offer_service;
    struct bg_validation_service bg_validation;
    struct bg_hash_verification_service bg_hash_verify;
    /* Watch over the embedded Tor thread: names and retries a Tor start that
     * failed or whose thread died (config/boot_tor_watch.h). Owned here so
     * the retry state lives in the service context, never at file scope. */
    struct boot_tor_watch tor_watch;
    /* sync_watchdog now uses the engine/modules/health periodic ring instead of
     * its own pthread_t — see sync_watchdog_start()/stop(). */
};

bool boot_install_mempool_backend_guard(void);
#ifdef ZCL_TESTING
void boot_test_set_mempool_guard_attempt(void (*hook)(void));
#endif
bool app_init_services(struct app_context *ctx,
                        const struct chain_params *params,
                        struct boot_svc_ctx *svc);

/* Boot catch-up: when the wallet loaded a scan height below the active tip
 * (an unclean stop lost its last flush), rescan the missing heights so each
 * transaction's depth is re-derived before the wallet serves spends.
 * `datadir` is the node's base datadir. Returns the rescan's outputs plus
 * notes found, or -1 when no rescan ran; `report` (optional) receives the
 * coverage accounting. When the rescan did not read every body in its range
 * (even one the report's coverage_ok tolerates) the blocker is logged at WARN, found outputs stay recorded at their depth from the stop
 * height, and w->scan_retry.pending/scan_retry.from hold the unread start so
 * wallet_scanned_through_height() stays below it and the next boot, which
 * loads the flushed retry, rescans from there. A pending retry is rescanned
 * even when the wallet is already level with the tip. */
int boot_wallet_catch_up(struct wallet *w, const struct active_chain *chain,
                         const char *datadir,
                         struct wallet_rescan_report *report);

/* The boot-time catch-up: gives a wallet made by `core wallet create` the
 * verified birthday floor for its first scan (wallet_birthday_check). A chain
 * below the floor keeps coverage unread until the floor is verified; a changed
 * floor marks the whole chain unread. Otherwise runs boot_wallet_catch_up. */
int boot_wallet_boot_catch_up(struct wallet *w, const struct active_chain *chain,
                              const char *datadir, struct node_db *ndb);
void boot_stop_db_service_kernel(void);

/* K3 block-body read-ahead worker wiring (engine/composition/src/boot_block_prefetch.c).
 * start is a no-op unless ctx->prefetch_blocks (-prefetch-blocks); stop is
 * idempotent + safe without a prior start. */
struct main_state;
void boot_block_prefetch_start(const struct app_context *ctx,
                               struct main_state *ms);
void boot_block_prefetch_stop(void);

/* Cross-block shielded-proof pre-verification pool wiring
 * (engine/composition/src/boot_pv_lookahead.c). start is a no-op unless ctx->pv_lookahead
 * (-pv-lookahead); stop is idempotent + safe without a prior start. */
void boot_pv_lookahead_start(const struct app_context *ctx,
                             struct main_state *ms);
void boot_pv_lookahead_stop(void);

/* Both cross-height pre-verification pools, one boot call
 * (engine/composition/src/boot_sv_lookahead.c): the proof pool exactly as
 * boot_pv_lookahead_start, then the script pool, which starts only under
 * ctx->sv_lookahead (-sv-lookahead, default OFF). The stop is idempotent + safe
 * without a prior start. */
void boot_lookahead_pools_start(const struct app_context *ctx,
                                struct main_state *ms);
void boot_sv_lookahead_stop(void);

/* ── boot_services.c accessors shared with boot_background_workers.c ──
 * The background-worker unit (engine/composition/src/boot_background_workers.c) was lifted
 * out of boot_services.c but its worker bodies still reach the boot context
 * through these accessors, which stay in boot_services.c (they have 30+ call
 * sites there). Declared here so the two engine/composition/src TUs share one definition. */
struct node_db *boot_node_db(struct boot_svc_ctx *svc);

/* Fill an empty wallet_utxos from the utxos rows that belong to wallet_keys.
 * Returns the number of rows inserted, or -1 when nothing was inserted (a
 * database error). *skipped receives the number of candidate rows left out. */
int boot_wallet_rebuild_confirmed(struct node_db *ndb,
                                  struct coins_view_cache *coins,
                                  int *skipped);
struct db_service *boot_db_service(struct boot_svc_ctx *svc);
bool boot_running(const struct boot_svc_ctx *svc);
bool boot_profile_has_file_service(const struct app_context *ctx);

/* ── boot_frontend_services.c ───────────────────────────────────
 * Clearnet frontend service lifecycle (file server, JSON-RPC HTTP, explorer
 * API cache, HTTPS explorer, miner, embedded Tor) and the spec-table registrar
 * that wires them into svc->frontend_kernel. The store payment adapters stay
 * beside this composition but are owned by svc->runtime_kernel.
 * The frontend kernel is torn down before network quiesce; the payment spec
 * is separately torn down with the runtime kernel before persistence. The
 * runtime-profile gate accessors below STAY in boot_services.c (several
 * staying app_init call sites read them); they are declared here so the
 * frontend TU resolves them across the boundary. */
bool boot_profile_has_explorer(const struct app_context *ctx);
bool boot_profile_has_store(const struct app_context *ctx);
bool boot_profile_has_onion(const struct app_context *ctx);

/* The rpc_http service spec as registered into the frontend kernel. Exported
 * so the restart regression test (tests/harness/src/test_rpc_service_restart.c)
 * can cycle stop_all -> start_all over the REAL start/stop hooks in
 * isolation. Its start hook clears RPC warmup; its stop hook re-arms it. */
struct zcl_service_spec boot_frontend_rpc_http_spec(struct boot_svc_ctx *svc);
void boot_rpc_http_start_early(const struct app_context *app, struct rpc_table *table);
void boot_rpc_http_stop_if_running(void);
[[noreturn]] void boot_exit_failure(void);

/* The optional zclassicd v2.1.2-beta6 bootstrap snapshot server
 * (engine/composition/src/boot_beta6_bootstrap.c). Its start hook is a no-op
 * unless -beta6-bootstrap-source names a serve directory that passes the beta6
 * preflight, so a node that has not opted in advertises nothing new and
 * answers none of the beta6 messages. */
struct zcl_service_spec boot_beta6_bootstrap_spec(struct boot_svc_ctx *svc);
#ifdef ZCL_TESTING
/* Hold the background arming thread before it hashes while `*hold` is true
 * (NULL clears). Test-only; release builds carry neither symbol. */
void boot_beta6_bootstrap_test_set_hold(const _Atomic bool *hold);
bool boot_beta6_bootstrap_test_published(void);
/* Join the arming thread without uninstalling anything, so a test can read the
 * settled state. */
void boot_beta6_bootstrap_test_join(void);
#endif

/* The node.db-writing store payment worker spec. Runtime registration starts
 * it only after running=true and reverse-order runtime shutdown joins it before
 * the DB/WAL/state durability boundary. */
struct zcl_service_spec boot_store_payment_spec(struct boot_svc_ctx *svc);
bool boot_register_store_payment_runtime(struct boot_svc_ctx *svc);

/* FIX 1 (loader_owns_seed) — PURE seam for the daily-driver seed-clobber guard
 * at app_init_services (boot_services.c). When -load-snapshot-at-own-height is
 * set the loader at boot.c ALREADY re-seeded coins_kv from the body-digest-
 * verified assisted snapshot at its OWN height, forced the 8 stage cursors
 * there, and raised the tip_finalize trusted base; it is the selected
 * operational seed for this boot, not sovereign state. Both
 * fallback seeders (boot_refold_from_anchor_arm_if_torn AND
 * block_index_loader_seed_stages_from_cold_import) would CLOBBER it — dropping
 * the trusted base back to the compiled checkpoint and re-wedging forward sync.
 * Returns true iff this boot must SKIP both fallbacks (ctx non-NULL AND
 * ctx->load_snapshot_at_own_height != NULL). Behavior-identical to the inline
 * `svc->app_ctx && svc->app_ctx->load_snapshot_at_own_height != NULL`. */
bool boot_loader_owns_seed(const struct app_context *ctx);

/* ── boot_genesis_seed.c ────────────────────────────────────── */

/* True iff the boot-time genesis seed must be withheld: the in-memory header
 * chain owns the compiled checkpoint block, nothing is applied (empty
 * tip_finalize_log, no coins frontier key, no install authority stamp; a read
 * error counts as applied) and an installable bundle is staged at this boot
 * (boot_autodetect_consensus_bundle(datadir) returns a path). A restart of a
 * header-seeded node before any body landed resolves its tip to genesis (the
 * scan fallback is the most-work row with a body); seeding there stamped every
 * cursor 0 -> 1 and stranded the install. With no installable bundle (none
 * staged, all .failed, already installed) no fast start is possible, so the
 * node is seeded as before and syncs from block 1. Copies the staged bundle
 * path into `bundle` (bundle_cap bytes; may be NULL) when withheld. Writes no
 * store and no file. */
bool boot_genesis_seed_withheld_for_header_seed(struct main_state *ms,
                                                struct sqlite3 *pdb,
                                                const char *datadir, char *bundle,
                                                size_t bundle_cap);

/* Fresh-genesis bootstrap (why: the call site in boot_services.c). Seeds the
 * genesis anchor (reducer_ingest_try_seed_anchor, every upstream cursor to 1,
 * never the coins frontier) only when the active tip is the compiled genesis
 * and the tip_finalize cursor is 0, and not while
 * boot_genesis_seed_withheld_for_header_seed holds; then it logs the withheld
 * line naming the staged bundle. NULL ms or params: no-op. */
void boot_seed_fresh_genesis(struct main_state *ms, const struct chain_params *params,
                             const char *datadir);

/* PURE defer decision for the explorer API cache start hook
 * (boot_api_cache_start), extracted so the policy is testable without a
 * booted node. True (defer) when the chain is more than 1000 blocks behind
 * the best header (classic IBD), OR when the node sits at/below genesis
 * (chain_tip_h <= 0; an empty chain reports -1) on a chain whose
 * proof-validation defer height is positive: a fresh mainnet-style cold
 * boot whose API cache would pre-warm against an empty tip-0 node.db right
 * before the bundle respawn. deferred_below_h is
 * g_deferred_proof_validation_below_height: the latest checkpoint height on
 * mainnet (positive), 0 on regtest/testnet (single height-0 checkpoint) and
 * -1 when disabled, so regtest/testnet nodes genuinely at tip 0 keep
 * starting the cache. A deferred boot still starts the cache lazily on the
 * first /api request (api_handle_request -> ensure_cache_thread). */
bool boot_api_cache_should_defer(int chain_tip_h, int best_header_h,
                                 int deferred_below_h);

/* Point explorer + API-cache RPC backends at the local JSON-RPC endpoint.
 * Called by the frontend api_cache / https_explorer starts and once directly
 * from app_init_services (boot_services.c). */
void boot_configure_frontend_rpc(struct boot_svc_ctx *svc);
void boot_register_store_buyer_rpc(struct boot_svc_ctx *svc);

/* Register every clearnet frontend service into svc->frontend_kernel.
 * Called once from app_init_services before the frontend kernel starts. */
bool boot_register_frontend_services(struct boot_svc_ctx *svc);

/* Start the frontend kernel (rpc_http, explorer, miner, Tor, ...) on one tracked
 * thread so P2P and the reducer do not wait for it. RPC answers -28 until the
 * thread reaches rpc_http. A failure keeps DEGRADED_SERVING and arms the bind
 * retry. boot_frontend_async_stop joins the thread; call it before the
 * frontend kernel stops (boot_services_shutdown.c). */
void boot_frontend_async_start(struct boot_svc_ctx *svc);
void boot_frontend_async_stop(void);
bool boot_frontend_async_done(void);
/* Bounded wait for the start body to finish (success or degraded). False on
 * timeout or a shutdown request. */
bool boot_frontend_async_wait_done(int64_t timeout_ms);
/* rpc_http bound its listeners (called from its start hook). Serving needs
 * only this; the explorer, miner, Tor and package store that start after it
 * on the same thread (21 s of zcode_store, 8 s of explorer on r1) do not. */
void boot_frontend_async_note_rpc_bound(void);
/* Bounded wait until RPC is bound or the start body finished (a failed bind
 * degrades and finishes). False on timeout or a shutdown request. */
bool boot_frontend_async_wait_serving(int64_t timeout_ms);
/* The READY gate: true once RPC is bound or the frontend start finished;
 * false only when a shutdown was requested first (then report no READY). */
bool boot_frontend_async_gate_ready(const char *what);
/* Run fn once the whole frontend start has finished: now if it already has,
 * otherwise on the frontend thread as its last act. Skipped on shutdown.
 * Used for the A/B promote, which must still follow a complete frontend
 * start but must not hold the boot thread (and so READY) while it waits. */
void boot_frontend_async_after_done(void (*fn)(void));
#ifdef ZCL_TESTING
void boot_frontend_async_test_hold(bool hold);
void boot_frontend_async_test_body(bool (*body)(struct boot_svc_ctx *));
#endif

/* Start embedded Tor as soon as the datadir and wallet are up, so HSDir
 * descriptor upload runs in parallel with block-index hydrate. Non-blocking
 * and idempotent: the later frontend kernel start is a no-op if this ran.
 * boot_onion_tor_should_start_early() defers early startup when no_services
 * is set or an offline install-on-next-boot bundle request is pending. */
bool boot_onion_tor_should_start_early(const struct app_context *ctx);
bool boot_onion_tor_start_early(const struct app_context *ctx);

/* Thin boot_svc_ctx-to-job wrappers stay in boot_services.c beside the
 * app_init/shutdown call sites that own &svc->catchup_job; the
 * projection-backfill worker in boot_background_workers.c drives them
 * forward. The actual start/join/reap POLICY lives in
 * engine/services/src/catchup_lifecycle_service.c (catchup_lifecycle_start/
 * _join/_reap) — it takes the job + inputs directly, not boot_svc_ctx. */
bool boot_start_catchup_service(struct boot_svc_ctx *svc, const char *datadir);
bool boot_start_catchup_service_origin(struct boot_svc_ctx *svc, const char *datadir, bool background);
bool boot_reap_catchup_service(struct boot_svc_ctx *svc);
void boot_join_catchup_service(struct boot_svc_ctx *svc);

/* The single boot service context, owned by boot.c's g_svc. The public
 * app_add_node / app_start_metrics / app_stop_metrics entry points (declared
 * in boot.h, called from main.c with no svc in scope) reach the live context
 * through this accessor instead of a boot_services.c file-static alias.
 * Valid only after app_init builds g_svc; returns the same pointer that is
 * passed to app_init_services / app_shutdown_svc. */
struct boot_svc_ctx *boot_active_svc(void);

/* Register the standing UTXO parity service into the runtime kernel (defined
 * in boot_utxo_parity.c). Kept out of boot_services.c so that mega-file gains
 * only one call. Returns false on registration failure. */
bool boot_utxo_parity_register(struct boot_svc_ctx *svc);

/* Register the soak attestation service into the runtime kernel (defined
 * in boot_soak_attestation.c). Writes one JSON line per 60 s to
 * <datadir>/soak_attestation.jsonl — persistent evidence for MVP criterion 7.
 * Always returns true (non-fatal if the supervisor registration misses). */
bool boot_soak_attestation_register(struct boot_svc_ctx *svc);

/* Register the replay-canary sentinel watch into the runtime kernel (defined
 * in boot_canary_watch.c). 60 s supervised scan of the canary verdict dir;
 * a FAIL sentinel pages via the replay_canary_failed Condition. Quiet no-op
 * on boxes that never ran the canary. */
bool boot_canary_watch_register(struct boot_svc_ctx *svc);

/* ── boot_runtime_sync_services.c ───────────────────────────────
 * Runtime service-kernel start/stop adapters for the sync-adjacent services
 * that influence the tip / header path (header_probe, legacy_mirror, gap_fill,
 * zclassicd_oracle, rolling_anchor). Registered by
 * boot_register_runtime_services() (boot_services.c spec table); they operate
 * only on the boot_svc_ctx passed as ctx — no file-statics — and are NOT part
 * of the SIGTERM shutdown sequence. */
/* THE network predicate for every service that dials a co-located zclassicd.
 * Returns NULL when this node is on mainnet, otherwise the network's name
 * ("regtest" / "testnet" / whatever chainparams calls it) — so a caller both
 * decides and NAMES its skip from one place.
 *
 * Exists because that decision was being made three different ways, and one of
 * the three was not being made at all: on 2026-07-28 a sealed `-regtest`
 * fixture polled the operator's LIVE zclassicd on 127.0.0.1:8232, three log
 * lines after the legacy mirror had correctly skipped for exactly that reason.
 * The zclassicd on 8232 is a MAINNET daemon; comparing a non-mainnet node
 * against it is a guaranteed false compare AND an outbound dial out of a
 * fixture that was supposed to be sealed. Implemented in
 * boot_runtime_sync_services.c. */
const char *boot_nonmain_network_name(const struct boot_svc_ctx *svc);

bool boot_header_probe_start(void *ctx);     /* init probe + register poll Job */
void boot_header_probe_stop(void *ctx);      /* header_probe runtime stop */
bool boot_legacy_mirror_start(void *ctx);    /* always-on legacy mirror sync */
void boot_legacy_mirror_stop(void *ctx);     /* legacy mirror sync stop */
bool boot_gap_fill_start(void *ctx);         /* background body gap-fill */
void boot_gap_fill_stop(void *ctx);          /* body gap-fill stop */
bool boot_zclassicd_oracle_start(void *ctx); /* external zclassicd height oracle */
void boot_zclassicd_oracle_stop(void *ctx);  /* zclassicd oracle stop */
bool boot_rolling_anchor_start(void *ctx);   /* rolling SHA3 anchor contract */
void boot_rolling_anchor_stop(void *ctx);    /* rolling SHA3 anchor stop */

/* ── segment_sealer (boot_runtime_sync_services.c) ──────────────
 * Sealed-history ROM sealer: seals finalized (fully-below-frontier) 10k block
 * segments into <datadir>/segments so the fold's block reader serves those
 * bodies from the hash-verified segment store instead of an unverified blk*.dat
 * re-read. OFF BY DEFAULT (ZCL_SEGMENT_SEALER=1 to enable) — the supervised
 * thread still runs + heartbeats, but seals nothing, so default on-disk state
 * is unchanged. Registered into the runtime kernel by boot_segment_sealer_register()
 * (called from boot_register_runtime_services); the start/stop adapters + the
 * file-static service instance are private to that TU. */
bool boot_segment_sealer_register(struct boot_svc_ctx *svc);

/* ── configured_sync_probe (boot_runtime_sync_services.c) ───────
 * Stops and joins the configured-sync-peer identity probe at shutdown
 * (services/configured_sync_peers.h). Called from
 * boot_register_runtime_services(). */
bool boot_configured_sync_probe_register(struct boot_svc_ctx *svc);

/* ── boot_bg_verification.c ─────────────────────────────────────
 * Runtime service-kernel start/stop adapters for the two background
 * re-verification services. Registered by boot_register_runtime_services()
 * (boot_services.c spec table); operate on svc->bg_validation /
 * svc->bg_hash_verify only — no file-statics. */
bool boot_bg_validation_start(void *ctx);   /* full proof/script re-validation */
void boot_bg_validation_stop(void *ctx);
bool boot_bg_hash_verify_start(void *ctx);   /* historical block hash verify */
void boot_bg_hash_verify_stop(void *ctx);

/* ── boot_sd_watchdog.c ─────────────────────────────────────────
 * systemd watchdog heartbeat start/stop adapters (the periodic collect
 * tick + the dedicated pet thread stay private to that TU). Registered by
 * boot_register_runtime_services() (boot_services.c spec table). */
bool boot_sd_watchdog_start(void *ctx);   /* arm WATCHDOG=1 heartbeat ring */
void boot_sd_watchdog_stop(void *ctx);
/* True when onion was requested (or is running) but DESCRIPTOR
 * PUBLICATION has not been observed — READY=1 must wait. */
bool boot_sd_watchdog_onion_blocks_ready(void);

/* ── Earned readiness: the legs of READY=1 ──────────────────────
 * Each leg is confirmed from its OWN evidence; none is inferred from
 * another. READY=1 goes out only when all four are confirmed.
 *
 *   descriptor — onion descriptor published, or onion never requested
 *   listener   — a bound P2P listen socket, or listening not requested
 *   pump       — connman started AND both its loops progressed recently
 *   sweep      — the root supervisor sweep heartbeat is not frozen
 *
 * A completed rendezvous / inbound circuit has NO observable anywhere in
 * this tree, so it is reported as `rendezvous=unconfirmed` and is
 * deliberately absent from the conjunction: a leg nothing can ever
 * confirm would be a gate that can never pass. */
struct boot_ready_legs {
    bool descriptor;
    bool listener;
    bool pump;
    bool sweep;
    /* Two NON-LEG annotations. Neither gates READY; both answer questions
     * the four legs cannot, and both were missing on 2026-09-08.
     *
     *   tor — "tor=ok" / "tor=starting" / "tor=failed(<token>)" /
     *     "tor=off" (config/boot_tor_watch.h). An operator read
     *     `descriptor=no` for 27 minutes with no way to tell that the Tor
     *     thread had already exited on a port conflict.
     *
     *   frontend — "frontend=<service> <n>s" while a frontend service's
     *     start() hook has been running longer than
     *     ZCL_SERVICE_SLOW_START_US. A wedged start is otherwise
     *     indistinguishable from a slow one, and the kernel is the only
     *     place that knows WHICH service is holding it.
     *
     * Empty string = omit from the status line. */
    char tor[48];
    char frontend[80];
};

/* Pure: true only when every leg is confirmed. NULL is not confirmed. */
bool boot_ready_legs_all_confirmed(const struct boot_ready_legs *l);
/* Pure: how many legs are confirmed, 0..4. NULL counts as 0.
 *
 * Holding READY extends the systemd start deadline, and an extension has
 * to be EARNED by an observable change or the deadline never arrives.
 * This count is the earning signal, and it is used MONOTONICALLY (only a
 * new high-water mark buys time) so a leg that flaps yes/no/yes cannot
 * push the deadline out forever by oscillating. */
unsigned boot_ready_legs_confirmed_count(const struct boot_ready_legs *l);
/* Pure: render the legs as `descriptor=yes listener=no ...` into `out`. */
void boot_ready_legs_describe(const struct boot_ready_legs *l,
                              char *out, size_t cap);

/* Withhold-evidence helpers (boot_sd_watchdog_evidence.c). Observation only. */
void boot_sd_watchdog_format_drive_fields(char *out, size_t cap,
                                          const char *active_cb,
                                          bool drive_active,
                                          const char *drive_label,
                                          int64_t drive_age_us);
void boot_sd_watchdog_live_drive_fields(char *out, size_t cap);
bool boot_sd_watchdog_format_task_line(char *out, size_t cap, long tid,
                                       const char *stat, const char *wchan,
                                       const char *syscall_text);
/* Withhold-edge thread snapshot plus the lock-evidence block (IO samples
 * `io_gap_us` apart). Returns the microseconds the lock-evidence block alone
 * took (0 when the snapshot was skipped or found no threads): the pet loop
 * shortens its next sleep by exactly that much, so the rest of the snapshot
 * costs what it cost before the block existed. */
int64_t boot_sd_watchdog_log_thread_snapshot(int64_t io_gap_us);
/* One line naming the progress_store_tx_lock holder ("free" when !held). */
bool boot_sd_watchdog_format_holder_line(char *out, size_t cap, bool held,
                                         long tid, const char *comm,
                                         int64_t held_us);
/* 0 = never truncate (state D, or a futex wait whose a0 is one of `locks`),
 * 1 = ordinary. Pure over the same stat/syscall text the snapshot reads. */
unsigned boot_sd_watchdog_task_priority(const char *stat,
                                        const char *syscall_text,
                                        const void *const *locks,
                                        size_t nlocks);
/* Fill order[] with the indices to print: every priority-0 task first, then
 * ordinary tasks until `cap` lines in total (priority ones are never cut).
 * Returns the count written. */
size_t boot_sd_watchdog_order_snapshot(const unsigned char *prio, size_t n,
                                       size_t cap, size_t *order);
/* A lock-evidence row as the truncation rule sees it (owner > 0 = a tid). */
struct boot_sd_lock_ref {
    unsigned long long addr;
    long               owner;
};
/* Truncation rule for lock evidence, pure over the scan arrays: every row's
 * owner becomes priority 0, then waiters (fx[i] == a row's addr) become
 * priority 0 while the priority-0 count stays below `cap`. Returns that
 * count. */
size_t boot_sd_watchdog_promote_lock_threads(unsigned char *prio,
                                             const long *tids,
                                             const unsigned long long *fx,
                                             size_t n,
                                             const struct boot_sd_lock_ref *rows,
                                             size_t nrows, size_t cap);

/* Disk-stall hold. When the ping would be withheld but every stalled thread
 * is readable and at least one is blocked in the kernel on disk IO (st=D with
 * an IO wchan), and network liveness is fresh, the pet thread keeps pinging
 * for at most BOOT_SD_DISK_HOLD_GRACE_US per stall episode. */
#define BOOT_SD_DISK_HOLD_GRACE_US (30LL * 60 * 1000000)
#define BOOT_SD_DISK_HOLD_LOG_US   (60LL * 1000000)

enum boot_sd_disk_hold_verdict {
    BOOT_SD_HOLD = 0,            /* keep pinging */
    BOOT_SD_HOLD_NO_PROC,        /* /proc task state unreadable */
    BOOT_SD_HOLD_NO_STALL,       /* no stalled pillar thread identified */
    BOOT_SD_HOLD_NO_IO_WAIT,     /* a stalled pillar is not waiting on disk IO
                                  * (itself or via a known lock's D+IO holder) */
    BOOT_SD_HOLD_NETWORK_STALE,  /* connman/socket thread/sweep not live */
    BOOT_SD_HOLD_GRACE_ELAPSED,  /* hold budget spent: withhold */
    BOOT_SD_HOLD_UNCONFIRMED,    /* same D thread not yet seen on 2 checks */
};
/* One stalled pillar thread's /proc text (NULL stat/wchan = unreadable). */
struct boot_sd_pillar_obs {
    long        tid;
    const char *stat;
    const char *wchan;
    const char *syscall;
};
/* A known lock and its recorded holder's /proc text (holder_tid 0 = free or
 * unknown; NULL holder_stat/wchan = unreadable). */
struct boot_sd_known_lock {
    const void *addr;
    long        holder_tid;
    const char *holder_stat;
    const char *holder_wchan;
};
/* Pure accumulator. Threads feed socket liveness; stalled pillars feed the
 * explanation. Fixture tests drive it directly. */
struct boot_sd_hold_acc {
    size_t seen, unreadable, pillars, explained;
    bool   socket_alive;
    long   d_tid;
};
bool boot_sd_watchdog_task_in_disk_wait(const char *stat, const char *wchan);
bool boot_sd_watchdog_task_is_live_socket_thread(const char *stat,
                                                 const char *wchan);
bool boot_sd_watchdog_pillar_explained(const struct boot_sd_pillar_obs *p,
                                       const struct boot_sd_known_lock *locks,
                                       size_t nlocks, long *d_tid);
void boot_sd_watchdog_hold_acc_add(struct boot_sd_hold_acc *a,
                                   const char *stat, const char *wchan);
void boot_sd_watchdog_hold_acc_add_pillar(
    struct boot_sd_hold_acc *a, const struct boot_sd_pillar_obs *p,
    const struct boot_sd_known_lock *locks, size_t nlocks);
enum boot_sd_disk_hold_verdict
boot_sd_watchdog_hold_acc_verdict(const struct boot_sd_hold_acc *a,
                                  bool connman_started, bool sweep_alive,
                                  int64_t held_us, int64_t grace_us);
/* HOLD only when the same D+IO thread explained the previous check too. */
enum boot_sd_disk_hold_verdict
boot_sd_watchdog_hold_confirm(enum boot_sd_disk_hold_verdict v, long d_tid,
                              long *prev_d_tid);
/* Live scan; pillar_tids are the stalled pillar threads. */
enum boot_sd_disk_hold_verdict
boot_sd_watchdog_disk_hold_scan(bool connman_started, bool sweep_alive,
                                int64_t held_us, const long *pillar_tids,
                                size_t npillars, long *d_tid, char *evidence,
                                size_t cap);
/* Tell the evidence code where cs_main lives (a known lock). */
void boot_sd_watchdog_register_cs_main(const void *cs_main);
/* NAMED mutex addresses: they label withhold-edge lock lines and let the
 * snapshot read a pthread owner tid. The disk-hold verdict reads exactly one
 * of them, BOOT_SD_NODE_DB_LOCK_NAME, as its fourth known lock (after the
 * activation mutex, progress_store_tx_lock and cs_main); a NULL address there
 * is skipped. Every other name is evidence only.
 * `name` must have static storage. A NULL `addr` clears that name's slot
 * (the slot keeps its name for a later re-register: names are never
 * released, so at most BOOT_SD_NAMED_LOCK_MAX distinct names ever exist).
 * False when the name is empty or every slot is taken. */
#define BOOT_SD_NAMED_LOCK_MAX 4
bool boot_sd_watchdog_register_named_lock(const char *name, const void *addr);
/* The name node.db's SQLite connection mutex is registered under (the hold
 * verdict's fourth known lock). */
#define BOOT_SD_NODE_DB_LOCK_NAME "node_db_conn"
#ifdef ZCL_TESTING
/* The known-lock table exactly as the disk-hold scan builds it (address,
 * recorded holder tid, holder /proc stat and wchan), copied into `out`.
 * Returns the number of entries written. The holder text points into static
 * storage that the next call overwrites. */
size_t boot_sd_watchdog_test_known_locks(struct boot_sd_known_lock *out,
                                         size_t cap);
#endif
/* Withhold-edge lock evidence as text, one line per '\n', at most
 * BOOT_SD_LOCK_EVIDENCE_MAX_LINES lines: the hot futex table (addresses with
 * >= 3 waiters, most first), every named address, each row's owner and its
 * task line, an IO sample pair `io_gap_us` apart for every D-state thread and
 * owner, and /proc/pressure/io. The live snapshot logs the same text. Returns
 * the number of lines written (0 when another scan is running). Test-only:
 * it takes the scan flag, so a production caller off the pet thread would
 * make the pet's scan report no /proc for that whole IO gap. */
#define BOOT_SD_LOCK_EVIDENCE_MAX_LINES 40
#define BOOT_SD_LOCK_EVIDENCE_IO_GAP_US (5LL * 1000000)
#ifdef ZCL_TESTING
size_t boot_sd_watchdog_format_lock_evidence(char *out, size_t cap,
                                             int64_t io_gap_us);
#endif
/* boot_sd_watchdog.c (the unit that owns clock and procfs reach) serves the
 * evidence code: sleep up to `gap_us` in <= 1 s slices, cut short by a pet
 * stop or shutdown, returning the microseconds waited; and the first line of
 * /proc/pressure/io (false when missing or unreadable). */
int64_t boot_sd_watchdog_evidence_sleep(int64_t gap_us);
bool boot_sd_watchdog_read_pressure_io(char *out, size_t cap);
/* One lock-evidence IO sample, parsed (no allocation: it runs on the pet
 * thread) from a /proc/self/task/<tid>/stat line: cpu_ticks = utime + stime,
 * majflt = major faults. Fields are counted after the LAST ')' so a comm with
 * spaces or parentheses cannot shift them. A short or malformed line returns
 * false and leaves out->ok false: the sample is unavailable, never a zero
 * that looks measured. */
struct boot_sd_io_sample {
    bool     ok;
    uint64_t cpu_ticks;
    uint64_t majflt;
};
bool boot_sd_watchdog_parse_io_sample(const char *stat,
                                      struct boot_sd_io_sample *out);
/* The io line for a sample pair `gap_us` apart. Both samples readable:
 * "cpu_ticks=a->b(+d) majflt=a->b(+d)"; otherwise each sample prints its
 * values or "unavailable". Block-IO bytes need the task io file, which the
 * allocation-free reader does not open, so they print
 * "blk_io_bytes=unavailable". */
void boot_sd_watchdog_format_io_line(char *out, size_t cap, long tid,
                                     const char *why,
                                     const struct boot_sd_io_sample *a,
                                     const struct boot_sd_io_sample *b,
                                     int64_t gap_us);
/* Pet-loop cadence around a ping edge. `withhold` is a withhold edge;
 * `old_us` is the edge cost base already had (pillar line, thread
 * snapshot), uncompensated as on base; `new_us` the lock-evidence block,
 * which is subtracted from the next sleep so the next decision lands at
 * edge_start + old_us + period_us exactly as on base. A resume edge or no
 * edge sleeps the full period. Clamped at 0. */
struct boot_sd_edge_cost {
    bool    withhold;
    int64_t old_us;
    int64_t new_us;
};
int64_t boot_sd_watchdog_next_sleep_us(int64_t period_us,
                                       const struct boot_sd_edge_cost *c);
/* The withhold-edge IO sample gap for a pet period: the full
 * BOOT_SD_LOCK_EVIDENCE_IO_GAP_US, capped at half the period so the block
 * fits inside the sleep it is subtracted from. */
int64_t boot_sd_watchdog_edge_io_gap_us(int64_t period_us);
/* Early warning: true (and *last_log_us = now_us) when any non-negative
 * pillar age exceeds half of `bound_us` and the previous warning is at least
 * BOOT_SD_EARLY_WARN_LOG_US old. Log only; it never feeds the pet decision. */
#define BOOT_SD_EARLY_WARN_LOG_US (60LL * 1000000)
bool boot_sd_watchdog_early_warn_due(const int64_t ages_us[3],
                                     int64_t bound_us, int64_t now_us,
                                     int64_t *last_log_us);
const char *boot_sd_watchdog_disk_hold_name(enum boot_sd_disk_hold_verdict v);
void boot_sd_watchdog_disk_hold_note(enum boot_sd_disk_hold_verdict v);
unsigned long boot_sd_watchdog_disk_hold_count(void);
void boot_sd_watchdog_format_hold_fields(char *out, size_t cap);

#ifdef ZCL_TESTING
/* Pillar 7's own refusal: a root supervisor sweep that has stopped advancing
 * withholds the systemd keepalive, so systemd restarts the process. A sweep
 * that has never run yet (heartbeat 0, very early boot) is not a wedge.
 * Exercised by tests/harness/src/test_supervisor_backstop.c. */
bool boot_sd_watchdog_test_sweep_alive(uint64_t sweep_heartbeat,
                                       int64_t sweep_age_us);
/* Test seam for the pure pet decision (tests/harness/src/test_sd_notify.c). */
bool boot_sd_watchdog_test_pet_decide(bool runtime_gate_alive);
/* The pet thread's real decision path, pet_decide(gate_with_hold(...)), with
 * the stalled-pillar observation injected (tids, connman started) in place of
 * the live supervisor/connman reads; everything else (sweep, /proc scan,
 * confirm, grace) runs as on the pet thread, on a fresh stall episode. */
bool boot_sd_watchdog_test_gate_decide(bool runtime_gate_alive,
                                       const long *pillar_tids, size_t n,
                                       bool connman_started);
bool boot_sd_watchdog_test_keepalive_supervisor(bool runtime_alive,
                                                bool sweep_alive,
                                                bool recent_progress);
bool boot_sd_watchdog_test_runtime_pillars(bool sweep_alive,
                                           bool tick_alive,
                                           bool connman_alive);
/* One runtime pillar: its loop marker is fresh, the kernel reports work, or
 * an explicit operation-specific bounded wait remains inside its deadline. */
bool boot_sd_watchdog_test_pillar_alive(bool marker_fresh, bool thread_working,
                                        bool bounded_wait_active);
/* The two connman loops, each judged by the rule above and then ANDed. */
bool boot_sd_watchdog_test_connman_alive(bool msg_marker_fresh,
                                         bool msg_working,
                                         bool dial_marker_fresh,
                                         bool dial_working,
                                         bool dial_bounded_wait_active);
#endif

/* ── boot_supervisor_backstop.c ──────────────────────────────────
 * Registers the independent supervisor-sweep-heartbeat watcher (Pillar 7
 * — "supervise the supervisor"; see util/supervisor_backstop.h) into the
 * runtime service kernel. The watcher's own thread + freeze decision
 * live in platform/modules/util/src/supervisor_backstop.c; this unit is only the
 * boot-composition glue, same one-call pattern as
 * boot_mem_pressure_register(). Called from
 * boot_register_runtime_services() (boot_services.c). */
bool boot_supervisor_backstop_register(struct boot_svc_ctx *svc);

/* ── boot_mem_pressure.c ────────────────────────────────────────
 * Memory-pressure organ (Rung 1 follow-on, docs/adr/0003-os-substrate-
 * verdict.md): registers platform/modules/util/mem_pressure's poll on the SAME health
 * periodic ring as boot_sd_watchdog — no dedicated thread. Called from
 * boot_register_runtime_services() (the boot_canary_watch.c pattern). */
bool boot_mem_pressure_register(struct boot_svc_ctx *svc);

/* ── utxo_mirror_sync (boot_runtime_sync_services.c) ────────────
 * Keep node.db's explorer `utxos` mirror synced to the authoritative
 * coins_kv set (nothing on the consensus path writes the mirror forward, so it
 * otherwise freezes at the cold-import seed height). The
 * service is additive + node.db-only — never touches the consensus coins_kv
 * write path. Registered into the runtime kernel by
 * boot_utxo_mirror_sync_register() (called from boot_register_runtime_services). */
bool boot_utxo_mirror_sync_register(struct boot_svc_ctx *svc);
bool boot_utxo_mirror_sync_start(void *ctx);
void boot_utxo_mirror_sync_stop(void *ctx);

/* ── boot_node_utilities.c ──────────────────────────────────────
 * Async observer that logs sync-pipeline transitions; wired by
 * app_init_services (boot_services.c) via event_observe_async(). The public
 * app_add_node / app_start_metrics / app_stop_metrics entry points (declared
 * in boot.h) also live in this TU. */
void boot_sync_state_logger(enum event_type type, uint32_t peer_id,
                            const void *payload, uint32_t payload_len,
                            void *ctx);

/* Wire the process_block tip-publication hooks + gap-fill kick (defined in
 * boot_tip_hooks.c) into the validation engine. Called once from
 * app_init_services. The teardown counterpart stays inline in app_shutdown_svc
 * since it passes NULLs and references no moved symbol. */
void boot_register_process_block_hooks(struct boot_svc_ctx *svc);

/* Open / close the reducer projection storage — the event_log + per-domain
 * projections — defined in boot_projections.c. Called once from
 * app_init_services / app_shutdown_svc. */
void boot_start_projection_storage(const char *datadir);

/* Post-READY: if this boot deferred progress.kv's integrity scan, hand it to
 * the paced background scanner now. No-op when nothing was deferred. Call
 * AFTER the node is serving — that is the whole point of the deferral. */
void boot_start_projection_bg_quick_check(void);
void boot_stop_projection_storage(void);

/* Projection warm-up: boot_start_projection_storage keeps the event log and
 * block_index_projection synchronous and arms the rest; the warm-up thread
 * (started right after the network kernel) opens the second progress.kv handle
 * and the mempool/peers/topology/znam/wallet/contacts/onion/hodl projections.
 * Until it finishes projection_store_db() is NULL (idle contract) and
 * RPC_READY_PROJECTION is clear. Stop joins it (bounded) before any store
 * closes; publish_rpc re-clears the bit after set_rpc_warmup_finished. */
void boot_start_projection_warmup(void);
void boot_projection_warmup_stop(void);
void boot_projection_warmup_publish_rpc(void);
#ifdef ZCL_TESTING
void boot_projection_warmup_test_hold(bool hold);
bool boot_projection_warmup_test_done(void);
#endif

/* Idempotent open of the append-only event_log. Called early from app_init so
 * the event-log singleton is published before the coins_tip read view
 * (coins_view_kv) and the other per-domain projections bind, then again (no-op
 * reuse) from the phase-4 fan-out. Returns true once the log is open. */
bool boot_ensure_event_log(const char *datadir);
bool boot_bind_wallet_replay_event_log(void);
bool boot_legacy_commitment_bootstrap_allowed(void);

/* Idempotent open of the block_index_projection (log-derived source for the
 * event-log boot rebuild). Hoisted so boot.c can open + publish + catch
 * up before the block-index load; the phase-4 fan-out call is a no-op reuse.
 * Requires the event log already published. Returns the projection or NULL. */
struct block_index_projection;
struct block_index_projection *boot_ensure_block_index_projection(
    const char *datadir);
#ifdef ZCL_TESTING
void boot_test_projection_opened(void (*hook)(struct block_index_projection *));
#endif
enum boot_projection_result { BOOT_PROJECTION_UNAVAILABLE, BOOT_PROJECTION_COMPLETE,
                              BOOT_PROJECTION_STOPPED, BOOT_PROJECTION_ERROR };
struct block_index_projection *boot_ensure_block_index_projection_stoppable(
    const char *datadir, enum boot_projection_result *result);

/* Shutdown phase order:
 * 1. stop externally visible services
 * 2. persist fast-restart state
 * 3. quiesce network and flush chainstate
 * 4. persist runtime-owned stores
 * 5. clear runtime registry and free owned resources
 */
void app_shutdown_svc(struct boot_svc_ctx *svc);
/* Joins the owned parameter loader at most once; false retains ownership. */
bool boot_params_join_owned(struct boot_svc_ctx *svc);
bool boot_wait_params_boundary(struct boot_svc_ctx *svc,
                               const struct app_context *ctx,
                               bool verifier_ready, bool phgr_ready);

/* Clean-marker gate (pure; unit-tested in test_debug_bundle). The
 * verified-clean marker is written iff the durability barrier held (coins
 * flushed, WAL checkpointed). An abandoned diagnostics capture retains owned
 * readers but never blocks the marker: durability_ok=true still permits the
 * write when diagnostics_drained=false, so abandoning only diagnostics can
 * never cost the next boot its ~180 s quick_check. durability_ok=false
 * always forbids it, even when the drain was clean. */
bool shutdown_clean_marker_permitted(bool durability_ok,
                                     bool diagnostics_drained);

/* Prints one "[shutdown]   <name> <ms>" sub-stage line for the time since
 * `since` and returns the clock now, so consecutive calls chain. */
int64_t shutdown_submark(const char *name, int64_t since);

struct connman;
/* Peer-state shutdown seam (unit-tested in test_net_bootstrap).
 * shutdown_save_peer_state: the runtime-persist save of banlist, peers.dat and
 * anchors; true on success (NULL connman counts as success), logged on
 * failure. shutdown_peer_state_before_free: clears cm->datadir only when
 * `saved`, so connman_free retries a failed save and skips a redundant one. */
bool shutdown_save_peer_state(struct connman *cm);
void shutdown_peer_state_before_free(struct connman *cm, bool saved);

/* Pure gate consulted when the offline-worker-drain deadline fires (pure;
 * unit-tested in test_debug_bundle). True iff the caller's own durable
 * output (a completed -mint-anchor / -full-fold bundle) already landed
 * before the offline worker join began, so a fired deadline there is an
 * already-durable success, never a false "durability NOT reached" exit. */
bool boot_offline_shutdown_durable_already(bool one_shot_output_durable);
/* app_shutdown_offline's call site: arms the offline-worker-drain deadline
 * (never skipped) and records the gate above so shutdown_stagewatch's alarm
 * decides a fired deadline on THIS stage using it (shutdown_stagewatch_
 * set_stage_durable_override), scoped to this stage only. */
void boot_offline_arm_worker_drain_stage(bool output_already_durable);

/* ── engine/composition/src/boot_services_shutdown.c ──────────────────────────────────── *
 * Drain background workers before app_shutdown_offline's destructive frees;
 * dependencies remain owned until every worker has actually exited. */
void boot_offline_join_workers_or_exit(const char *datadir);
/* Persist and close offline-mode stores after all writers are joined. Every
 * failed durability operation is logged; false forbids the clean marker. */
bool boot_offline_persist_runtime(struct node_db *ndb);
/* Mint the clean marker + stage receipt or terminate loudly with ownership
 * retained. This is the offline equivalent of app_shutdown_svc's barrier. */
void boot_offline_complete_durability_or_exit(const char *datadir,
                                               bool durability_ok);

/* ── engine/composition/src/boot_anchor_snapshot_reachability.c ─────────────────────── *
 * Shared between it and boot_refold_staged.c's real loaders/AUTO-ARM so path
 * resolution and reachability can never disagree about which file/checkpoint
 * they mean. See config/boot.h for the public predicate
 * (boot_refold_from_anchor_artifact_available[_ex]) these two back. */
bool boot_anchor_snapshot_path_resolve(struct node_db *ndb, char *buf,
                                       size_t cap);
struct sha3_utxo_checkpoint;
bool anchor_snapshot_verified_reachable(struct node_db *ndb,
                                        const struct sha3_utxo_checkpoint *cp);

/* Park the process alive-but-degraded after a boot-storage gate names its
 * blocker: never _exit()s into a Restart=always crash-loop, blocks until a
 * shutdown signal is observed, then returns false so the caller (app_init)
 * exits cleanly. Never returns true. Defined in boot.c; shared here so
 * other boot-storage-gate call sites (boot_node_db_gate.c) use the SAME
 * park path instead of duplicating the wait loop. */
bool boot_park_until_shutdown(const char *gate_name);

/* True while g_boot_app_ctx names a live -export-consensus-bundle run.
 * boot.c owns g_boot_app_ctx (kept static there); this accessor lets
 * boot_refuse.c's boot_gate_export_refusal() read it without exposing the
 * context pointer itself. Defined in boot.c. */
bool boot_export_mode_active(void);

/* Shared by boot_park_until_shutdown() (boot.c) and
 * boot_refuse_at_permanent_gate() (boot_refuse.c): true when the gate was
 * handled by a one-shot -export-consensus-bundle refusal, false when the
 * caller should proceed with its own (park or refuse) behaviour. Defined in
 * boot_refuse.c. */
bool boot_gate_export_refusal(const char *name);

/* Refuse the boot at a PERMANENT gate instead of parking at it: name the
 * blocker in boot_status.json, render one typed FATAL block carrying the
 * operator's own next command, and return false so app_init stops and main
 * exits non-zero. Never returns true.
 *
 * Choose this over boot_park_until_shutdown() whenever the gate fires before
 * the node serves anything. A park sends no READY=, so under Type=notify the
 * unit sits in `activating (start)` until TimeoutStartSec — 15.9 h on a fleet
 * node — while the process answers no RPC and the operator's `systemctl
 * status` never says failed. Defined in boot_refuse.c. */
bool boot_refuse_at_permanent_gate(const char *gate_name, const char *message,
                                   const struct boot_error_next *next,
                                   size_t next_count, const char *evidence);

/* ── engine/composition/src/boot_node_db_gate.c ──────────────────────────────────────
 * #7 supervision-coverage fix: node.db failing to open used to log a
 * warning and continue booting RAM-only (silently dropping wallet/chain
 * persistence). Names a PERMANENT blocker + parks alive-degraded like the
 * sibling boot-storage gates (crypto_params_missing, coins_view_integrity,
 * progress_kv_open). Always returns false (never advances past the gate);
 * app_init does `return boot_node_db_open_failed_gate(ctx->datadir);`. */
bool boot_node_db_open_failed_gate(const char *datadir);
bool boot_step_create_legacy_snapshot(struct app_context *ctx, struct node_db *ndb,
                                      struct wallet *wallet);
bool boot_node_db_migration_accept(struct node_db *ndb, int rc);

/* Opens the "db.open_migrate" boot step and arms its process-I/O evidence
 * probe, so a slow disk keeps earning start-timeout extensions instead of
 * being killed for being honest. Paired with boot_step_done() in app_init.
 * The measured cost this exists for is recorded at the definition. */
void boot_node_db_open_step_begin(void);

/* ── engine/composition/src/boot_regtest_shielded.c ─────────────────────────────────
 * -regtestshielded: activate Overwinter+Sapling from genesis on a REGTEST
 * node's runtime chain params only (the zcashd -nuparams equivalent).
 * No-op unless enabled; warns and does nothing without -regtest. */
void boot_apply_regtest_shielded(bool enabled, bool regtest);

bool boot_wallet_identity_ensure(struct node_db *ndb,
                                 const uint8_t network_genesis[32],
                                 const char *operator_lane);

void boot_wallet_credential_register_or_die(void);

#ifdef ZCL_TESTING
struct boot_blkidx_load_ctx;
bool boot_test_blocks_hydrate_applicable(const struct boot_blkidx_load_ctx *ctx);
/* Same arena gate shutdown uses after a confirmed flat save. */
void boot_test_shutdown_arena_gate(struct boot_svc_ctx *svc,
    const struct block_index_flat_identity *identity, int64_t row_count);
/* Exercise the same checked pending runtime-store opener as startup. */
bool boot_pending_mode_supported_test(const struct app_context *ctx);
bool boot_test_pending_runtime_stores_open(const char *datadir, struct node_db *ndb,
    struct coins_view_sqlite *coins, struct block_tree_db *tree);
#endif

#endif
