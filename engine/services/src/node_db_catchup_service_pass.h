/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: types and helpers shared by the node.db catchup pass and the
 * block-index translation unit.
 */

#ifndef ZCL_NODE_DB_CATCHUP_SERVICE_PASS_H
#define ZCL_NODE_DB_CATCHUP_SERVICE_PASS_H

#include "base/result.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct node_db;
struct block;
struct block_index;
struct active_chain;
struct wallet;
struct db_service;
struct catchup_sapling_tree;
struct node_db_catchup_block_mapping;

/* Lean-hole bookkeeping for one walk. The counters are only advanced by the
 * catchup_hole_* helpers; the walk keeps every log call itself. */
struct catchup_holes {
    int lean;
    int first_h;
    int missing_index;
    int first_missing_index_h;
    int missing_data;
    int missing_file;
    int first_missing_file_h;
    int first_missing_file_num;
    int suspicious;
    int skip_file;
};

/* The open batch plus the cursor facts needed to close it between heights. */
struct catchup_batch {
    int64_t t_start;
    int indexed_at_start;
    int last_committed_height;
    bool tx_open;
    bool busy_snapshot;
    bool bulk_mode;
};

enum catchup_frame_check {
    CATCHUP_FRAME_BOUND,
    CATCHUP_FRAME_HASH_MISMATCH,
    CATCHUP_FRAME_NO_INDEX_HASH,
};

enum catchup_wallet_scan {
    CATCHUP_WALLET_OK,
    CATCHUP_WALLET_TX_FAILED,
    CATCHUP_WALLET_DECRYPT_FAILED,
    CATCHUP_WALLET_SPEND_FAILED,
};

void catchup_active_begin(int start_height, int target_height);
void catchup_active_finish(void);
struct db_service *catchup_db_service(const struct node_db *ndb);
bool sync_block_lean(struct node_db *ndb, const struct block *blk,
                     const struct block_index *pindex,
                     const uint8_t prev_receipt[32], uint8_t out_receipt[32],
                     bool *receipt_stored);
void catchup_hole_note(struct catchup_holes *hl, int h);
bool catchup_hole_missing_index(struct catchup_holes *hl, int h);
bool catchup_hole_missing_data(struct catchup_holes *hl, int h);
bool catchup_hole_suspicious(struct catchup_holes *hl, int h);
bool catchup_hole_map_failed(struct catchup_holes *hl, int h, int nfile,
                             int code);
struct zcl_result catchup_map_if_needed(
    struct node_db_catchup_block_mapping *cache, int *cached_file,
    const char *datadir, int nfile);
enum catchup_frame_check catchup_frame_check(const struct block *blk,
                                            const struct block_index *pindex);
struct catchup_parallel_state;
struct catchup_witness_defer;
enum catchup_wallet_scan catchup_scan_wallet_block(
    struct node_db *ndb, struct block *blk, struct wallet *w, int h,
    int *wallet_hits, size_t *tx_i, size_t *spend_i);
enum catchup_wallet_scan catchup_scan_wallet_block_with_pool(
    struct node_db *ndb, struct block *blk, struct wallet *w, int h,
    int *wallet_hits, size_t *tx_i, size_t *spend_i,
    struct catchup_parallel_state *parallel);
int catchup_count_wallet_keys(const struct wallet *w);
bool catchup_witness_defer_before_block(struct node_db *ndb,
                                        const struct block *blk,
                                        struct catchup_witness_defer *defer);
bool catchup_tree_step(struct node_db *ndb, const struct active_chain *chain,
                       const struct block *blk,
                       struct catchup_sapling_tree *ct, int h,
                       struct wallet *w,
                       struct catchup_witness_defer *defer);
bool catchup_set_batch_tip(struct node_db *ndb,
                           const struct block_index *pindex, int h,
                           bool *busy_snapshot);
bool catchup_cycle_batch(struct node_db *ndb, int h, int indexed,
                         const struct block_index *tip, int tip_h,
                         struct catchup_batch *b,
                         struct catchup_sapling_tree *ct,
                         struct catchup_witness_defer *defer);
void catchup_abort_pass(bool *restore_ok);
bool catchup_reopen_batch_txn(struct node_db *ndb, int h,
                              bool *busy_snapshot_out);
void catchup_batch_committed(struct node_db *ndb, bool bulk_mode,
                             const struct catchup_sapling_tree *ct,
                             const struct block_index *pindex, int h,
                             int indexed, int total, int wallet_hits,
                             int64_t t_start);
int catchup_advance_sparse_tip(struct node_db *ndb,
                               const struct active_chain *chain,
                               const struct catchup_holes *hl, int indexed,
                               int total, int start, int chain_tip,
                               bool proven_authority, int32_t proven_applied);
bool catchup_args_invalid(const struct node_db *ndb,
                          const struct active_chain *chain);
bool catchup_pass_suppressed(void);
void catchup_pump_watchdog(int h);
void catchup_note_busy_snapshot(struct node_db *ndb, bool *busy_snapshot);
void catchup_capture_busy_snapshot(struct node_db *ndb, bool failed,
                                   struct catchup_batch *cb);
bool catchup_tip_hashed(const struct block_index *tip);
void catchup_final_commit_done(struct catchup_batch *cb,
                               int last_indexed_height,
                               const struct block_index *last_indexed_tip,
                               const struct catchup_sapling_tree *ct);
void catchup_print_summary(bool interrupted, int indexed, int64_t elapsed,
                           int tip);

#endif /* ZCL_NODE_DB_CATCHUP_SERVICE_PASS_H */
