/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * bg_validation_internal — sibling-private declarations shared between
 * bg_validation_service.c (the thread + public API) and the script/proof
 * verification translation units. This is not a public header. */

#ifndef ZCL_BG_VALIDATION_INTERNAL_H
#define ZCL_BG_VALIDATION_INTERNAL_H

#include "services/bg_validation_service.h"
#include "script/script.h"
#include "validation/sighash.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct transaction;
struct block;
struct block_undo;
struct block_index;
struct chain_params;

bool bg_validation_private_branch_changed(struct bg_validation_service *svc);

/* Read one exact active-chain body. `block` is caller-initialized in/out
 * storage: the retry path frees and reinitializes it, while an argument or
 * shutdown refusal leaves its existing ownership unchanged. A torn or falsely
 * flagged disk position enters the shared condition-driven repair rail and is
 * retried at the same height until a hash-verified replacement is readable or
 * shutdown begins. */
bool bg_validation_read_body_resilient(
    struct bg_validation_service *svc, int height, const char *datadir,
    enum bg_validation_state ready_state, struct block *block,
    struct block_index **index_out);
bool bg_validation_index_is_active(
    struct main_state *ms, int height, const struct block_index *expected);
enum bg_validation_block_outcome bg_validation_validate_canonical_block(
    struct main_state *ms, int height, const struct block *block,
    struct block_index *index, const char *datadir,
    const struct chain_params *params, int num_workers,
    size_t max_script_batch, int64_t *sigs_out, int64_t *proofs_out,
    int64_t *skips_out);
bool bg_validation_book_genesis(struct bg_validation_service *svc,
                                       const struct block_index *pindex);
void bg_validation_supervisor_heartbeat(
    const struct bg_validation_service *svc);

/* ── Single-block read-only full validation (bg_validation_verify_block.c) ──
 * Verifies Equihash + PoW, structure, contextual header, all shielded proofs,
 * and every transparent script sig (spent outputs recovered from undo data).
 * Never mutates the UTXO set. Returns false + LOG_WARN(height, reject_reason)
 * on any failure. Called by the genesis→tip walk AND the sampled re-verify. */
bool bg_validation_validate_block_proofs(const struct block *block,
                                         struct block_index *pindex,
                                         const char *datadir,
                                         const struct chain_params *params,
                                         int num_workers,
                                         size_t max_script_batch,
                                         int64_t *sigs_out,
                                         int64_t *proofs_out,
                                         int64_t *skips_out);
bool bg_validation_validate_block_proofs_deferred(const struct block *block,
    struct block_index *pindex, const char *datadir,
    const struct chain_params *params, int num_workers, size_t max_script_batch,
    int64_t *sigs_out, int64_t *proofs_out, int64_t *skips_out, bool *deferred);

/* Tally one verified block's undo-missing script skips and report whether
 * this block is the RISING EDGE of a suppression streak (the one block that
 * may LOG_WARN). `verified_with_undo` is true when the block's undo (rev)
 * record was present and parsed; only an UNBROKEN RUN of such blocks clears
 * the streak, so an interleaved gap cannot re-arm the warning per sample.
 * The forward walk streams that run at walk speed; under the sampler-only
 * regime it advances one block per draw, so re-announce is bounded below by
 * the sampler interval and can be tens of minutes or more (see
 * UNDO_SKIP_STREAK_CLEAR_RUN, bg_validation_verify_block.c).
 * On the edge, blocks_out and txs_out receive the post-increment totals also
 * published by bg_validation_get_undo_skip_stats(). */
bool bg_validation_note_undo_skips(int64_t skips, bool verified_with_undo,
                                   uint64_t *blocks_out, uint64_t *txs_out);

/* Walk-scoped rev / delta-undo readers (bg_validation_undo_cache.c).
 * One rev file handle, one scratch buffer, and one read-only progress
 * connection per thread. `magic` is the active chain pchMessageStart;
 * NULL or a header that does not match falls back to the capped read.
 * bg_validation_undo_cache_reset() drops that thread's handles. */
bool bg_validation_read_block_undo(struct block_undo *undo,
                                   const struct block_index *pindex,
                                   const char *datadir,
                                   const unsigned char magic[4],
                                   bool *out_of_memory);
bool bg_validation_read_delta_undo(struct block_undo *undo,
                                   const struct block *block,
                                   const struct block_index *pindex);
void bg_validation_undo_cache_reset(void);
uint64_t bg_validation_undo_cache_bytes_read(void);
uint64_t bg_validation_undo_cache_rev_opens(void);
uint64_t bg_validation_undo_cache_reader_opens(void);
int bg_validation_undo_cache_rev_held(void);
int bg_validation_undo_cache_reader_held(void);
size_t bg_validation_undo_cache_scratch_cap(void);

/* ── Parallel script verification (bg_validation_scripts.c) ───────── */

struct script_check_item {
    const struct transaction *tx;
    unsigned int input_index;
    int64_t amount;
    uint32_t branch_id;
    struct precomputed_tx_data txdata;
    struct script script_pub_key;
    uint32_t flags;
};

/* Verify all script items in parallel using num_workers threads.
 * Falls back to serial for small batches. */
bool bg_validation_verify_scripts_parallel(struct script_check_item *items,
                                           size_t count, int num_workers);

/* ── Shielded proof verification (bg_validation_proofs.c) ─────────── */

/* Verifies JoinSplit Ed25519 sigs, Sprout Groth16/PHGR13 proofs,
 * and Sapling spend/output proofs + binding signature.
 * Returns false on verification failure, sets *proofs_out. */
bool bg_validation_verify_shielded_proofs(const struct transaction *tx,
                                          int height, size_t tx_idx,
                                          uint32_t branch_id,
                                          int64_t *proofs_out);

/* 0 ok, 1 sighash failed, 2 JoinSplit Ed25519 failed. Logs on failure. */
int bg_validation_sighash_status(const struct transaction *tx,
                                 int height, size_t tx_idx,
                                 uint32_t branch_id,
                                 struct uint256 *dts);

/* First three missing-PHGR13-VK skips in the process LOG_WARN. */
void bg_validation_note_phgr_skip(int height, size_t tx_idx, size_t js_idx);

/* Why a block-level shielded pass rejected. desc_idx is the spend,
 * output, or JoinSplit index inside the transaction. */
enum bg_block_proof_kind {
    BG_BLOCK_PROOF_NONE = 0,
    BG_BLOCK_PROOF_SIGHASH = 1,
    BG_BLOCK_PROOF_JS_SIG = 2,
    BG_BLOCK_PROOF_SPROUT_PHGR = 3,
    BG_BLOCK_PROOF_SPROUT_GROTH = 4,
    BG_BLOCK_PROOF_SPEND_PREPARE = 5,
    BG_BLOCK_PROOF_SPEND_PROOF = 6,
    BG_BLOCK_PROOF_OUTPUT_PREPARE = 7,
    BG_BLOCK_PROOF_OUTPUT_PROOF = 8,
    BG_BLOCK_PROOF_BINDING = 9,
    BG_BLOCK_PROOF_ALLOC = 10
};

struct bg_block_proof_failure {
    enum bg_block_proof_kind kind;
    size_t tx_idx;
    size_t desc_idx;
};

struct consensus_params;

/* Block-wide shielded pass. Per transaction it runs the same sighash,
 * Ed25519, Sapling prepare, and binding-sig checks as
 * bg_validation_verify_shielded_proofs and fails immediately on those.
 * Sapling Groth16 and Sprout JoinSplit proofs are flushed once per block.
 * fail may be NULL. On success *proofs_out gains the accepted proof count. */
bool bg_validation_verify_block_shielded_proofs(
    const struct block *block, int height,
    const struct consensus_params *params, int num_workers,
    int64_t *proofs_out, struct bg_block_proof_failure *fail);

#endif /* ZCL_BG_VALIDATION_INTERNAL_H */
