/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Block-wide Sapling Groth16 and Sprout JoinSplit accumulators shared by
 * bg_validation_proofs_batch.c and bg_validation_proofs_flush.c. */

#ifndef ZCL_BG_VALIDATION_PROOFS_BATCH_H
#define ZCL_BG_VALIDATION_PROOFS_BATCH_H

#include "bg_validation_internal.h"
#include "sapling/bls12_381.h"

#include <stddef.h>
#include <stdint.h>

#define BG_PROOF_FAST 16

struct bg_proof_ref {
    size_t tx_idx;
    size_t desc_idx;
};

/* Spend stride is 7 public-input rows; output stride is 5. The stack
 * buffer holds the spend width so either list can start without a heap
 * allocation for the first BG_PROOF_FAST descriptions. */
struct bg_groth_list {
    struct groth16_proof fast_proof[BG_PROOF_FAST];
    uint64_t fast_pub[BG_PROOF_FAST * 7][4];
    struct bg_proof_ref fast_ref[BG_PROOF_FAST];
    struct groth16_proof *proof;
    uint64_t (*pub)[4];
    struct bg_proof_ref *ref;
    size_t n;
    size_t cap;
    size_t stride;
    bool heap;
};

struct bg_sprout_ref {
    const struct transaction *tx;
    size_t tx_idx;
    size_t js_idx;
    int rc;
    int kind;
    bool oom;
};

struct bg_sprout_list {
    struct bg_sprout_ref fast_ref[BG_PROOF_FAST];
    struct bg_sprout_ref *ref;
    size_t n;
    size_t cap;
    bool heap;
};

/* Verify every accumulated proof. On success *added is the accepted count
 * (PHGR skips excluded). On failure *fail names the earliest rejection in
 * per-transaction stage order: JoinSplit, then spend, then output. */
bool bg_validation_proofs_flush(
    struct bg_groth_list *spend, struct bg_groth_list *output,
    struct bg_sprout_list *sprout, int height, int num_workers,
    int64_t *added, struct bg_block_proof_failure *fail);

#endif
