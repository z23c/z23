/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Block-level Sapling and Sprout proof collection for background validation.
 */
// one-result-type-ok:block-shielded-proof-predicate
/* Block-level shielded collection. Groth16 and Sprout proofs are only
 * accumulated here; bg_validation_proofs_flush.c verifies them. A false
 * return is a logged validation failure. */

#include "bg_validation_proofs_batch.h"

#include "consensus/upgrades.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "sapling/sapling_prover.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

static bool bg_size_mul(size_t a, size_t b, size_t *out)
{
    if (a != 0 && b > SIZE_MAX / a)
        return false; // raw-return-ok:overflow-guard
    *out = a * b;
    return true;
}

static void bg_groth_init(struct bg_groth_list *g, size_t stride)
{
    memset(g, 0, sizeof(*g));
    g->stride = stride;
    g->proof = g->fast_proof;
    g->pub = g->fast_pub;
    g->ref = g->fast_ref;
    g->cap = BG_PROOF_FAST;
}

static void bg_sprout_init(struct bg_sprout_list *s)
{
    memset(s, 0, sizeof(*s));
    s->ref = s->fast_ref;
    s->cap = BG_PROOF_FAST;
}

static void bg_groth_free(struct bg_groth_list *g)
{
    if (g->heap) {
        free(g->proof);
        free(g->pub);
        free(g->ref);
    }
    g->proof = NULL;
    g->pub = NULL;
    g->ref = NULL;
    g->heap = false;
}

static void bg_sprout_free(struct bg_sprout_list *s)
{
    if (s->heap)
        free(s->ref);
    s->ref = NULL;
    s->heap = false;
}

static bool bg_oom(struct bg_block_proof_failure *fail, int height, size_t tx)
{
    if (fail) {
        fail->kind = BG_BLOCK_PROOF_ALLOC;
        fail->tx_idx = tx;
        fail->desc_idx = 0;
    }
    LOG_FAIL("bg_validation",
             "verify_block_shielded_proofs: alloc failed h=%d tx=%zu",
             height, tx);
}

static bool bg_groth_grow(struct bg_groth_list *g)
{
    size_t ncap;
    size_t rows;
    struct groth16_proof *np;
    uint64_t (*nu)[4];
    struct bg_proof_ref *nr;

    if (g->cap > SIZE_MAX / 2)
        return false;
    ncap = g->cap * 2;
    if (!bg_size_mul(ncap, g->stride, &rows))
        return false; // raw-return-ok:caller-logs-oom
    np = zcl_calloc(ncap, sizeof(*np), "bg block proofs");
    nu = zcl_calloc(rows, sizeof(*nu), "bg block pub");
    nr = zcl_calloc(ncap, sizeof(*nr), "bg block refs");
    if (!np || !nu || !nr) {
        free(np);
        free(nu);
        free(nr);
        return false;
    }
    if (g->n > 0) {
        memcpy(np, g->proof, g->n * sizeof(*np));
        memcpy(nu, g->pub, g->n * g->stride * sizeof(*nu));
        memcpy(nr, g->ref, g->n * sizeof(*nr));
    }
    if (g->heap) {
        free(g->proof);
        free(g->pub);
        free(g->ref);
    }
    g->proof = np;
    g->pub = nu;
    g->ref = nr;
    g->cap = ncap;
    g->heap = true;
    return true;
}

static bool bg_sprout_grow(struct bg_sprout_list *s)
{
    size_t ncap;
    struct bg_sprout_ref *nr;

    if (s->cap > SIZE_MAX / 2)
        return false;
    ncap = s->cap * 2;
    nr = zcl_calloc(ncap, sizeof(*nr), "bg block sprout");
    if (!nr)
        return false;
    if (s->n > 0)
        memcpy(nr, s->ref, s->n * sizeof(*nr));
    if (s->heap)
        free(s->ref);
    s->ref = nr;
    s->cap = ncap;
    s->heap = true;
    return true;
}

static bool bg_groth_reserve(struct bg_groth_list *g, size_t *idx,
                             struct groth16_proof **proof,
                             uint64_t (**pub)[4])
{
    if (g->n == g->cap && !bg_groth_grow(g))
        return false;
    *idx = g->n;
    *proof = &g->proof[g->n];
    *pub = &g->pub[g->n * g->stride];
    return true;
}

static bool bg_sprout_push_all(struct bg_sprout_list *s,
                               const struct transaction *tx, size_t tx_idx)
{
    size_t j;

    for (j = 0; j < tx->num_joinsplit; j++) {
        if (s->n == s->cap && !bg_sprout_grow(s))
            return false;
        s->ref[s->n].tx = tx;
        s->ref[s->n].tx_idx = tx_idx;
        s->ref[s->n].js_idx = j;
        s->n++;
    }
    return true;
}

static void bg_set_fail(struct bg_block_proof_failure *fail,
                        enum bg_block_proof_kind kind, size_t tx, size_t desc)
{
    if (!fail)
        return;
    fail->kind = kind;
    fail->tx_idx = tx;
    fail->desc_idx = desc;
}

static bool bg_prepare_spends(struct bg_groth_list *spend, void *sctx,
                              const struct transaction *tx,
                              const struct uint256 *dts, int height,
                              size_t tx_idx, struct bg_block_proof_failure *fail)
{
    size_t j;

    for (j = 0; j < tx->num_shielded_spend; j++) {
        const struct spend_description *sd = &tx->v_shielded_spend[j];
        struct groth16_proof *proof = NULL;
        uint64_t (*pub)[4] = NULL;
        size_t idx = 0;

        if (!bg_groth_reserve(spend, &idx, &proof, &pub))
            return bg_oom(fail, height, tx_idx);
        if (!zclassic_sapling_spend_prepare(
                sctx, sd->cv.data, sd->anchor.data, sd->nullifier.data,
                sd->rk.data, sd->zkproof, sd->spend_auth_sig, dts->data,
                proof, pub)) {
            fprintf(stderr, "[bg-valid] Sapling spend check FAILED "
                    "h=%d tx=%zu spend=%zu\n", height, tx_idx, j);
            bg_set_fail(fail, BG_BLOCK_PROOF_SPEND_PREPARE, tx_idx, j);
            return false;
        }
        spend->ref[idx].tx_idx = tx_idx;
        spend->ref[idx].desc_idx = j;
        spend->n++;
    }
    return true;
}

static bool bg_prepare_outputs(struct bg_groth_list *output, void *sctx,
                               const struct transaction *tx, int height,
                               size_t tx_idx, struct bg_block_proof_failure *fail)
{
    size_t j;

    for (j = 0; j < tx->num_shielded_output; j++) {
        const struct output_description *od = &tx->v_shielded_output[j];
        struct groth16_proof *proof = NULL;
        uint64_t (*pub)[4] = NULL;
        size_t idx = 0;

        if (!bg_groth_reserve(output, &idx, &proof, &pub))
            return bg_oom(fail, height, tx_idx);
        if (!zclassic_sapling_output_prepare(
                sctx, od->cv.data, od->cm.data, od->ephemeral_key.data,
                od->zkproof, proof, pub)) {
            fprintf(stderr, "[bg-valid] Sapling output check FAILED "
                    "h=%d tx=%zu output=%zu\n", height, tx_idx, j);
            bg_set_fail(fail, BG_BLOCK_PROOF_OUTPUT_PREPARE, tx_idx, j);
            return false;
        }
        output->ref[idx].tx_idx = tx_idx;
        output->ref[idx].desc_idx = j;
        output->n++;
    }
    return true;
}

static bool bg_one_sapling(struct bg_groth_list *spend,
                           struct bg_groth_list *output,
                           const struct transaction *tx,
                           const struct uint256 *dts, int height,
                           size_t tx_idx, struct bg_block_proof_failure *fail)
{
    void *sctx;
    bool binding_ok;

    if (tx->num_shielded_spend == 0 && tx->num_shielded_output == 0)
        return true;
    sctx = zclassic_sapling_verification_ctx_init();
    if (!sctx) {
        bg_set_fail(fail, BG_BLOCK_PROOF_ALLOC, tx_idx, 0);
        LOG_FAIL("bg_validation",
                 "verify_block_shielded_proofs: sapling ctx init failed h=%d tx=%zu",
                 height, tx_idx);
    }
    if (!bg_prepare_spends(spend, sctx, tx, dts, height, tx_idx, fail) ||
        !bg_prepare_outputs(output, sctx, tx, height, tx_idx, fail)) {
        zclassic_sapling_verification_ctx_free(sctx);
        return false;
    }
    binding_ok = zclassic_sapling_final_check(
        sctx, tx->value_balance, tx->binding_sig, dts->data);
    zclassic_sapling_verification_ctx_free(sctx);
    if (!binding_ok) {
        fprintf(stderr, "[bg-valid] Sapling binding sig FAILED h=%d tx=%zu\n",
                height, tx_idx);
        bg_set_fail(fail, BG_BLOCK_PROOF_BINDING, tx_idx, 0);
        return false;
    }
    return true;
}

static bool bg_one_tx(struct bg_groth_list *spend, struct bg_groth_list *output,
                      struct bg_sprout_list *sprout, const struct transaction *tx,
                      int height, size_t tx_idx, uint32_t branch_id,
                      struct bg_block_proof_failure *fail)
{
    struct uint256 dts;
    int st;

    uint256_set_null(&dts);
    st = bg_validation_sighash_status(tx, height, tx_idx, branch_id, &dts);
    if (st != 0) {
        bg_set_fail(fail, st == 1 ? BG_BLOCK_PROOF_SIGHASH
                                  : BG_BLOCK_PROOF_JS_SIG,
                    tx_idx, 0);
        return false; // raw-return-ok:logged-in-sighash-status
    }
    if (!bg_sprout_push_all(sprout, tx, tx_idx))
        return bg_oom(fail, height, tx_idx);
    return bg_one_sapling(spend, output, tx, &dts, height, tx_idx, fail);
}

static bool bg_collect(struct bg_groth_list *spend, struct bg_groth_list *output,
                       struct bg_sprout_list *sprout, const struct block *block,
                       int height, const struct consensus_params *params,
                       struct bg_block_proof_failure *fail)
{
    uint32_t branch_id = consensus_current_epoch_branch_id(height, params);
    size_t i;

    for (i = 0; i < block->num_vtx; i++) {
        const struct transaction *tx = &block->vtx[i];
        if (tx->num_joinsplit == 0 && tx->num_shielded_spend == 0 &&
            tx->num_shielded_output == 0)
            continue;
        if (!bg_one_tx(spend, output, sprout, tx, height, i, branch_id, fail))
            return false; // raw-return-ok:logged-in-bg_one_tx
    }
    return true;
}

bool bg_validation_verify_block_shielded_proofs(
    const struct block *block, int height,
    const struct consensus_params *params, int num_workers,
    int64_t *proofs_out, struct bg_block_proof_failure *fail)
{
    struct bg_groth_list spend;
    struct bg_groth_list output;
    struct bg_sprout_list sprout;
    int64_t discard = 0;
    int64_t *out = proofs_out ? proofs_out : &discard;
    int64_t added = 0;
    bool ok;

    if (fail)
        memset(fail, 0, sizeof(*fail));
    if (!block || !params) {
        bg_set_fail(fail, BG_BLOCK_PROOF_ALLOC, 0, 0);
        return false;
    }
    bg_groth_init(&spend, 7);
    bg_groth_init(&output, 5);
    bg_sprout_init(&sprout);
    ok = bg_collect(&spend, &output, &sprout, block, height, params, fail);
    if (ok)
        ok = bg_validation_proofs_flush(&spend, &output, &sprout, height,
                                        num_workers, &added, fail);
    if (ok)
        *out += added;
    bg_groth_free(&spend);
    bg_groth_free(&output);
    bg_sprout_free(&sprout);
    return ok;
}
