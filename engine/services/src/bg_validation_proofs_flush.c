/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Block-wide verification of accumulated Sapling Groth16 and Sprout JoinSplit proofs.
 */
// one-result-type-ok:block-shielded-proof-flush
// supervisor-ok:ephemeral-block-workers-joined-before-return
/* Block-wide verification of accumulated Sapling Groth16 and Sprout JoinSplit
 * proofs. Valid blocks run one spend batch, one output batch, and parallel
 * Sprout verification across worker threads. Failures attribute the earliest
 * rejection in per-transaction stage order: JoinSplit, spend, output. */

#include "bg_validation_proofs_batch.h"

#include "primitives/transaction.h"
#include "sapling/sapling_prover.h"
#include "sapling/sprout.h"
#include "sapling/bn254.h"
#include "util/thread_registry.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>

#define BG_SPROUT_MAX_WORKERS 32

enum bg_sprout_rc {
    BG_SPROUT_OK = 0,
    BG_SPROUT_SKIP = 1,
    BG_SPROUT_FAIL = 2
};

struct bg_sprout_pool {
    struct bg_sprout_ref *items;
    size_t count;
    _Atomic size_t next;
};

struct bg_fail_cand {
    bool set;
    int stage; /* 0 = JoinSplit, 1 = spend, 2 = output */
    enum bg_block_proof_kind kind;
    size_t tx_idx;
    size_t desc_idx;
};

static void bg_sprout_verify_item(struct bg_sprout_ref *r)
{
    const struct transaction *tx = r->tx;
    const struct js_description *js = &tx->v_joinsplit[r->js_idx];
    uint8_t h_sig[32];
    bool ok;

    sprout_h_sig(js->random_seed.data, js->nullifiers[0].data,
                 js->nullifiers[1].data, tx->joinsplit_pubkey.data, h_sig);
    if (!js->use_groth) {
        if (!sprout_phgr_vk_loaded()) {
            r->rc = BG_SPROUT_SKIP;
            r->kind = BG_BLOCK_PROOF_NONE;
            return;
        }
        ok = sprout_verify_phgr13(
            js->proof, js->anchor.data, h_sig,
            js->macs[0].data, js->macs[1].data,
            js->nullifiers[0].data, js->nullifiers[1].data,
            js->commitments[0].data, js->commitments[1].data,
            (uint64_t)js->vpub_old, (uint64_t)js->vpub_new);
        r->rc = ok ? BG_SPROUT_OK : BG_SPROUT_FAIL;
        r->kind = ok ? BG_BLOCK_PROOF_NONE : BG_BLOCK_PROOF_SPROUT_PHGR;
        return;
    }
    ok = sprout_verify_groth16(
        js->proof, js->anchor.data, h_sig,
        js->macs[0].data, js->macs[1].data,
        js->nullifiers[0].data, js->nullifiers[1].data,
        js->commitments[0].data, js->commitments[1].data,
        (uint64_t)js->vpub_old, (uint64_t)js->vpub_new);
    r->rc = ok ? BG_SPROUT_OK : BG_SPROUT_FAIL;
    r->kind = ok ? BG_BLOCK_PROOF_NONE : BG_BLOCK_PROOF_SPROUT_GROTH;
}

static void *bg_sprout_worker(void *arg)
{
    struct bg_sprout_pool *pool = arg;
    for (;;) {
        size_t idx = atomic_fetch_add_explicit(&pool->next, 1,
                                               memory_order_relaxed);
        if (idx >= pool->count)
            break;
        bg_sprout_verify_item(&pool->items[idx]);
    }
    return NULL;
}

static void bg_sprout_run(struct bg_sprout_list *sprout, int num_workers)
{
    if (sprout->n == 0)
        return;
    if (sprout->n == 1 || num_workers <= 1) {
        for (size_t i = 0; i < sprout->n; i++)
            bg_sprout_verify_item(&sprout->ref[i]);
        return;
    }

    int nw = num_workers;
    if (nw > BG_SPROUT_MAX_WORKERS)
        nw = BG_SPROUT_MAX_WORKERS;
    if ((size_t)nw > sprout->n)
        nw = (int)sprout->n;

    struct bg_sprout_pool pool = {
        .items = sprout->ref,
        .count = sprout->n,
        .next = 0
    };
    pthread_t threads[BG_SPROUT_MAX_WORKERS];
    int spawned = 0;

    for (int i = 1; i < nw; i++) {
        if (thread_registry_spawn("bg-sprout", bg_sprout_worker, &pool, // thread-supervision-ok:joined-before-flush-returns
                                  &threads[spawned]) == 0)
            spawned++;
    }
    bg_sprout_worker(&pool);
    for (int i = 0; i < spawned; i++)
        pthread_join(threads[i], NULL);
}

static bool bg_groth_flush_list(const struct bg_groth_list *g, bool is_spend,
                                struct bg_proof_ref *bad_out)
{
    if (g->n == 0)
        return true;
    bool batch_ok = is_spend
        ? zclassic_sapling_spend_groth16_batch(g->proof, g->pub, g->n)
        : zclassic_sapling_output_groth16_batch(g->proof, g->pub, g->n);
    if (batch_ok)
        return true;

    for (size_t j = 0; j < g->n; j++) {
        bool one_ok = is_spend
            ? zclassic_sapling_spend_groth16_one(&g->proof[j],
                                                 &g->pub[j * g->stride])
            : zclassic_sapling_output_groth16_one(&g->proof[j],
                                                  &g->pub[j * g->stride]);
        if (!one_ok) {
            *bad_out = g->ref[j];
            return false; // raw-return-ok:caller logs earliest failure
        }
    }
    return true;
}

static void bg_consider_fail(struct bg_fail_cand *best, int stage,
                             enum bg_block_proof_kind kind,
                             size_t tx_idx, size_t desc_idx)
{
    if (!best->set ||
        tx_idx < best->tx_idx ||
        (tx_idx == best->tx_idx && stage < best->stage) ||
        (tx_idx == best->tx_idx && stage == best->stage &&
         desc_idx < best->desc_idx)) {
        best->set = true;
        best->stage = stage;
        best->kind = kind;
        best->tx_idx = tx_idx;
        best->desc_idx = desc_idx;
    }
}

static void bg_log_fail_cand(const struct bg_fail_cand *c, int height)
{
    if (c->kind == BG_BLOCK_PROOF_SPROUT_PHGR) {
        fprintf(stderr, "[bg-valid] Sprout PHGR13 proof FAILED "
                "h=%d tx=%zu js=%zu\n", height, c->tx_idx, c->desc_idx);
    } else if (c->kind == BG_BLOCK_PROOF_SPROUT_GROTH) {
        fprintf(stderr, "[bg-valid] Sprout Groth16 proof FAILED "
                "h=%d tx=%zu js=%zu\n", height, c->tx_idx, c->desc_idx);
    } else if (c->kind == BG_BLOCK_PROOF_SPEND_PROOF) {
        fprintf(stderr, "[bg-valid] Sapling spend proof FAILED "
                "h=%d tx=%zu spend=%zu\n", height, c->tx_idx, c->desc_idx);
    } else if (c->kind == BG_BLOCK_PROOF_OUTPUT_PROOF) {
        fprintf(stderr, "[bg-valid] Sapling output proof FAILED "
                "h=%d tx=%zu output=%zu\n", height, c->tx_idx, c->desc_idx);
    }
}

static bool bg_sprout_precedes_fail(const struct bg_sprout_ref *r,
                                    const struct bg_fail_cand *best)
{
    if (!best->set)
        return true;
    if (r->tx_idx != best->tx_idx)
        return r->tx_idx < best->tx_idx;
    if (best->stage > 0)
        return true;
    return r->js_idx < best->desc_idx;
}

bool bg_validation_proofs_flush(
    struct bg_groth_list *spend, struct bg_groth_list *output,
    struct bg_sprout_list *sprout, int height, int num_workers,
    int64_t *added, struct bg_block_proof_failure *fail)
{
    struct bg_fail_cand best = {0};
    struct bg_proof_ref bad_spend = {0};
    struct bg_proof_ref bad_output = {0};

    bg_sprout_run(sprout, num_workers);
    for (size_t i = 0; i < sprout->n; i++) {
        if (sprout->ref[i].rc == BG_SPROUT_FAIL) {
            bg_consider_fail(&best, 0,
                             (enum bg_block_proof_kind)sprout->ref[i].kind,
                             sprout->ref[i].tx_idx, sprout->ref[i].js_idx);
            break;
        }
    }

    if (!bg_groth_flush_list(spend, true, &bad_spend))
        bg_consider_fail(&best, 1, BG_BLOCK_PROOF_SPEND_PROOF,
                         bad_spend.tx_idx, bad_spend.desc_idx);
    if (!bg_groth_flush_list(output, false, &bad_output))
        bg_consider_fail(&best, 2, BG_BLOCK_PROOF_OUTPUT_PROOF,
                         bad_output.tx_idx, bad_output.desc_idx);

    int64_t sprout_ok = 0;
    for (size_t i = 0; i < sprout->n; i++) {
        if (!bg_sprout_precedes_fail(&sprout->ref[i], &best))
            break;
        if (sprout->ref[i].rc == BG_SPROUT_SKIP)
            bg_validation_note_phgr_skip(height, sprout->ref[i].tx_idx,
                                         sprout->ref[i].js_idx);
        else if (sprout->ref[i].rc == BG_SPROUT_OK)
            sprout_ok++;
    }

    if (best.set) {
        bg_log_fail_cand(&best, height);
        if (fail) {
            fail->kind = best.kind;
            fail->tx_idx = best.tx_idx;
            fail->desc_idx = best.desc_idx;
        }
        return false; // raw-return-ok:logged-above
    }

    if (added)
        *added = sprout_ok + (int64_t)spend->n + (int64_t)output->n;
    return true;
}
