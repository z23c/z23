/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * accept_to_mempool — the ONE shared mempool-acceptance gate used by
 * both the P2P `tx` handler and the RPC sendrawtransaction handler.
 * See validation/accept_to_mempool.h for the contract and the bug this
 * closes (unverified-sig / unverified-proof txs being relayed). */

#include "validation/accept_to_mempool.h"
#include "validation/check_transaction.h"
#include "validation/contextual_check_tx.h"
#include "domain/consensus/tx_structural.h"
#include "primitives/transaction.h"
#include "validation/txmempool.h"
#include "validation/chainstate.h"
#include "validation/main_constants.h"
#include "validation/main_state.h"
#include "validation/sighash.h"
#include "validation/tx_verifier.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "coins/coins_view.h"
#include "chain/chainparams.h"
#include "script/interpreter.h"
#include "script/script_flags.h"
#include "primitives/transaction_v6_wire.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdio.h>
#include <stdatomic.h>

static _Atomic(const struct mempool_backend_guard *) g_backend_guard;
static _Atomic(mempool_ironwood_verifier_fn) g_ironwood_verifier;

bool mempool_install_ironwood_verifier(mempool_ironwood_verifier_fn fn)
{
    if (!fn) return false;
    mempool_ironwood_verifier_fn expected = NULL;
    return atomic_compare_exchange_strong(&g_ironwood_verifier, &expected, fn) ||
           expected == fn;
}

static bool verify_v6_ironwood_bundle(const struct transaction *tx,
                                      uint32_t branch_id,
                                      const struct transaction_v6_prevout *prevs,
                                      size_t prev_count)
{
    if (tx->version != IRONWOOD_TX_VERSION)
        return true;
    if (!tx->v6_wire.data || tx->v6_wire.size == 0)
        return false;
    struct v6_wire_view v6v;
    if (v6_core_parse(tx->v6_wire.data, tx->v6_wire.size, &v6v) != V6_WIRE_OK)
        return false;
    if (v6v.ironwood.count == 0)
        return true;
    mempool_ironwood_verifier_fn fn = atomic_load(&g_ironwood_verifier);
    return fn && fn(tx, branch_id, prevs, prev_count);
}

bool mempool_install_backend_guard(const struct mempool_backend_guard *guard)
{
    if (!guard || !guard->acquire || !guard->release) return false;
    const struct mempool_backend_guard *expected = NULL;
    return atomic_compare_exchange_strong(&g_backend_guard, &expected, guard) ||
           expected == guard;
}

static const struct mempool_backend_guard *mempool_guard_enter(
    struct main_state *state)
{
    const struct mempool_backend_guard *guard = atomic_load(&g_backend_guard);
    if (!guard) {
        zcl_mutex_lock(&state->cs_main);
        return NULL;
    }
    for (;;) {
        guard->acquire();
        if (zcl_mutex_trylock(&state->cs_main)) return guard;
        guard->release();
        platform_sleep_ms(1);
    }
}

static void mempool_guard_leave(struct main_state *state,
                                const struct mempool_backend_guard *guard)
{
    zcl_mutex_unlock(&state->cs_main);
    if (guard) guard->release();
}

static void mempool_accept_detail(char *out, size_t cap, const char *detail)
{
    if (out && cap > 0)
        (void)snprintf(out, cap, "%s", detail && detail[0] ? detail : "invalid");
}

/* The chain object itself, not a copy and not the selected-chain global. */
static bool mempool_research_chain(const struct chain_params *params)
{
    if (!params)
        return false;
    const struct chain_research_descriptor *rehearsal =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    const struct chain_research_descriptor *release2 =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    return (rehearsal && params == rehearsal->chain) ||
           (release2 && params == release2->chain);
}

static uint32_t mempool_tx_branch_id(const struct chain_params *params,
                                     const struct transaction *tx,
                                     int next_height)
{
    if (tx && tx->version == IRONWOOD_TX_VERSION && mempool_research_chain(params)) {
        const struct chain_research_descriptor *release2 =
            chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
        if (release2 && params == release2->chain && release2->release)
            return release2->release->signing_branch_id;
        return UINT32_C(0x37a5165b);
    }
    return consensus_current_epoch_branch_id(next_height, &params->consensus);
}

/* Verify every transparent input's scriptSig against its prevout's
 * scriptPubKey. Mirrors the per-input check in connect_block.c exactly
 * (same flags, same branch id, same precomputed sighash data) so a tx
 * that passes here would also pass connect_block — and one that fails
 * here is one connect_block would have rejected too. Runs serially
 * (mempool txs are single, not whole blocks; the parallel workpool is
 * connect_block's optimisation for big blocks).
 *
 * Returns true iff all inputs verify. On a missing prevout returns
 * false via *missing_inputs (orphan, not a malicious script failure). */
static bool verify_tx_inputs_scripts(struct coins_view_cache *view,
                                     const struct transaction *tx,
                                     uint32_t branch_id,
                                     bool *missing_inputs)
{
    *missing_inputs = false;

    uint32_t flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;

    struct precomputed_tx_data txdata;
    precompute_tx_data(tx, &txdata);

    struct transaction_v6_prevout *v6_prevs = NULL;
    if (tx->version == IRONWOOD_TX_VERSION && tx->num_vin > 0) {
        v6_prevs = zcl_calloc(tx->num_vin, sizeof *v6_prevs, "mp_v6_prevs");
        if (!v6_prevs) return false;
        for (size_t k = 0; k < tx->num_vin; k++) {
            const struct tx_out *po = coins_view_cache_get_output_for(view, &tx->vin[k]);
            if (!po) { free(v6_prevs); *missing_inputs = true; return false; }
            v6_prevs[k] = (struct transaction_v6_prevout){
                .amount = po->value, .script = po->script_pub_key.data,
                .script_size = po->script_pub_key.size };
        }
    }
    for (size_t j = 0; j < tx->num_vin; j++) {
        const struct tx_out *prev_out =
            coins_view_cache_get_output_for(view, &tx->vin[j]);
        if (!prev_out) {
            /* Should not happen — caller already ran have_inputs — but
             * stay defensive: treat as orphan rather than a script
             * failure so an honest race doesn't earn a ban-score. */
            *missing_inputs = true;
            free(v6_prevs);
            return false;
        }

        struct tx_sig_checker tsc;
        tx_sig_checker_init_full(&tsc, tx, (unsigned int)j, prev_out->value,
                                 branch_id, &txdata, v6_prevs,
                                 v6_prevs ? tx->num_vin : 0);
        struct sig_checker checker = tx_make_sig_checker(&tsc);

        ScriptError serror = SCRIPT_ERR_OK;
        if (!verify_script(&tx->vin[j].script_sig,
                           &prev_out->script_pub_key,
                           flags, &checker, branch_id, &serror)) {
            free(v6_prevs);
            return false;
        }
    }
    bool iw_ok = verify_v6_ironwood_bundle(tx, branch_id, v6_prevs,
                                           v6_prevs ? tx->num_vin : 0);
    free(v6_prevs);
    return iw_ok;
}

/* When detail_out has room, write an empty string, then reject bad
 * arguments, a standalone coinbase, or a structural failure. */
static enum mempool_accept_result mempool_accept_context_free(
    struct tx_mempool *pool,
    const struct transaction *tx,
    char *detail_out,
    size_t detail_cap,
    bool research)
{
    if (detail_out && detail_cap > 0)
        detail_out[0] = '\0';
    if (!pool || !tx)
        return MEMPOOL_ACCEPT_INTERNAL_ERROR;

    /* Coinbase txs are only valid as the first tx of a block; they must
     * never be relayed standalone. */
    if (transaction_is_coinbase(tx)) {
        mempool_accept_detail(detail_out, detail_cap, "coinbase-standalone");
        return MEMPOOL_ACCEPT_INVALID;
    }

    /* 1. Structural / context-free checks. STANDALONE context on
     * purpose: a NEW tx always gets the strict post-Sapling 102000 size
     * cap regardless of history — the empirical oversize grandfather is
     * in-block only, matching zclassicd's AcceptToMemoryPool ->
     * CheckTransaction, which is always strict. */
    if (research) {
        struct domain_consensus_tx_structural_failure failure = {0};
        struct zcl_result structural =
            domain_consensus_check_transaction_structural_research(
                tx, DOMAIN_TX_CTX_STANDALONE, &failure);
        if (!structural.ok) {
            mempool_accept_detail(detail_out, detail_cap, failure.reject_reason);
            return MEMPOOL_ACCEPT_INVALID;
        }
        return MEMPOOL_ACCEPT_OK;
    }

    struct validation_state state;
    validation_state_init(&state);
    if (!check_transaction(tx, &state)) {
        mempool_accept_detail(detail_out, detail_cap, state.reject_reason);
        return MEMPOOL_ACCEPT_INVALID;
    }
    return MEMPOOL_ACCEPT_OK;
}

/* Store tip height and the lock-time cutoff, using the tip median-time-past
 * when a tip exists. Caller must hold cs_main (via mempool_guard_enter). */
static void mempool_read_tip_locked(struct main_state *main_state,
                                    int *tip_height,
                                    int64_t *lock_time_cutoff)
{
    *tip_height = active_chain_height(&main_state->chain_active);
    struct block_index *tip = active_chain_tip(&main_state->chain_active);
    *lock_time_cutoff = tip
        ? block_index_get_median_time_past(tip)
        : (int64_t)platform_time_wall_time_t();
}

static enum mempool_accept_result mempool_map_nullifier_result(
    enum coins_anchor_lookup_result nr,
    char *detail_out,
    size_t detail_cap)
{
    switch (nr) {
    case COINS_ANCHOR_MISSING:
        return MEMPOOL_ACCEPT_OK;
    case COINS_ANCHOR_FOUND:
        mempool_accept_detail(detail_out, detail_cap,
                              "nullifier-already-spent");
        return MEMPOOL_ACCEPT_CONFLICT;
    case COINS_ANCHOR_HISTORY_INCOMPLETE:
        mempool_accept_detail(detail_out, detail_cap,
                              "shielded-history-incomplete");
        return MEMPOOL_ACCEPT_UNVERIFIABLE;
    case COINS_ANCHOR_ERROR:
    default:
        mempool_accept_detail(detail_out, detail_cap, "shielded-store-error");
        return MEMPOOL_ACCEPT_UNVERIFIABLE;
    }
}

static enum mempool_accept_result mempool_map_anchor_result(
    enum coins_shielded_requirements_result sr,
    char *detail_out,
    size_t detail_cap)
{
    switch (sr) {
    case COINS_SHIELDED_REQUIREMENTS_OK:
        return MEMPOOL_ACCEPT_OK;
    case COINS_SHIELDED_REQUIREMENTS_MISSING_ANCHOR:
        mempool_accept_detail(detail_out, detail_cap,
                              "shielded-anchor-missing");
        return MEMPOOL_ACCEPT_MISSING_INPUTS;
    case COINS_SHIELDED_REQUIREMENTS_HISTORY_INCOMPLETE:
        mempool_accept_detail(detail_out, detail_cap,
                              "shielded-history-incomplete");
        return MEMPOOL_ACCEPT_UNVERIFIABLE;
    case COINS_SHIELDED_REQUIREMENTS_STORE_ERROR:
    default:
        mempool_accept_detail(detail_out, detail_cap, "shielded-store-error");
        return MEMPOOL_ACCEPT_UNVERIFIABLE;
    }
}

/* Cheap presence check for shielded transactions run under Guard #1 before
 * expensive Groth16 proofs: rejects missing transparent inputs, already-spent
 * nullifiers, or unknown anchors without spending proof-verification CPU.
 * Leaves HISTORY_INCOMPLETE for the authoritative post-proof guard so forged
 * proofs on test null views still classify as INVALID. */
static enum mempool_accept_result mempool_precheck_shielded_locked(
    struct tx_mempool *pool,
    struct coins_view_cache *coins_tip,
    const struct transaction *tx,
    int tip_height,
    char *detail_out,
    size_t detail_cap)
{
    struct coins_view tip_view;
    coins_view_cache_as_view(&tip_view, coins_tip);
    struct tx_mempool_view mp_view;
    tx_mempool_view_init(&mp_view, pool, &tip_view);
    struct coins_view_cache view;
    coins_view_cache_init(&view, &mp_view.view);

    enum mempool_accept_result res = MEMPOOL_ACCEPT_OK;
    if (!coins_view_cache_have_inputs(&view, tx)) {
        res = MEMPOOL_ACCEPT_MISSING_INPUTS;
    } else if (coins_view_cache_check_nullifiers(&view, tx) ==
               COINS_ANCHOR_FOUND) {
        if (tip_height > 0)
            (void)tx_mempool_remove_expired(pool, (unsigned int)tip_height);
        if (coins_view_cache_check_nullifiers(&view, tx) == COINS_ANCHOR_FOUND) {
            mempool_accept_detail(detail_out, detail_cap,
                                  "nullifier-already-spent");
            res = MEMPOOL_ACCEPT_CONFLICT;
        }
    }
    if (res == MEMPOOL_ACCEPT_OK &&
        coins_view_cache_check_shielded_requirements(&view, tx) ==
            COINS_SHIELDED_REQUIREMENTS_MISSING_ANCHOR) {
        mempool_accept_detail(detail_out, detail_cap,
                              "shielded-anchor-missing");
        res = MEMPOOL_ACCEPT_MISSING_INPUTS;
    }

    coins_view_cache_free(&view);
    return res;
}

static enum mempool_accept_result mempool_accept_snapshot_tip(
    struct tx_mempool *pool,
    struct coins_view_cache *coins_tip,
    struct main_state *main_state,
    const struct transaction *tx,
    int *tip_height,
    int64_t *lock_time_cutoff,
    char *detail_out,
    size_t detail_cap)
{
    *tip_height = 0;
    *lock_time_cutoff = (int64_t)platform_time_wall_time_t();
    enum mempool_accept_result precheck = MEMPOOL_ACCEPT_OK;
    const struct mempool_backend_guard *snapshot_guard =
        mempool_guard_enter(main_state);
    mempool_read_tip_locked(main_state, tip_height, lock_time_cutoff);
    if ((tx->num_joinsplit > 0 || tx->num_shielded_spend > 0) &&
        !contextual_check_tx_proofs_unverifiable(tx, *tip_height + 1))
        precheck = mempool_precheck_shielded_locked(
            pool, coins_tip, tx, *tip_height, detail_out, detail_cap);
    mempool_guard_leave(main_state, snapshot_guard);
    return precheck;
}

/* Return the accept result for the shielded contextual-check verdict. */
static enum mempool_accept_result mempool_accept_shielded(
    const struct transaction *tx,
    const struct chain_params *params,
    int next_height,
    char *detail_out,
    size_t detail_cap)
{
    /* 2. Height-aware shielded checks: JoinSplit Ed25519 signature,
     *    Sapling Groth16 spend/output proofs + binding signature, and
     *    Sprout zk-SNARK proofs. THIS is the proof verification the
     *    relay path was missing. dosLevel 100 mirrors the relay-time
     *    contextual check in zclassicd's AcceptToMemoryPool. */
    struct validation_state state;
    validation_state_init(&state);
    switch (contextual_check_transaction_verdict(tx, &state,
                                                 &params->consensus,
                                                 next_height, 100)) {
    case CONTEXTUAL_CHECK_PASS:
        break;
    case CONTEXTUAL_CHECK_UNVERIFIABLE:
        /* We hold no verdict on this transaction — we could not form one.
         * Reject it (never relay an unverified shielded tx) but report the
         * distinct result so the caller does not blame the sender for our
         * own missing keys / failed allocation. */
        mempool_accept_detail(detail_out, detail_cap, state.reject_reason);
        return MEMPOOL_ACCEPT_UNVERIFIABLE;
    case CONTEXTUAL_CHECK_REJECT:
        mempool_accept_detail(detail_out, detail_cap, state.reject_reason);
        return MEMPOOL_ACCEPT_INVALID;
    }
    return MEMPOOL_ACCEPT_OK;
}

static bool mempool_push_parent_txid(struct uint256 **arr,
                                     struct uint256 *stack_buf,
                                     size_t *cap,
                                     size_t *count,
                                     const struct uint256 *txid)
{
    for (size_t i = 0; i < *count; i++) {
        if (uint256_eq(&(*arr)[i], txid))
            return true;
    }
    if (*count == *cap) {
        size_t next_cap = (*cap) * 2;
        struct uint256 *next = (*arr == stack_buf)
            ? zcl_malloc(next_cap * sizeof(*next), "mp_parents")
            : zcl_realloc(*arr, next_cap * sizeof(*next), "mp_parents");
        if (!next)
            return false;
        if (*arr == stack_buf)
            memcpy(next, stack_buf, (*count) * sizeof(*next));
        *arr = next;
        *cap = next_cap;
    }
    (*arr)[(*count)++] = *txid;
    return true;
}

/* Verify transparent inputs exist in `view`, enforce coinbase maturity at
 * `next_height`, and collect any unconfirmed mempool parent txids. */
static enum mempool_accept_result mempool_check_inputs_and_maturity(
    struct coins_view_cache *coins_tip,
    struct coins_view_cache *view,
    const struct transaction *tx,
    int next_height,
    bool *spends_coinbase_out,
    struct uint256 **parents_out,
    struct uint256 *stack_parents,
    size_t *parents_cap,
    size_t *parents_count,
    char *detail_out,
    size_t detail_cap)
{
    *spends_coinbase_out = false;
    for (size_t i = 0; i < tx->num_vin; i++) {
        const struct uint256 *prev_hash = &tx->vin[i].prevout.hash;
        struct coins coin;
        coins_init(&coin);
        bool have = coins_view_cache_get_coins(view, prev_hash, &coin);
        if (!have || !coins_is_available(&coin, tx->vin[i].prevout.n)) {
            coins_free(&coin);
            return MEMPOOL_ACCEPT_MISSING_INPUTS;
        }
        if (coin.is_coinbase) {
            *spends_coinbase_out = true;
            if ((int64_t)next_height - (int64_t)coin.height < COINBASE_MATURITY) {
                coins_free(&coin);
                mempool_accept_detail(detail_out, detail_cap,
                                      "bad-txns-premature-spend-of-coinbase");
                return MEMPOOL_ACCEPT_INVALID;
            }
        }
        coins_free(&coin);
        if (!coins_view_cache_have_coins(coins_tip, prev_hash)) {
            if (!mempool_push_parent_txid(parents_out, stack_parents,
                                          parents_cap, parents_count,
                                          prev_hash))
                return MEMPOOL_ACCEPT_INTERNAL_ERROR;
        }
    }
    return MEMPOOL_ACCEPT_OK;
}

/* Reject absent inputs, immature coinbases, spent nullifiers, missing/unknown
 * shielded anchors, unbalanced values, or low relay fees, and store the fee. */
static enum mempool_accept_result mempool_accept_inputs_and_fee(
    struct tx_mempool *pool,
    struct coins_view_cache *coins_tip,
    struct coins_view_cache *view,
    const struct transaction *tx,
    int next_height,
    bool *spends_coinbase_out,
    struct uint256 **parents_out,
    struct uint256 *stack_parents,
    size_t *parents_cap,
    size_t *parents_count,
    char *detail_out,
    size_t detail_cap,
    int64_t *fee_out)
{
    *fee_out = 0;
    enum mempool_accept_result res = mempool_check_inputs_and_maturity(
        coins_tip, view, tx, next_height, spends_coinbase_out,
        parents_out, stack_parents, parents_cap, parents_count,
        detail_out, detail_cap);
    if (res != MEMPOOL_ACCEPT_OK)
        return res;

    res = mempool_map_nullifier_result(
        coins_view_cache_check_nullifiers(view, tx), detail_out, detail_cap);
    if (res != MEMPOOL_ACCEPT_OK)
        return res;

    res = mempool_map_anchor_result(
        coins_view_cache_check_shielded_requirements(view, tx),
        detail_out, detail_cap);
    if (res != MEMPOOL_ACCEPT_OK)
        return res;

    int64_t value_in = coins_view_cache_get_value_in(view, tx);
    if (value_in < 0) {
        mempool_accept_detail(detail_out, detail_cap, "input-value-invalid");
        return MEMPOOL_ACCEPT_INVALID;
    }

    int64_t value_out = transaction_get_value_out(tx);
    if (value_out < 0 || value_in < value_out) {
        mempool_accept_detail(detail_out, detail_cap, "value-balance-invalid");
        return MEMPOOL_ACCEPT_INVALID;
    }

    int64_t fee = value_in - value_out;
    *fee_out = fee;

    /* Every transaction pays the relay floor. A research chain admits no
     * zero-fee migration: a free relay path is a spam vector (owner
     * directive 2026-12-01; the removal is recorded in core/UNSEAL.md). */
    int64_t min_relay_fee = pool->min_relay_fee;
    if (min_relay_fee > 0 && fee < min_relay_fee)
        return MEMPOOL_ACCEPT_BELOW_FEE;
    return MEMPOOL_ACCEPT_OK;
}

/* Verify transparent input scripts and map failure to missing inputs or
 * invalid. */
static enum mempool_accept_result mempool_accept_transparent_scripts(
    struct coins_view_cache *coins_tip,
    const struct transaction *tx,
    uint32_t branch_id,
    char *detail_out,
    size_t detail_cap)
{
    /* Transparent scriptSig verification — a bad-sig tx is rejected here,
     * BEFORE add+relay. */
    bool missing_inputs = false;
    uint64_t alloc_failures = zcl_alloc_failure_count();
    if (!verify_tx_inputs_scripts(coins_tip, tx, branch_id,
                                  &missing_inputs)) {
        /* Running out of memory says nothing about the transaction or the peer
         * that sent it. */
        if (!missing_inputs && zcl_alloc_failure_count() != alloc_failures)
            return MEMPOOL_ACCEPT_INTERNAL_ERROR;
        if (!missing_inputs)
            mempool_accept_detail(detail_out, detail_cap,
                                  "transparent-script-invalid");
        return missing_inputs ? MEMPOOL_ACCEPT_MISSING_INPUTS
                              : MEMPOOL_ACCEPT_INVALID;
    }
    return MEMPOOL_ACCEPT_OK;
}

/* Add the transaction to the mempool atomically verifying parent presence,
 * conflict freedom, and ancestor chain depth. */
static enum mempool_accept_result mempool_accept_insert(
    struct tx_mempool *pool,
    const struct transaction *tx,
    const struct uint256 *hash,
    int64_t fee,
    int next_height,
    bool spends_coinbase,
    uint32_t branch_id,
    const struct uint256 *pool_parents,
    size_t num_pool_parents,
    char *detail_out,
    size_t detail_cap)
{
    struct mempool_entry entry;
    mempool_entry_init(&entry, tx, fee,
                       (int64_t)platform_time_wall_time_t(), 0.0,
                       (unsigned int)next_height,
                       num_pool_parents == 0,
                       spends_coinbase, branch_id);

    enum tx_mempool_add_status st = tx_mempool_add_with_parents(
        pool, hash, &entry, pool_parents, num_pool_parents);
    /* tx_mempool_add_with_parents deep-copies the entry. Always release this
     * staging copy to avoid leaking one full transaction per relay. */
    mempool_entry_free(&entry);

    switch (st) {
    case TX_MEMPOOL_ADD_OK:
        /* The post-add policy hook may evict synchronously after limits are
         * recomputed. Never report success/relay a candidate no longer owned. */
        return tx_mempool_exists(pool, hash) ? MEMPOOL_ACCEPT_OK
                                             : MEMPOOL_ACCEPT_INTERNAL_ERROR;
    case TX_MEMPOOL_ADD_DUPLICATE:
        return MEMPOOL_ACCEPT_DUPLICATE;
    case TX_MEMPOOL_ADD_CONFLICT:
        return MEMPOOL_ACCEPT_CONFLICT;
    case TX_MEMPOOL_ADD_MISSING_PARENT:
        return MEMPOOL_ACCEPT_MISSING_INPUTS;
    case TX_MEMPOOL_ADD_TOO_LONG_CHAIN:
        mempool_accept_detail(detail_out, detail_cap, "too-long-mempool-chain");
        return MEMPOOL_ACCEPT_TOO_LONG_CHAIN;
    case TX_MEMPOOL_ADD_ERROR:
    default:
        return MEMPOOL_ACCEPT_INTERNAL_ERROR;
    }
}

static enum mempool_accept_result mempool_check_conflict_or_expire(
    struct tx_mempool *pool,
    const struct transaction *tx,
    int tip_height)
{
    if (!tx_mempool_has_conflict(pool, tx))
        return MEMPOOL_ACCEPT_OK;
    if (tip_height > 0)
        (void)tx_mempool_remove_expired(pool, (unsigned int)tip_height);
    return tx_mempool_has_conflict(pool, tx)
        ? MEMPOOL_ACCEPT_CONFLICT : MEMPOOL_ACCEPT_OK;
}

/* Take the backend guard, recheck tip/conflict, run input, script, and
 * insertion checks over a temporary CCoinsViewMemPool overlay, then release. */
static enum mempool_accept_result mempool_accept_under_guard(
    struct tx_mempool *pool,
    struct coins_view_cache *coins_tip,
    struct main_state *main_state,
    const struct chain_params *params,
    const struct transaction *tx,
    const struct uint256 *hash,
    char *detail_out,
    size_t detail_cap)
{
    int64_t fee = 0;
    bool spends_coinbase = false;
    struct uint256 stack_parents[16];
    struct uint256 *parents = stack_parents;
    size_t parents_cap = 16;
    size_t num_parents = 0;

    const struct mempool_backend_guard *guard = mempool_guard_enter(main_state);

    int tip_height = 0;
    int64_t lock_time_cutoff = 0;
    mempool_read_tip_locked(main_state, &tip_height, &lock_time_cutoff);
    int next_height = tip_height + 1;
    uint32_t branch_id = mempool_tx_branch_id(params, tx, next_height);

    enum mempool_accept_result result = MEMPOOL_ACCEPT_OK;
    if (tx_mempool_exists(pool, hash))
        result = MEMPOOL_ACCEPT_DUPLICATE;
    else if (!is_final_tx(tx, next_height, lock_time_cutoff))
        result = MEMPOOL_ACCEPT_NONFINAL;
    else if (is_expiring_soon_tx(tx, next_height))
        result = MEMPOOL_ACCEPT_EXPIRING_SOON;
    else
        result = mempool_check_conflict_or_expire(pool, tx, tip_height);

    if (result == MEMPOOL_ACCEPT_OK) {
        struct coins_view tip_view;
        coins_view_cache_as_view(&tip_view, coins_tip);
        struct tx_mempool_view mp_view;
        tx_mempool_view_init(&mp_view, pool, &tip_view);
        struct coins_view_cache view;
        coins_view_cache_init(&view, &mp_view.view);

        result = mempool_accept_inputs_and_fee(
            pool, coins_tip, &view, tx, next_height, &spends_coinbase,
            &parents, stack_parents, &parents_cap, &num_parents,
            detail_out, detail_cap, &fee);
        if (result == MEMPOOL_ACCEPT_OK)
            result = mempool_accept_transparent_scripts(
                &view, tx, branch_id, detail_out, detail_cap);
        coins_view_cache_free(&view);
    }

    if (result == MEMPOOL_ACCEPT_OK)
        result = mempool_accept_insert(
            pool, tx, hash, fee, next_height, spends_coinbase, branch_id,
            parents, num_parents, detail_out, detail_cap);

    mempool_guard_leave(main_state, guard);
    if (parents != stack_parents)
        free(parents);
    return result;
}

enum mempool_accept_result accept_to_mempool_detailed(
    struct tx_mempool *pool,
    struct coins_view_cache *coins_tip,
    struct main_state *main_state,
    const struct chain_params *params,
    struct transaction *tx,
    char *detail_out,
    size_t detail_cap)
{
    enum mempool_accept_result result =
        mempool_accept_context_free(pool, tx, detail_out, detail_cap,
                                    mempool_research_chain(params));
    if (result != MEMPOOL_ACCEPT_OK)
        return result;

    if (!coins_tip || !main_state || !params)
        return MEMPOOL_ACCEPT_INTERNAL_ERROR;

    transaction_compute_hash(tx);
    struct uint256 hash = tx->hash;

    if (tx_mempool_exists(pool, &hash))
        return MEMPOOL_ACCEPT_DUPLICATE;

    int tip_height = 0;
    int64_t lock_time_cutoff = 0;
    result = mempool_accept_snapshot_tip(
        pool, coins_tip, main_state, tx, &tip_height, &lock_time_cutoff,
        detail_out, detail_cap);
    if (result != MEMPOOL_ACCEPT_OK)
        return result;

    int next_height = tip_height + 1;

    if (!is_final_tx(tx, next_height, lock_time_cutoff))
        return MEMPOOL_ACCEPT_NONFINAL;
    if (is_expiring_soon_tx(tx, next_height))
        return MEMPOOL_ACCEPT_EXPIRING_SOON;

    result = mempool_accept_shielded(tx, params, next_height,
                                     detail_out, detail_cap);
    if (result != MEMPOOL_ACCEPT_OK)
        return result;

    return mempool_accept_under_guard(pool, coins_tip, main_state, params,
                                      tx, &hash, detail_out, detail_cap);
}

enum mempool_accept_result accept_to_mempool(
    struct tx_mempool *pool,
    struct coins_view_cache *coins_tip,
    struct main_state *main_state,
    const struct chain_params *params,
    struct transaction *tx)
{
    return accept_to_mempool_detailed(pool, coins_tip, main_state, params, tx,
                                      NULL, 0);
}
