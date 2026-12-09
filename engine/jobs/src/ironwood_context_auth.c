/* purpose: Bind private v6 authorization checks to a stable coin view. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "jobs/ironwood_context_auth.h"
#include "jobs/utxo_apply_ironwood.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "chain/chainparams.h"
#include "controllers/ironwood_bundle_auth.h"
#include "controllers/transaction_v6_transparent.h"
#include "primitives/block.h"
#include "primitives/transaction_v6_sighash.h"
#include "sapling/sapling.h"
#include "script/script.h"
#include "script/script_flags.h"
#include "services/ironwood_checked_wire.h"
#include "services/ironwood_verification_setup.h"
#include "services/research_rules_gate.h"
#include <stdlib.h>

static bool private_profile(void)
{
    return utxo_ironwood_active_profile(chain_params_get()) != NULL;
}

static bool supported_view(const struct v6_wire_view *view, uint32_t branch)
{
    return view->header.size >= 20 && zcl_read_u32_le(view->header.data + 8) == branch &&
        view->inputs <= MAX_TX_INPUTS && view->ironwood.count && !view->orchard.count;
}

static bool sapling_components_ok(const struct transaction *tx, uint32_t branch,
    const struct transaction_v6_prevout *prevouts, size_t n)
{
    if (!tx->num_shielded_spend && !tx->num_shielded_output) return true;
    if ((tx->num_shielded_spend && !tx->v_shielded_spend) ||
        (tx->num_shielded_output && !tx->v_shielded_output))
        return false;
    struct sighash_type all = { .raw = SIGHASH_ALL };
    struct uint256 digest;
    if (!transaction_v6_sighash(tx, n ? prevouts : NULL, n, NOT_AN_INPUT, all,
            NULL, 0, branch, &digest))
        return false;
    struct sapling_verification_ctx ctx;
    sapling_verification_ctx_init(&ctx);
    for (size_t i = 0; i < tx->num_shielded_spend; ++i) {
        const struct spend_description *spend = &tx->v_shielded_spend[i];
        if (!sapling_check_spend(&ctx, spend->cv.data, spend->anchor.data,
                spend->nullifier.data, spend->rk.data, spend->zkproof,
                spend->spend_auth_sig, digest.data))
            return false;
    }
    for (size_t i = 0; i < tx->num_shielded_output; ++i) {
        const struct output_description *output = &tx->v_shielded_output[i];
        if (!sapling_check_output(&ctx, output->cv.data, output->cm.data,
                output->ephemeral_key.data, output->zkproof))
            return false;
    }
    return sapling_final_check(&ctx, tx->value_balance, tx->binding_sig, digest.data);
}

static enum ironwood_context_auth_result resolve_one_input(const struct tx_in *in,
    utxo_apply_lookup_fn resolve, void *user, struct utxo_apply_lookup *coin)
{
    if (!resolve || outpoint_is_null(&in->prevout) ||
        !resolve(&in->prevout.hash, in->prevout.n, coin, user) || !coin->found)
        return IRONWOOD_CONTEXT_PREVOUT_UNAVAILABLE;
    if (coin->value < 0 || coin->value > MAX_MONEY || coin->script_len != 25)
        return IRONWOOD_CONTEXT_UNSUPPORTED;
    struct script script;
    script_set(&script, coin->script, coin->script_len);
    return script_is_p2pkh(&script) ? IRONWOOD_CONTEXT_COMPONENTS_OK : IRONWOOD_CONTEXT_UNSUPPORTED;
}

static enum ironwood_context_auth_result resolve_all_inputs(const struct transaction *tx,
    utxo_apply_lookup_fn resolve, void *user, struct utxo_apply_lookup *coins,
    struct transaction_v6_prevout *prevs)
{
    for (size_t i = 0; i < tx->num_vin; ++i) {
        enum ironwood_context_auth_result r =
            resolve_one_input(&tx->vin[i], resolve, user, &coins[i]);
        if (r != IRONWOOD_CONTEXT_COMPONENTS_OK) return r;
        prevs[i] = (struct transaction_v6_prevout){
            .amount = coins[i].value,
            .script = coins[i].script,
            .script_size = coins[i].script_len,
        };
    }
    return IRONWOOD_CONTEXT_COMPONENTS_OK;
}

static bool verify_all_p2pkh(const struct transaction *tx,
    const struct transaction_v6_prevout *prevs, size_t n, uint32_t branch,
    unsigned int script_flags)
{
    for (size_t i = 0; i < n; ++i) {
        if (!v6_transparent_verify_p2pkh(tx->v6_wire.data, tx->v6_wire.size,
                prevs, n, i, branch, script_flags).ok)
            return false;
    }
    return true;
}

static enum ironwood_context_auth_result authenticate_checked(
    const struct transaction *tx, uint32_t expected_branch, unsigned int script_flags,
    const struct v6_wire_view *view, utxo_apply_lookup_fn resolve, void *user)
{
    if (tx->num_shielded_spend != view->sapling_spends.count ||
        tx->num_shielded_output != view->sapling_outputs.count)
        return IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    size_t n = tx->num_vin;
    struct utxo_apply_lookup *coins = NULL;
    struct transaction_v6_prevout *prevs = NULL;
    enum ironwood_context_auth_result r = IRONWOOD_CONTEXT_COMPONENTS_OK;
    if (n > 0) {
        coins = zcl_calloc(n, sizeof *coins, "iw_ctx_coins");
        prevs = zcl_calloc(n, sizeof *prevs, "iw_ctx_prevs");
        if (!coins || !prevs) {
            free(prevs);
            free(coins);
            return IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
        }
        r = resolve_all_inputs(tx, resolve, user, coins, prevs);
    }
    if (r == IRONWOOD_CONTEXT_COMPONENTS_OK && n > 0 &&
        !verify_all_p2pkh(tx, prevs, n, expected_branch, script_flags))
        r = IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    if (r == IRONWOOD_CONTEXT_COMPONENTS_OK &&
        !ironwood_bundle_authenticate_checked(tx, expected_branch, prevs, n,
            ironwood_postnu63_verification_setup()).ok)
        r = IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    if (r == IRONWOOD_CONTEXT_COMPONENTS_OK &&
        !sapling_components_ok(tx, expected_branch, prevs, n))
        r = IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    free(prevs);
    free(coins);
    return r;
}

enum ironwood_context_auth_result ironwood_context_authenticate(
    const struct transaction *tx, uint32_t expected_branch, unsigned int script_flags,
    utxo_apply_lookup_fn resolve, void *user)
{
    const unsigned int required = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    if (!private_profile() || !tx || !expected_branch || (script_flags & required) != required)
        return IRONWOOD_CONTEXT_UNSUPPORTED;
    if (tx->num_joinsplit) return IRONWOOD_CONTEXT_UNSUPPORTED;
    struct v6_wire_view view;
    if (!ironwood_checked_wire(tx, MAX_BLOCK_SIZE, &view).ok)
        return IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    if (!supported_view(&view, expected_branch) || (tx->num_vin && !tx->vin))
        return IRONWOOD_CONTEXT_UNSUPPORTED;
    return authenticate_checked(tx, expected_branch, script_flags, &view, resolve, user);
}

uint32_t ironwood_context_signing_branch(const struct block_index *parent)
{
    const struct chain_research_descriptor *profile = utxo_ironwood_active_profile(chain_params_get());
    if (!profile)
        return 0;
    struct research_rules_binding local = { .params = profile->chain, .pin = NULL };
    struct research_rules_state rules = {0};
    return research_rules_gate_branch_id(&local, &rules, parent);
}

static bool tx_needs_v6_auth(const struct transaction *tx)
{
    return tx->version == IRONWOOD_TX_VERSION || tx->v6_wire.size || tx->v6_wire.data;
}

const char *ironwood_context_block_hold(const struct block *block,
    const struct block_index *parent, utxo_apply_lookup_fn resolve, void *user)
{
    if (!block || !block->vtx) return "full v6 authorization evidence";
    for (size_t i = 0; i < block->num_vtx; ++i)
        if (block->vtx[i].num_joinsplit) return "sprout migration authorization";
    uint32_t branch = ironwood_context_signing_branch(parent);
    const unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    for (size_t i = 0; i < block->num_vtx; ++i) {
        const struct transaction *tx = &block->vtx[i];
        if (!tx_needs_v6_auth(tx)) continue;
        if (transaction_is_coinbase(tx) ||
            ironwood_context_authenticate(tx, branch, flags, resolve, user) !=
                IRONWOOD_CONTEXT_COMPONENTS_OK)
            return "full v6 authorization evidence";
    }
    return NULL;
}
