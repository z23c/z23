/* purpose: Bind private v6 authorization checks to a stable coin view. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "jobs/ironwood_context_auth.h"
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

static bool private_profile(void)
{
    const struct chain_research_descriptor *p = chain_research_profile_current();
    return p && p == chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD) &&
        chain_params_get() == p->chain;
}

static bool supported_view(const struct v6_wire_view *view, uint32_t branch)
{
    return view->header.size >= 20 && zcl_read_u32_le(view->header.data + 8) == branch &&
        view->inputs <= 1 && view->ironwood.count && !view->orchard.count;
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

static enum ironwood_context_auth_result resolve_input(const struct transaction *tx,
    utxo_apply_lookup_fn resolve, void *user, struct utxo_apply_lookup *coin)
{
    if (!tx->num_vin) return IRONWOOD_CONTEXT_COMPONENTS_OK;
    if (!resolve || outpoint_is_null(&tx->vin[0].prevout) ||
        !resolve(&tx->vin[0].prevout.hash, tx->vin[0].prevout.n, coin, user) || !coin->found)
        return IRONWOOD_CONTEXT_PREVOUT_UNAVAILABLE;
    if (coin->value < 0 || coin->value > MAX_MONEY || coin->script_len != 25)
        return IRONWOOD_CONTEXT_UNSUPPORTED;
    struct script script;
    script_set(&script, coin->script, coin->script_len);
    return script_is_p2pkh(&script) ? IRONWOOD_CONTEXT_COMPONENTS_OK : IRONWOOD_CONTEXT_UNSUPPORTED;
}

static enum ironwood_context_auth_result authenticate_checked(
    const struct transaction *tx, uint32_t expected_branch, unsigned int script_flags,
    const struct v6_wire_view *view, utxo_apply_lookup_fn resolve, void *user)
{
    if (tx->num_shielded_spend != view->sapling_spends.count ||
        tx->num_shielded_output != view->sapling_outputs.count)
        return IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    struct utxo_apply_lookup coin = {0};
    enum ironwood_context_auth_result r = resolve_input(tx, resolve, user, &coin);
    if (r != IRONWOOD_CONTEXT_COMPONENTS_OK) return r;
    struct transaction_v6_prevout transparent = {coin.value, coin.script, coin.script_len};
    size_t n = tx->num_vin;
    const struct transaction_v6_prevout *prev = n ? &transparent : NULL;
    if (n && !v6_transparent_verify_p2pkh(tx->v6_wire.data, tx->v6_wire.size,
            prev, n, 0, expected_branch, script_flags).ok)
        return IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    if (!ironwood_bundle_authenticate_checked(tx, expected_branch, prev, n,
            ironwood_postnu63_verification_setup()).ok)
        return IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    if (!sapling_components_ok(tx, expected_branch, prev, n))
        return IRONWOOD_CONTEXT_CHECK_UNAVAILABLE;
    return IRONWOOD_CONTEXT_COMPONENTS_OK;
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
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    if (!profile || profile->id != CHAIN_RESEARCH_IRONWOOD || chain_params_get() != profile->chain)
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
