/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Focused tests for exact-to-the-zatoshi full-node monetary supply
 * accounting, mainnet subsidy summation parity, conservation checks, and
 * block-level unspendable/under-subsidy provenance auditing. */
#include "services/supply_accounting.h"
#include "chain/chainparams.h"
#include "chain/subsidy.h"
#include "config/command_catalog.h"
#include "controllers/chain_native_handlers.h"
#include "core/amount.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "util/safe_alloc.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_sa_fails = 0;

static void sa_expect(bool cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_sa_fails++;
    }
}

static void sa_test_mainnet_parity_and_format(void)
{
    chain_params_select(CHAIN_MAIN);
    const struct chain_params *cp = chain_params_get();
    sa_expect(cp != NULL, "mainnet params loaded");
    if (!cp) return;

    int64_t scheduled = 0;
    sa_expect(supply_scheduled_subsidy_total(3346234, &cp->consensus, &scheduled).ok,
              "scheduled subsidy total at h=3346234 succeeds");
    /* Exact consensus schedule sum 0..3346234 (independently verified against
     * full from-genesis replay): 1,052,468,906,250,000 zat. */
    sa_expect(scheduled == 1052468906250000LL,
              "scheduled subsidy at h=3346234 equals 1052468906250000 zat");

    char fmt[32];
    supply_format_zcl(scheduled, fmt, sizeof(fmt));
    sa_expect(strcmp(fmt, "10524689.06250000") == 0,
              "lossless ZCL formatting matches 10524689.06250000");
    supply_format_zcl(-40611646266LL, fmt, sizeof(fmt));
    sa_expect(strcmp(fmt, "-406.11646266") == 0,
              "negative ZCL formatting lossless");
    supply_format_zcl(INT64_MIN, fmt, sizeof(fmt));
    sa_expect(strcmp(fmt, "-92233720368.54775808") == 0,
              "INT64_MIN ZCL formatting lossless without UB");

    struct supply_block_audit audit;
    memset(&audit, 0, sizeof(audit));
    audit.blocks_audited = 3346235;
    audit.blocks_missing = 0;
    audit.burned_unspendable_zat = 0;
    audit.op_return_outputs = 4482;

    struct supply_snapshot_inputs in;
    memset(&in, 0, sizeof(in));
    in.height = 3346234;
    in.transactions = 1000000;
    in.utxo_count = 1342557;
    in.transparent_zat = 1047346854488661LL;
    in.sprout_monitored = true;
    in.sprout_zat = 3200000000000LL;
    in.sapling_monitored = true;
    in.sapling_zat = 1881440115073LL;
    in.params = &cp->consensus;
    in.block_audit = &audit;

    struct supply_report rep;
    sa_expect(supply_compute_report(&in, &rep).ok, "mainnet balance sheet computes");
    sa_expect(rep.conservation_ok, "mainnet balance sheet satisfies conservation");
    sa_expect(rep.overclaimed_zat == 0, "zero overclaimed zatoshi");
    sa_expect(rep.unclaimed_and_burned_zat == 40611646266LL,
              "exact 406.11646266 ZCL unclaimed gap");
    sa_expect(rep.exact_provenance_complete, "full block provenance complete");
    sa_expect(rep.unclaimed_coinbase_zat == 40611646266LL,
              "exact unclaimed coinbase attribution");
    sa_expect(rep.residual_zat == 0, "zero residual zatoshi");
}

static void sa_test_invariant_refusals(void)
{
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    sa_expect(cp != NULL, "regtest params loaded");
    if (!cp) return;

    int64_t scheduled = 0;
    sa_expect(!supply_scheduled_subsidy_total(-1, &cp->consensus, &scheduled).ok,
              "negative height refused");
    sa_expect(supply_scheduled_subsidy_total(10, &cp->consensus, &scheduled).ok,
              "regtest h=10 subsidy computed");

    struct supply_snapshot_inputs in;
    memset(&in, 0, sizeof(in));
    in.height = 10;
    in.transparent_zat = scheduled + 1;
    in.sprout_monitored = true;
    in.sapling_monitored = true;
    in.params = &cp->consensus;

    struct supply_report rep;
    sa_expect(supply_compute_report(&in, &rep).ok, "overclaim report computes");
    sa_expect(!rep.conservation_ok, "overclaim fails conservation_ok");
    sa_expect(rep.overclaimed_zat == 1, "exact 1 zat overclaim reported");

    in.transparent_zat = scheduled;
    in.sapling_monitored = false;
    sa_expect(supply_compute_report(&in, &rep).ok, "unmonitored pool report computes");
    sa_expect(!rep.conservation_ok && !rep.pools_monitored,
              "unmonitored shielded pool refuses conservation_ok");

    in.sapling_monitored = true;
    in.sprout_zat = -5;
    sa_expect(supply_compute_report(&in, &rep).ok, "negative pool report computes");
    sa_expect(!rep.conservation_ok, "negative pool fails conservation_ok");

    /* Deeply negative circulating must not overflow scheduled - circulating. */
    in.transparent_zat = 0;
    in.sprout_zat = INT64_MIN + 1;
    in.sapling_zat = 0;
    sa_expect(supply_compute_report(&in, &rep).ok, "deeply negative circulating handled safely");
    sa_expect(!rep.conservation_ok && rep.unclaimed_and_burned_zat == 0 &&
              rep.overclaimed_zat == 0,
              "deeply negative circulating refuses conservation with zeroed gap");
}

static void sa_test_block_audit_and_catalog(void)
{
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    if (!cp) return;

    struct block blk;
    block_init(&blk);
    blk.num_vtx = 2;
    blk.vtx = zcl_calloc(2, sizeof(struct transaction), "sa_test_txs");
    sa_expect(blk.vtx != NULL, "alloc test block txs");
    if (!blk.vtx) return;

    int64_t sub1 = get_block_subsidy(1, &cp->consensus);

    /* Coinbase mints 500 zat less than subsidy (unclaimed reward). */
    blk.vtx[0].num_vout = 1;
    blk.vtx[0].vout = zcl_calloc(1, sizeof(struct tx_out), "sa_test_cb");
    blk.vtx[0].vout[0].value = sub1 - 500;

    /* Tx 1 has one zero-value OP_RETURN and one 250-zat burned OP_RETURN. */
    blk.vtx[1].num_vout = 2;
    blk.vtx[1].vout = zcl_calloc(2, sizeof(struct tx_out), "sa_test_vout");
    blk.vtx[1].vout[0].value = 0;
    script_init(&blk.vtx[1].vout[0].script_pub_key);
    (void)script_push_op(&blk.vtx[1].vout[0].script_pub_key, OP_RETURN);
    blk.vtx[1].vout[1].value = 250;
    script_init(&blk.vtx[1].vout[1].script_pub_key);
    (void)script_push_op(&blk.vtx[1].vout[1].script_pub_key, OP_RETURN);

    struct supply_block_audit agg;
    memset(&agg, 0, sizeof(agg));
    /* Audit genesis (h=0) minting full sub0 + crafted block (h=1). */
    int64_t sub0 = get_block_subsidy(0, &cp->consensus);
    struct block gen;
    block_init(&gen);
    gen.num_vtx = 1;
    gen.vtx = zcl_calloc(1, sizeof(struct transaction), "sa_test_gen_tx");
    gen.vtx[0].num_vout = 1;
    gen.vtx[0].vout = zcl_calloc(1, sizeof(struct tx_out), "sa_test_gen_vout");
    gen.vtx[0].vout[0].value = sub0;
    sa_expect(supply_audit_block(&gen, 0, &cp->consensus, &agg).ok, "audit genesis");
    sa_expect(supply_audit_block(&blk, 1, &cp->consensus, &agg).ok, "audit block 1");
    sa_expect(agg.blocks_audited == 2 && agg.blocks_missing == 0,
              "audited 2 blocks with 0 missing");
    sa_expect(agg.under_subsidy_blocks == 1 && agg.under_subsidy_zat == 500,
              "detected 500 zat under-subsidy coinbase");
    sa_expect(agg.op_return_outputs == 2 && agg.op_return_nonzero_outputs == 1 &&
              agg.burned_unspendable_zat == 250,
              "detected exact 250 zat burned OP_RETURN");

    /* Reconcile block 0..1: circulating = sub0 + sub1 - 500 - 250. */
    struct supply_snapshot_inputs in;
    memset(&in, 0, sizeof(in));
    in.height = 1;
    in.transparent_zat = sub0 + sub1 - 750;
    in.sprout_monitored = true;
    in.sapling_monitored = true;
    in.params = &cp->consensus;
    in.block_audit = &agg;

    struct supply_report rep;
    sa_expect(supply_compute_report(&in, &rep).ok, "reconciled report computes");
    sa_expect(rep.conservation_ok && rep.exact_provenance_complete,
              "exact provenance complete on 2-block chain");
    sa_expect(rep.unclaimed_coinbase_zat == 500 &&
              rep.block_audit.burned_unspendable_zat == 250 &&
              rep.residual_zat == 0,
              "every zat accounted for: 500 unclaimed + 250 burned + circulating");

    block_free(&blk);
    block_free(&gen);

    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), "core.chain.supply", NULL);
    sa_expect(spec != NULL, "core.chain.supply registered in command catalog");
    sa_expect(spec != NULL && spec->input_schema &&
                  strcmp(spec->input_schema, "zcl.core_supply.input.v1") == 0,
              "core.chain.supply declares zcl.core_supply.input.v1");
    sa_expect(spec != NULL && spec->input_keys &&
                  strcmp(spec->input_keys, "audit_blocks") == 0,
              "core.chain.supply accepts audit_blocks input key");

    struct json_value bad_args;
    json_init(&bad_args);
    json_set_object(&bad_args);
    json_push_kv_str(&bad_args, "audit_blocks", "yes");
    struct zcl_native_body_err err;
    memset(&err, 0, sizeof(err));
    char *bad_out = zcl_native_supply_body(&bad_args, &err);
    sa_expect(bad_out == NULL && err.status == ZCL_NATIVE_BODY_INVALID,
              "zcl_native_supply_body refuses non-bool audit_blocks");
    free(bad_out);
    /* Null err pointer must remain safe on invalid input. */
    char *bad_out_null_err = zcl_native_supply_body(&bad_args, NULL);
    sa_expect(bad_out_null_err == NULL,
              "zcl_native_supply_body handles null err safely");
    free(bad_out_null_err);
    json_free(&bad_args);
}

int test_supply_accounting(void)
{
    g_sa_fails = 0;
    sa_test_mainnet_parity_and_format();
    sa_test_invariant_refusals();
    sa_test_block_audit_and_catalog();
    chain_params_select(CHAIN_MAIN);
    if (g_sa_fails == 0)
        printf("test_supply_accounting: all passed\n");
    return g_sa_fails;
}
