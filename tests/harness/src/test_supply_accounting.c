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
#include "test/test_core.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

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
    supply_block_audit_init(&audit);
    audit.blocks_audited = 3346235;
    audit.blocks_missing = 0;
    audit.audit_start_height = 0;
    audit.audit_end_height = 3346234;
    audit.under_subsidy_zat = 40611646266LL;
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
    sa_expect(rep.full_chain_audited && rep.exact_provenance_complete,
              "full block provenance complete when measured shortfall matches gap");
    sa_expect(rep.unclaimed_coinbase_zat == 40611646266LL,
              "exact unclaimed coinbase attribution");
    sa_expect(rep.residual_zat == 0, "zero residual zatoshi");
    sa_expect(strcmp(supply_conservation_mode(&rep), "audited") == 0,
              "exact match reports conservation_mode=audited");

    /* Non-tautology proof: if measured under_subsidy_zat + burned is LESS than
     * unclaimed_and_burned_zat (e.g. 500 zat of unclaimed fees), residual_zat
     * must expose +500 zat and exact_provenance_complete must be FALSE. */
    audit.under_subsidy_zat = 40611646266LL - 500LL;
    sa_expect(supply_compute_report(&in, &rep).ok, "partial attribution computes");
    sa_expect(rep.full_chain_audited && !rep.exact_provenance_complete,
              "unattributed residual refuses exact_provenance_complete");
    sa_expect(rep.unclaimed_coinbase_zat == 40611646266LL - 500LL,
              "unclaimed_coinbase_zat reports measured under_subsidy_zat");
    sa_expect(rep.residual_zat == 500LL, "positive residual exposes +500 zat gap");
    sa_expect(strcmp(supply_conservation_mode(&rep), "partial_audit") == 0,
              "non-zero residual downgrades conservation_mode to partial_audit");

    /* Negative residual proof: measured > gap must expose negative residual. */
    audit.under_subsidy_zat = 40611646266LL + 250LL;
    sa_expect(supply_compute_report(&in, &rep).ok, "negative residual computes");
    sa_expect(rep.full_chain_audited && !rep.exact_provenance_complete,
              "negative residual refuses exact_provenance_complete");
    sa_expect(rep.residual_zat == -250LL, "negative residual exposes -250 zat");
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

static void sa_test_block_audit_reconciliation(void)
{
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    if (!cp) return;

    struct block blk;    block_init(&blk);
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
    supply_block_audit_init(&agg);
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
    sa_expect(agg.audit_start_height == 0 && agg.audit_end_height == 1,
              "full audit span covers heights 0..1");
    sa_expect(agg.max_shortfall_height == 1 && agg.max_shortfall_zat == 500,
              "largest under-subsidy shortfall pinpointed at h=1 (500 zat)");
    sa_expect(agg.first_burn_height == 1,
              "first burned unspendable output pinpointed at h=1");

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
}

/* The catalog leaf must declare the audit flag and the range window keys
 * it reads. */
static void sa_test_catalog(void)
{
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), "core.chain.supply", NULL);
    sa_expect(spec != NULL, "core.chain.supply registered in command catalog");
    sa_expect(spec != NULL && spec->input_schema &&
                  strcmp(spec->input_schema, "zcl.core_supply.input.v1") == 0,
              "core.chain.supply declares zcl.core_supply.input.v1");
    sa_expect(spec != NULL && spec->input_keys &&
                  strcmp(spec->input_keys,
                         "audit_blocks,start_height,end_height") == 0,
              "core.chain.supply accepts audit_blocks,start_height,end_height "
              "input keys");
}

/* The native command body must refuse the same malformed inputs the RPC
 * layer refuses, before any RPC is attempted. */
static void sa_test_native_body_rejections(void)
{
    struct zcl_native_body_err err;

    struct json_value bad_args;
    json_init(&bad_args);
    json_set_object(&bad_args);
    json_push_kv_str(&bad_args, "audit_blocks", "yes");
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

    struct json_value bad_height_args;
    json_init(&bad_height_args);
    json_set_object(&bad_height_args);
    json_push_kv_bool(&bad_height_args, "audit_blocks", true);
    json_push_kv_str(&bad_height_args, "start_height", "707000");
    memset(&err, 0, sizeof(err));
    char *bad_height_out = zcl_native_supply_body(&bad_height_args, &err);
    sa_expect(bad_height_out == NULL && err.status == ZCL_NATIVE_BODY_INVALID,
              "zcl_native_supply_body refuses non-int start_height");
    free(bad_height_out);
    json_free(&bad_height_args);

    struct json_value bad_end_args;
    json_init(&bad_end_args);
    json_set_object(&bad_end_args);
    json_push_kv_bool(&bad_end_args, "audit_blocks", true);
    json_push_kv_real(&bad_end_args, "end_height", 707100.5);
    memset(&err, 0, sizeof(err));
    char *bad_end_out = zcl_native_supply_body(&bad_end_args, &err);
    sa_expect(bad_end_out == NULL && err.status == ZCL_NATIVE_BODY_INVALID,
              "zcl_native_supply_body refuses non-int end_height");
    free(bad_end_out);
    json_free(&bad_end_args);

    struct json_value no_audit_args;
    json_init(&no_audit_args);
    json_set_object(&no_audit_args);
    json_push_kv_int(&no_audit_args, "start_height", 707000);
    memset(&err, 0, sizeof(err));
    char *no_audit_out = zcl_native_supply_body(&no_audit_args, &err);
    sa_expect(no_audit_out == NULL && err.status == ZCL_NATIVE_BODY_INVALID,
              "zcl_native_supply_body refuses start_height without "
              "audit_blocks=true");
    free(no_audit_out);
    json_free(&no_audit_args);
}

/* Height-range audits: a partial window (1..1) never claims exact
 * provenance but still pinpoints anomalies; a full genesis-to-tip window
 * (0..1) does; a memset-zeroed accumulator converges to the same answers. */
static void sa_test_height_range_audit(void)
{
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    if (!cp) return;

    int64_t sub0 = get_block_subsidy(0, &cp->consensus);
    int64_t sub1 = get_block_subsidy(1, &cp->consensus);

    struct block blk;
    block_init(&blk);
    blk.num_vtx = 2;
    blk.vtx = zcl_calloc(2, sizeof(struct transaction), "sa_range_txs");
    if (!blk.vtx) return;
    blk.vtx[0].num_vout = 1;
    blk.vtx[0].vout = zcl_calloc(1, sizeof(struct tx_out), "sa_range_cb");
    blk.vtx[0].vout[0].value = sub1 - 500;
    blk.vtx[1].num_vout = 2;
    blk.vtx[1].vout = zcl_calloc(2, sizeof(struct tx_out), "sa_range_vout");
    blk.vtx[1].vout[0].value = 0;
    script_init(&blk.vtx[1].vout[0].script_pub_key);
    (void)script_push_op(&blk.vtx[1].vout[0].script_pub_key, OP_RETURN);
    blk.vtx[1].vout[1].value = 250;
    script_init(&blk.vtx[1].vout[1].script_pub_key);
    (void)script_push_op(&blk.vtx[1].vout[1].script_pub_key, OP_RETURN);

    struct block gen;
    block_init(&gen);
    gen.num_vtx = 1;
    gen.vtx = zcl_calloc(1, sizeof(struct transaction), "sa_range_gen");
    if (!gen.vtx) {
        block_free(&blk);
        return;
    }
    gen.vtx[0].num_vout = 1;
    gen.vtx[0].vout = zcl_calloc(1, sizeof(struct tx_out), "sa_range_gvout");
    gen.vtx[0].vout[0].value = sub0;

    struct supply_snapshot_inputs in;
    memset(&in, 0, sizeof(in));
    in.height = 1;
    in.transparent_zat = sub0 + sub1 - 750;
    in.sprout_monitored = true;
    in.sapling_monitored = true;
    in.params = &cp->consensus;

    /* Partial range audit of height 1 only: conservation still holds, but
     * exact provenance must be refused — the window skipped genesis. */
    struct supply_block_audit agg;
    supply_block_audit_init(&agg);
    in.block_audit = &agg;
    sa_expect(supply_audit_block(&blk, 1, &cp->consensus, &agg).ok,
              "partial-range audit of block 1 succeeds");

    struct supply_report rep;
    sa_expect(supply_compute_report(&in, &rep).ok,
              "partial-range report computes");
    sa_expect(rep.conservation_ok,
              "partial-range balance sheet still conserves");
    sa_expect(strcmp(supply_conservation_mode(&rep), "partial_audit") == 0,
              "partial-range audit reports conservation_mode=partial_audit");
    sa_expect(!rep.exact_provenance_complete,
              "partial range audit (1..1) never claims exact provenance");
    sa_expect(rep.block_audit.audit_start_height == 1 &&
              rep.block_audit.audit_end_height == 1,
              "partial range recorded as 1..1");
    sa_expect(rep.block_audit.max_shortfall_height == 1 &&
              rep.block_audit.max_shortfall_zat == 500,
              "partial range pinpoints max shortfall at h=1 (500 zat)");
    sa_expect(rep.block_audit.first_burn_height == 1,
              "partial range pinpoints first burn at h=1");

    /* Full genesis-to-tip audit 0..1: exact provenance, zero residual. */
    supply_block_audit_init(&agg);
    sa_expect(supply_audit_block(&gen, 0, &cp->consensus, &agg).ok,
              "full audit covers genesis");
    sa_expect(supply_audit_block(&blk, 1, &cp->consensus, &agg).ok,
              "full audit covers block 1");
    sa_expect(supply_compute_report(&in, &rep).ok, "full 0..1 report computes");
    sa_expect(rep.exact_provenance_complete && rep.residual_zat == 0,
              "full 0..1 audit earns exact provenance with zero residual");
    sa_expect(strcmp(supply_conservation_mode(&rep), "audited") == 0,
              "full 0..1 audit reports conservation_mode=audited");
    sa_expect(rep.unclaimed_coinbase_zat == 500 &&
              rep.block_audit.burned_unspendable_zat == 250,
              "full 0..1 audit attributes 500 unclaimed + 250 burned");

    /* Without block_audit: conservation_mode distinguishes derived from audited. */
    struct supply_report mode_rep;
    in.block_audit = NULL;
    sa_expect(supply_compute_report(&in, &mode_rep).ok, "derived report computes");
    sa_expect(mode_rep.conservation_ok &&
              strcmp(supply_conservation_mode(&mode_rep), "derived") == 0,
              "no-audit balance sheet reports conservation_mode=derived");
    sa_expect(strcmp(supply_conservation_mode(NULL), "unverified") == 0,
              "NULL report reports conservation_mode=unverified");
    in.sprout_monitored = false;
    sa_expect(supply_compute_report(&in, &mode_rep).ok, "unmonitored report computes");
    sa_expect(!mode_rep.conservation_ok &&
              strcmp(supply_conservation_mode(&mode_rep), "unverified") == 0,
              "unverified balance sheet reports conservation_mode=unverified");
    in.sprout_monitored = true;
    in.block_audit = &agg;

    /* A memset-zeroed accumulator (no init helper) converges to the same
     * span, pinpoint heights and provenance. */
    memset(&agg, 0, sizeof(agg));
    sa_expect(supply_audit_block(&gen, 0, &cp->consensus, &agg).ok,
              "memset accumulator audits genesis");
    sa_expect(supply_audit_block(&blk, 1, &cp->consensus, &agg).ok,
              "memset accumulator audits block 1");
    sa_expect(agg.audit_start_height == 0 && agg.audit_end_height == 1,
              "memset accumulator tracks the 0..1 span");
    sa_expect(agg.max_shortfall_height == 1 && agg.max_shortfall_zat == 500 &&
              agg.first_burn_height == 1,
              "memset accumulator pinpoints shortfall and burn heights");
    sa_expect(supply_compute_report(&in, &rep).ok,
              "memset accumulator report computes");
    sa_expect(rep.exact_provenance_complete && rep.residual_zat == 0,
              "memset 0..1 audit still earns exact provenance");

    block_free(&blk);
    block_free(&gen);
}

/* Disk-range audit: invalid windows are refused with EINVAL, and a walk
 * over an empty isolated datadir reports the requested window verbatim
 * with every body missing. */
static void sa_test_disk_range_audit(void)
{
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    if (!cp) return;

    struct supply_block_audit agg;
    struct zcl_result r = supply_audit_disk_blocks_range(
        NULL, "unused", NULL, -1, 5, &agg);
    sa_expect(!r.ok && r.code == EINVAL, "negative start_height refused");
    r = supply_audit_disk_blocks_range(NULL, "unused", NULL, 5, 3, &agg);
    sa_expect(!r.ok && r.code == EINVAL,
              "start_height greater than end_height refused");

    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "supply_range", "missing");
    struct main_state ms;
    main_state_init(&ms);
    r = supply_audit_disk_blocks_range(&ms, dir, &cp->consensus, 1, 1, &agg);
    sa_expect(r.ok, "missing-body range walk succeeds");
    sa_expect(agg.blocks_audited == 0 && agg.blocks_missing == 1,
              "range 1..1 over empty chain counts 1 missing body");
    sa_expect(agg.audit_start_height == 1 && agg.audit_end_height == 1,
              "range 1..1 records the requested window");
    sa_expect(agg.max_shortfall_height == -1 && agg.first_burn_height == -1,
              "missing bodies leave the pinpoint sentinels at -1");

    /* Legacy full-chain wrapper: 0..1 over the same empty chain. */
    r = supply_audit_disk_blocks(&ms, dir, &cp->consensus, 1, &agg);
    sa_expect(r.ok, "legacy wrapper walk succeeds");
    sa_expect(agg.blocks_audited == 0 && agg.blocks_missing == 2,
              "legacy wrapper covers heights 0..1");
    sa_expect(agg.audit_start_height == 0 && agg.audit_end_height == 1,
              "legacy wrapper records the 0..1 window");

    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
}

struct sa_rows_cap {
    struct supply_block_row rows[8];
    size_t count;
};

static bool sa_capture_row(const struct supply_block_row *row, void *ctx)
{
    struct sa_rows_cap *cap = ctx;
    if (cap->count < 8)
        cap->rows[cap->count++] = *row;
    return true;
}

static bool sa_build_row_block(struct block *blk, int64_t coinbase_val,
                               int64_t burn_val, bool with_burn)
{
    block_init(blk);
    size_t ntx = with_burn ? 2u : 1u;
    blk->vtx = zcl_calloc(ntx, sizeof(struct transaction), "sa_row_txs");
    if (!blk->vtx) return false;
    blk->num_vtx = ntx;
    blk->vtx[0].vout = zcl_calloc(1, sizeof(struct tx_out), "sa_row_cb");
    if (!blk->vtx[0].vout) { block_free(blk); return false; }
    blk->vtx[0].num_vout = 1;
    blk->vtx[0].vout[0].value = coinbase_val;
    if (with_burn) {
        blk->vtx[1].vout = zcl_calloc(1, sizeof(struct tx_out), "sa_row_burn");
        if (!blk->vtx[1].vout) { block_free(blk); return false; }
        blk->vtx[1].num_vout = 1;
        blk->vtx[1].vout[0].value = burn_val;
        script_init(&blk->vtx[1].vout[0].script_pub_key);
        (void)script_push_op(&blk->vtx[1].vout[0].script_pub_key, OP_RETURN);
    }
    return true;
}

static bool sa_abort_cb(const struct supply_block_row *row, void *ctx)
{
    (void)row;
    (void)ctx;
    return false;
}

static void sa_test_per_block_single_rows(const struct consensus_params *cp)
{
    int64_t sub1 = get_block_subsidy(1, cp);

    /* Fee-claiming block: coinbase = subsidy + 1234 -> fees_claimed=1234, unclaimed=0. */
    struct block b_fee;
    sa_expect(sa_build_row_block(&b_fee, sub1 + 1234, 0, false), "build fee block");
    struct supply_block_row row;
    sa_expect(supply_audit_block_row(&b_fee, 1, cp, &row).ok,
              "fee block per-block row audits");
    bool fee_ok = row.body_present && row.height == 1 && row.subsidy_zat == sub1 &&
                  row.coinbase_minted_zat == sub1 + 1234 &&
                  row.fees_claimed_zat == 1234 && row.unclaimed_subsidy_zat == 0 &&
                  row.burned_unspendable_zat == 0;
    sa_expect(fee_ok, "fee block row reports exact fees_claimed and zero unclaimed");
    block_free(&b_fee);

    /* Under-subsidy + OP_RETURN burn block. */
    struct block b_anom;
    sa_expect(sa_build_row_block(&b_anom, sub1 - 500, 250, true), "build anomaly block");
    sa_expect(supply_audit_block_row(&b_anom, 1, cp, &row).ok,
              "anomaly block per-block row audits");
    bool anom_ok = row.fees_claimed_zat == 0 && row.unclaimed_subsidy_zat == 500 &&
                   row.burned_unspendable_zat == 250 && row.burned_outputs == 1;
    sa_expect(anom_ok, "anomaly block row reports exact unclaimed + burned + burned_outputs");
    block_free(&b_anom);
}

static void sa_test_per_block_rows(void)
{
    chain_params_select(CHAIN_REGTEST);
    const struct chain_params *cp = chain_params_get();
    if (!cp) return;
    sa_test_per_block_single_rows(&cp->consensus);

    /* Oversized (>SUPPLY_AUDIT_ROWS_MAX) and inverted windows refused with EINVAL. */
    struct supply_block_audit agg;
    struct main_state ms;
    main_state_init(&ms);
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "supply_rows", "missing");
    struct zcl_result r = supply_audit_disk_blocks_each(
        &ms, dir, &cp->consensus, 0, (int32_t)SUPPLY_AUDIT_ROWS_MAX,
        false, NULL, NULL, &agg);
    sa_expect(!r.ok && r.code == EINVAL,
              "window of SUPPLY_AUDIT_ROWS_MAX+1 blocks refused with EINVAL");
    r = supply_audit_disk_blocks_each(
        &ms, dir, &cp->consensus, 5, 2, false, NULL, NULL, &agg);
    sa_expect(!r.ok && r.code == EINVAL,
              "inverted window start>end refused with EINVAL");

    struct sa_rows_cap cap = { .count = 0 };
    r = supply_audit_disk_blocks_each(
        &ms, dir, &cp->consensus, 1, 2, true, sa_capture_row, &cap, &agg);
    bool miss_ok = r.ok && agg.blocks_missing == 2 && cap.count == 2 &&
                   !cap.rows[0].body_present && cap.rows[0].height == 1 &&
                   !cap.rows[1].body_present && cap.rows[1].height == 2;
    sa_expect(miss_ok, "only_anomalies emits missing-body rows with body_present=false");

    r = supply_audit_disk_blocks_each(
        &ms, dir, &cp->consensus, 1, 2, false, sa_abort_cb, NULL, &agg);
    sa_expect(!r.ok, "callback returning false aborts per-block audit");
    main_state_free(&ms);
    test_cleanup_tmpdir(dir);
}

int test_supply_accounting(void)
{
    g_sa_fails = 0;
    sa_test_mainnet_parity_and_format();
    sa_test_invariant_refusals();
    sa_test_block_audit_reconciliation();
    sa_test_catalog();
    sa_test_native_body_rejections();
    sa_test_height_range_audit();
    sa_test_disk_range_audit();
    sa_test_per_block_rows();
    chain_params_select(CHAIN_MAIN);
    if (g_sa_fails == 0)
        printf("test_supply_accounting: all passed\n");
    return g_sa_fails;
}
