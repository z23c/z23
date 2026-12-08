/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Exact-to-the-zatoshi full-node monetary supply accounting,
 * scheduled subsidy summation, shielded/transparent conservation checks, and
 * optional on-disk block unspendable/under-subsidy provenance auditing. */
#ifndef SERVICES_SUPPLY_ACCOUNTING_H
#define SERVICES_SUPPLY_ACCOUNTING_H

#include "util/result.h"
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

struct block;
struct consensus_params;
struct main_state;

/* Per-block or cumulative block-body audit metrics. */
struct supply_block_audit {
    int64_t blocks_audited;
    int64_t blocks_missing;
    int64_t coinbase_minted_zat;
    int64_t under_subsidy_blocks;
    int64_t under_subsidy_zat;
    int64_t burned_unspendable_zat;
    int64_t op_return_outputs;
    int64_t op_return_nonzero_outputs;
};

/* Inputs for computing a full-node supply conservation snapshot at `height`. */
struct supply_snapshot_inputs {
    int32_t height;
    int64_t transactions;
    int64_t utxo_count;
    int64_t transparent_zat;
    bool sprout_monitored;
    int64_t sprout_zat;
    bool sapling_monitored;
    int64_t sapling_zat;
    const struct consensus_params *params;
    const struct supply_block_audit *block_audit; /* optional; NULL if not run */
};

/* Complete monetary accounting snapshot at one atomic coins height.
 * Conservation equation:
 *   scheduled_subsidy_zat - unclaimed_and_burned_zat
 *       == transparent_zat + sprout_zat + sapling_zat
 * When block_audit covers all blocks 0..height with 0 missing blocks:
 *   unclaimed_and_burned_zat == unclaimed_coinbase_zat + burned_unspendable_zat
 *   residual_zat == 0. */
struct supply_report {
    int32_t height;
    int64_t transactions;
    int64_t utxo_count;
    int64_t scheduled_subsidy_zat;
    int64_t transparent_zat;
    bool sprout_monitored;
    int64_t sprout_zat;
    bool sapling_monitored;
    int64_t sapling_zat;
    int64_t circulating_zat;
    int64_t unclaimed_and_burned_zat;
    int64_t overclaimed_zat;
    bool pools_monitored;
    bool conservation_ok;
    bool has_block_audit;
    struct supply_block_audit block_audit;
    bool exact_provenance_complete;
    int64_t unclaimed_coinbase_zat;
    int64_t residual_zat;
};

/* Exact cumulative scheduled subsidy across heights 0..height using the
 * sealed consensus subsidy rule. Fails closed on negative height, null args,
 * or int64 overflow. */
struct zcl_result supply_scheduled_subsidy_total(int32_t height,
                                                 const struct consensus_params *params,
                                                 int64_t *out_zat);

/* Audit one full block for coinbase minted value, under-subsidy shortfall, and
 * provably unspendable outputs (OP_RETURN / oversize scripts). Accumulates
 * into *agg (caller initializes *agg to 0 before the first block). */
struct zcl_result supply_audit_block(const struct block *blk, int32_t height,
                                     const struct consensus_params *params,
                                     struct supply_block_audit *agg);

/* Walk heights 0..max_height in ms->chain_active, reading available block
 * bodies from datadir and accumulating supply_audit_block() into *agg.
 * Missing block bodies increment agg->blocks_missing without failing. */
struct zcl_result supply_audit_disk_blocks(struct main_state *ms,
                                           const char *datadir,
                                           const struct consensus_params *params,
                                           int32_t max_height,
                                           struct supply_block_audit *agg);

/* Compute the full monetary supply accounting report from live inputs. */
struct zcl_result supply_compute_report(const struct supply_snapshot_inputs *in,
                                        struct supply_report *out);

/* Format an exact signed zatoshi amount as lossless decimal ZCL
 * ("[-]D.DDDDDDDD"). Never uses floating-point arithmetic. */
void supply_format_zcl(int64_t zat, char *buf, size_t cap);

#endif /* SERVICES_SUPPLY_ACCOUNTING_H */
