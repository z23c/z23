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

/* Per-block or cumulative block-body audit metrics. audit_start_height /
 * audit_end_height name the height span the accumulator covers; the
 * sentinel heights max_shortfall_height / first_burn_height are -1 until
 * an under-subsidy block / burned unspendable output is observed. */
struct supply_block_audit {
    int64_t blocks_audited;
    int64_t blocks_missing;
    int64_t coinbase_minted_zat;
    int64_t under_subsidy_blocks;
    int64_t under_subsidy_zat;
    int64_t burned_unspendable_zat;
    int64_t op_return_outputs;
    int64_t op_return_nonzero_outputs;
    int32_t audit_start_height;
    int32_t audit_end_height;
    int32_t max_shortfall_height;
    int64_t max_shortfall_zat;
    int32_t first_burn_height;
};

/* Initialize a block-audit accumulator: zeroed counters, an unset span, and
 * the -1 sentinel heights. Call before the first supply_audit_block(); the
 * supply_audit_disk_blocks*() walk initializes *agg itself. */
void supply_block_audit_init(struct supply_block_audit *agg);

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
 * When block_audit covers EVERY block 0..height with 0 missing blocks
 * (audit_start_height == 0, audit_end_height == height,
 * blocks_audited == height + 1, blocks_missing == 0), full_chain_audited is
 * set and the measured coinbase shortfalls + OP_RETURN burns are reconciled
 * against the derived gap WITHOUT algebraic tautology:
 *   unclaimed_coinbase_zat = block_audit.under_subsidy_zat
 *   residual_zat = unclaimed_and_burned_zat
 *                  - (unclaimed_coinbase_zat + block_audit.burned_unspendable_zat)
 *   exact_provenance_complete = (residual_zat == 0)
 * A positive residual_zat indicates unattributed gap (such as unclaimed
 * transaction fees or non-OP_RETURN unspendable outputs that a block-body
 * scan cannot observe without input UTXO values); a negative residual_zat
 * indicates an accounting mismatch. A partial-range audit never sets
 * full_chain_audited or exact_provenance_complete. */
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
    bool full_chain_audited;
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
 * into *agg, tracking the largest single-block under-subsidy shortfall
 * (max_shortfall_height / max_shortfall_zat) and the earliest height with a
 * non-zero burned unspendable output (first_burn_height). Prefer
 * supply_block_audit_init() before the first block; a memset-zeroed *agg
 * also converges to exact heights because the first audited block
 * establishes the covered span and resets the sentinel fields (no counter
 * can be nonzero before it). */
struct zcl_result supply_audit_block(const struct block *blk, int32_t height,
                                     const struct consensus_params *params,
                                     struct supply_block_audit *agg);

/* Walk heights start_height..end_height in ms->chain_active, reading
 * available block bodies from datadir and accumulating supply_audit_block()
 * into *agg (initialized here: requested range recorded, sentinels -1).
 * Missing block bodies increment agg->blocks_missing without failing. A
 * partial range (start_height > 0 or end_height below the report height)
 * must never be presented as full-chain provenance: supply_compute_report()
 * only marks exact_provenance_complete for a complete 0..height audit.
 * Refuses an invalid range (start_height < 0 or end_height < start_height)
 * with EINVAL before touching any state. */
struct zcl_result supply_audit_disk_blocks_range(struct main_state *ms,
                                                 const char *datadir,
                                                 const struct consensus_params *params,
                                                 int32_t start_height,
                                                 int32_t end_height,
                                                 struct supply_block_audit *agg);

/* Walk heights 0..max_height: the full-chain form, kept as a thin wrapper
 * over supply_audit_disk_blocks_range() so existing callers are unchanged. */
struct zcl_result supply_audit_disk_blocks(struct main_state *ms,
                                           const char *datadir,
                                           const struct consensus_params *params,
                                           int32_t max_height,
                                           struct supply_block_audit *agg);

/* Maximum number of blocks walked in one bounded per-block audit call. */
#define SUPPLY_AUDIT_ROWS_MAX 10000u

/* Per-block monetary supply breakdown for cross-node parity diffing. */
struct supply_block_row {
    int32_t height;
    bool body_present;
    int64_t subsidy_zat;
    int64_t coinbase_minted_zat;
    int64_t fees_claimed_zat;        /* max(0, coinbase_minted - subsidy) */
    int64_t unclaimed_subsidy_zat;   /* max(0, subsidy - coinbase_minted) */
    int64_t burned_unspendable_zat;
    uint64_t burned_outputs;
};

typedef bool (*supply_block_row_cb)(const struct supply_block_row *row,
                                    void *ctx);

/* Compute the exact per-block supply row for one in-memory block. */
struct zcl_result supply_audit_block_row(const struct block *blk,
                                         int32_t height,
                                         const struct consensus_params *params,
                                         struct supply_block_row *out);

/* Walk heights start_height..end_height (at most SUPPLY_AUDIT_ROWS_MAX blocks),
 * emitting per-block rows via `cb` (optionally filtered to anomalies: missing
 * body, unclaimed subsidy > 0, or burned unspendable > 0) and accumulating
 * totals into `agg`. Zero heap allocation; refuses invalid or oversized ranges
 * with EINVAL. */
struct zcl_result supply_audit_disk_blocks_each(
    struct main_state *ms, const char *datadir,
    const struct consensus_params *params,
    int32_t start_height, int32_t end_height, bool only_anomalies,
    supply_block_row_cb cb, void *cb_ctx,
    struct supply_block_audit *agg);

/* Compute the full monetary supply accounting report from live inputs. */
struct zcl_result supply_compute_report(const struct supply_snapshot_inputs *in,
                                        struct supply_report *out);

/* Distinguish how conservation_ok was established:
 *   "audited"       - full 0..height block audit with 0 missing and 0 residual
 *   "partial_audit" - conservation holds with a partial or incomplete body audit
 *   "derived"       - conservation holds by scheduled - circulating without audit
 *   "unverified"    - conservation_ok is false (or NULL report) */
const char *supply_conservation_mode(const struct supply_report *rep);

/* Format an exact signed zatoshi amount as lossless decimal ZCL
 * ("[-]D.DDDDDDDD"). Never uses floating-point arithmetic. */
void supply_format_zcl(int64_t zat, char *buf, size_t cap);

#endif /* SERVICES_SUPPLY_ACCOUNTING_H */
