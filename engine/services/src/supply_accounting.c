/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Exact-to-the-zatoshi full-node monetary supply accounting,
 * scheduled subsidy summation, shielded/transparent conservation checks, and
 * optional on-disk block unspendable/under-subsidy provenance auditing. */
#include "services/supply_accounting.h"

#include "base/checked.h"
#include "chain/chain.h"
#include "chain/subsidy.h"
#include "core/amount.h"
#include "primitives/block.h"
#include "script/script.h"
#include "storage/disk_block_io.h"
#include "util/log_macros.h"
#include "validation/main_state.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define SUPPLY_SUBSYS "supply"

static bool supply_add_nonneg(int64_t *acc, int64_t delta)
{
    uint64_t sum = 0;
    if (delta < 0 || *acc < 0 ||
        !zcl_u64_add((uint64_t)*acc, (uint64_t)delta, &sum) ||
        sum > (uint64_t)INT64_MAX)
        return false; // raw-return-ok:checked-nonneg-overflow
    *acc = (int64_t)sum;
    return true;
}

struct zcl_result supply_scheduled_subsidy_total(int32_t height,
                                                 const struct consensus_params *params,
                                                 int64_t *out_zat)
{
    if (!params || !out_zat || height < 0)
        return ZCL_ERR(-1, "invalid subsidy query (height=%d)", (int)height);
    int64_t total = 0;
    for (int64_t h = 0; h <= (int64_t)height; h++) {
        int64_t sub = get_block_subsidy((int)h, params);
        if (!supply_add_nonneg(&total, sub)) {
            LOG_WARN(SUPPLY_SUBSYS, "subsidy summation overflow at h=%lld",
                     (long long)h);
            return ZCL_ERR(-1, "subsidy summation overflow at h=%lld",
                           (long long)h);
        }
    }
    *out_zat = total;
    return ZCL_OK;
}

static bool supply_audit_tx_outputs(const struct transaction *tx, bool is_coinbase,
                                    int32_t height, int64_t *coinbase_out,
                                    struct supply_block_audit *agg)
{
    for (size_t v = 0; v < tx->num_vout; v++) {
        int64_t val = tx->vout[v].value;
        if (val < 0) {
            LOG_WARN(SUPPLY_SUBSYS, "negative output value in supply audit");
            return false;
        }
        if (is_coinbase && !supply_add_nonneg(coinbase_out, val)) {
            LOG_WARN(SUPPLY_SUBSYS, "coinbase sum overflow in supply audit");
            return false;
        }
        if (script_is_unspendable(&tx->vout[v].script_pub_key)) {
            agg->op_return_outputs++;
            if (val > 0) {
                agg->op_return_nonzero_outputs++;
                if (agg->first_burn_height < 0 || height < agg->first_burn_height)
                    agg->first_burn_height = height;
                if (!supply_add_nonneg(&agg->burned_unspendable_zat, val)) {
                    LOG_WARN(SUPPLY_SUBSYS, "burned sum overflow in supply audit");
                    return false;
                }
            }
        }
    }
    return true;
}

struct zcl_result supply_audit_block(const struct block *blk, int32_t height,
                                     const struct consensus_params *params,
                                     struct supply_block_audit *agg)
{
    if (!blk || !params || !agg || height < 0)
        return ZCL_ERR(-1, "invalid block audit arguments (height=%d)", (int)height);
    /* First audited block: fix the covered span and reset the sentinel
     * heights, so a caller that memset *agg (sentinels 0, span 0..0) also
     * converges to exact heights — supply_block_audit_init() is the
     * sanctioned initializer and makes this a no-op. No counter can be
     * nonzero before the first audited block, so nothing is lost. */
    if (agg->blocks_audited == 0) {
        agg->audit_start_height = height;
        agg->audit_end_height = height;
        agg->max_shortfall_height = -1;
        agg->first_burn_height = -1;
    } else {
        if (height < agg->audit_start_height)
            agg->audit_start_height = height;
        if (height > agg->audit_end_height)
            agg->audit_end_height = height;
    }
    int64_t subsidy = get_block_subsidy((int)height, params);
    if (subsidy < 0) {
        LOG_WARN(SUPPLY_SUBSYS, "invalid subsidy at h=%d", (int)height);
        return ZCL_ERR(-1, "invalid subsidy at h=%d", (int)height);
    }
    int64_t coinbase_out = 0;
    for (size_t i = 0; i < blk->num_vtx; i++) {
        if (!supply_audit_tx_outputs(&blk->vtx[i], i == 0, height,
                                     &coinbase_out, agg))
            return ZCL_ERR(-1, "output audit failed at h=%d", (int)height);
    }
    if (!supply_add_nonneg(&agg->coinbase_minted_zat, coinbase_out)) {
        LOG_WARN(SUPPLY_SUBSYS, "cumulative coinbase overflow at h=%d", (int)height);
        return ZCL_ERR(-1, "cumulative coinbase overflow at h=%d", (int)height);
    }
    if (coinbase_out < subsidy) {
        agg->under_subsidy_blocks++;
        int64_t shortfall = subsidy - coinbase_out;
        if (!supply_add_nonneg(&agg->under_subsidy_zat, shortfall)) {
            LOG_WARN(SUPPLY_SUBSYS, "under-subsidy sum overflow at h=%d", (int)height);
            return ZCL_ERR(-1, "under-subsidy sum overflow at h=%d", (int)height);
        }
        /* Strictly greater keeps the earliest height on ties and lets any
         * real shortfall (always >= 1 zat) beat a zeroed accumulator. */
        if (shortfall > agg->max_shortfall_zat) {
            agg->max_shortfall_zat = shortfall;
            agg->max_shortfall_height = height;
        }
    }
    agg->blocks_audited++;
    return ZCL_OK;
}

void supply_block_audit_init(struct supply_block_audit *agg)
{
    memset(agg, 0, sizeof(*agg));
    agg->max_shortfall_height = -1;
    agg->first_burn_height = -1;
}

struct zcl_result supply_audit_disk_blocks_range(struct main_state *ms,
                                                 const char *datadir,
                                                 const struct consensus_params *params,
                                                 int32_t start_height,
                                                 int32_t end_height,
                                                 struct supply_block_audit *agg)
{
    /* Range first: an invalid window is refused before any state is read. */
    if (start_height < 0 || end_height < start_height)
        return ZCL_ERR(EINVAL,
                       "invalid supply audit height range (start=%d end=%d)",
                       (int)start_height, (int)end_height);
    if (!ms || !datadir || !datadir[0] || !params || !agg)
        return ZCL_ERR(-1, "invalid disk supply audit arguments");
    supply_block_audit_init(agg);
    agg->audit_start_height = start_height;
    agg->audit_end_height = end_height;
    for (int64_t h = (int64_t)start_height; h <= (int64_t)end_height; h++) {
        struct block_index *pi = active_chain_at(&ms->chain_active, (int)h);
        struct block blk;
        if (!pi || !read_block_from_disk_index(&blk, pi, datadir)) {
            agg->blocks_missing++;
            continue;
        }
        struct zcl_result r = supply_audit_block(&blk, (int32_t)h, params, agg);
        block_free(&blk);
        if (!r.ok)
            return r;
    }
    return ZCL_OK;
}

struct zcl_result supply_audit_disk_blocks(struct main_state *ms,
                                           const char *datadir,
                                           const struct consensus_params *params,
                                           int32_t max_height,
                                           struct supply_block_audit *agg)
{
    return supply_audit_disk_blocks_range(ms, datadir, params, 0, max_height,
                                          agg);
}

struct zcl_result supply_audit_block_row(const struct block *blk,
                                         int32_t height,
                                         const struct consensus_params *params,
                                         struct supply_block_row *out)
{
    if (!blk || !params || !out || height < 0)
        return ZCL_ERR(EINVAL, "invalid per-block audit arguments (height=%d)",
                       (int)height);
    memset(out, 0, sizeof(*out));
    int64_t subsidy = get_block_subsidy((int)height, params);
    if (subsidy < 0)
        return ZCL_ERR(-1, "invalid subsidy at h=%d", (int)height);

    struct supply_block_audit one;
    supply_block_audit_init(&one);
    struct zcl_result r = supply_audit_block(blk, height, params, &one);
    if (!r.ok)
        return r;

    out->height = height;
    out->body_present = true;
    out->subsidy_zat = subsidy;
    out->coinbase_minted_zat = one.coinbase_minted_zat;
    out->fees_claimed_zat = one.coinbase_minted_zat > subsidy
                                ? one.coinbase_minted_zat - subsidy
                                : 0;
    out->unclaimed_subsidy_zat = one.under_subsidy_zat;
    out->burned_unspendable_zat = one.burned_unspendable_zat;
    out->burned_outputs = one.op_return_nonzero_outputs > 0
                              ? (uint64_t)one.op_return_nonzero_outputs
                              : 0u;
    return ZCL_OK;
}

static bool supply_row_is_anomaly(const struct supply_block_row *row)
{
    return !row->body_present || row->unclaimed_subsidy_zat > 0 ||
           row->burned_unspendable_zat > 0;
}

static struct zcl_result supply_audit_one_disk_row(
    struct main_state *ms, const char *datadir,
    const struct consensus_params *params, int32_t height,
    struct supply_block_audit *agg, struct supply_block_row *row)
{
    memset(row, 0, sizeof(*row));
    row->height = height;
    row->subsidy_zat = get_block_subsidy((int)height, params);
    if (row->subsidy_zat < 0)
        return ZCL_ERR(-1, "invalid subsidy at h=%d", (int)height);

    struct block_index *pi = active_chain_at(&ms->chain_active, (int)height);
    struct block blk;
    if (!pi || !read_block_from_disk_index(&blk, pi, datadir)) {
        agg->blocks_missing++;
        return ZCL_OK;
    }
    struct zcl_result r = supply_audit_block_row(&blk, height, params, row);
    if (r.ok)
        r = supply_audit_block(&blk, height, params, agg);
    block_free(&blk);
    return r;
}

struct zcl_result supply_audit_disk_blocks_each(
    struct main_state *ms, const char *datadir,
    const struct consensus_params *params,
    int32_t start_height, int32_t end_height, bool only_anomalies,
    supply_block_row_cb cb, void *cb_ctx,
    struct supply_block_audit *agg)
{
    if (start_height < 0 || end_height < start_height)
        return ZCL_ERR(EINVAL,
                       "invalid supply audit height range (start=%d end=%d)",
                       (int)start_height, (int)end_height);
    int64_t span = (int64_t)end_height - (int64_t)start_height + 1;
    if (span > (int64_t)SUPPLY_AUDIT_ROWS_MAX)
        return ZCL_ERR(EINVAL,
                       "supply audit window %" PRId64 " exceeds max %u blocks "
                       "per call; paginate by start_height..end_height",
                       span, (unsigned)SUPPLY_AUDIT_ROWS_MAX);
    if (!ms || !datadir || !datadir[0] || !params || !agg)
        return ZCL_ERR(EINVAL, "invalid per-block disk supply audit arguments");

    supply_block_audit_init(agg);
    agg->audit_start_height = start_height;
    agg->audit_end_height = end_height;
    for (int64_t h = (int64_t)start_height; h <= (int64_t)end_height; h++) {
        struct supply_block_row row;
        struct zcl_result r = supply_audit_one_disk_row(
            ms, datadir, params, (int32_t)h, agg, &row);
        if (!r.ok)
            return r;
        if (cb && (!only_anomalies || supply_row_is_anomaly(&row))) {
            if (!cb(&row, cb_ctx))
                return ZCL_ERR(-1, "per-block supply audit callback aborted at h=%d",
                               (int)h);
        }
    }
    return ZCL_OK;
}

static void supply_reconcile_provenance(struct supply_report *out)
{
    if (!out->has_block_audit || !out->conservation_ok)
        return;
    int64_t expected_blocks = (int64_t)out->height + 1;
    /* SAFETY INVARIANT: exact provenance demands the audit cover EVERY
     * block 0..height with zero missing bodies AND that the independently
     * measured under-subsidy coinbases plus OP_RETURN burns account for
     * every zatoshi of unclaimed_and_burned_zat without residual. Never
     * derive unclaimed_coinbase_zat by subtracting burned from the gap. */
    if (out->block_audit.blocks_missing != 0 ||
        out->block_audit.blocks_audited != expected_blocks ||
        out->block_audit.audit_start_height != 0 ||
        out->block_audit.audit_end_height != out->height)
        return;
    int64_t under = out->block_audit.under_subsidy_zat;
    int64_t burned = out->block_audit.burned_unspendable_zat;
    if (under < 0 || burned < 0 || under > INT64_MAX - burned)
        return;
    int64_t measured_removed = under + burned;
    out->full_chain_audited = true;
    out->unclaimed_coinbase_zat = under;
    out->residual_zat = out->unclaimed_and_burned_zat - measured_removed;
    out->exact_provenance_complete = (out->residual_zat == 0);
}

static bool supply_sum_circulating(int64_t transparent, int64_t sprout,
                                   int64_t sapling, int64_t *circulating_out)
{
    int64_t vals[3] = { transparent, sprout, sapling };
    int64_t sum = 0;
    for (size_t i = 0; i < 3; i++) {
        int64_t v = vals[i];
        if ((v > 0 && sum > INT64_MAX - v) || (v < 0 && sum < INT64_MIN - v))
            return false; // raw-return-ok:signed-circulating-overflow
        sum += v;
    }
    *circulating_out = sum;
    return true;
}

static void supply_apply_conservation(struct supply_report *out,
                                      int64_t scheduled, int64_t circulating)
{
    out->scheduled_subsidy_zat = scheduled;
    out->circulating_zat = circulating;
    if (circulating < 0) {
        out->overclaimed_zat = 0;
        out->unclaimed_and_burned_zat = 0;
    } else if (circulating > scheduled) {
        out->overclaimed_zat = circulating - scheduled;
        out->unclaimed_and_burned_zat = 0;
    } else {
        out->overclaimed_zat = 0;
        out->unclaimed_and_burned_zat = scheduled - circulating;
    }
    out->conservation_ok = out->pools_monitored &&
        out->transparent_zat >= 0 && out->sprout_zat >= 0 &&
        out->sapling_zat >= 0 && out->overclaimed_zat == 0;
}

struct zcl_result supply_compute_report(const struct supply_snapshot_inputs *in,
                                        struct supply_report *out)
{
    if (!in || !out || !in->params || in->height < 0)
        return ZCL_ERR(-1, "invalid supply report inputs");
    memset(out, 0, sizeof(*out));
    int64_t scheduled = 0;
    struct zcl_result sr = supply_scheduled_subsidy_total(in->height, in->params, &scheduled);
    if (!sr.ok)
        return sr;

    int64_t sprout_v = in->sprout_monitored ? in->sprout_zat : 0;
    int64_t sapling_v = in->sapling_monitored ? in->sapling_zat : 0;
    int64_t circulating = 0;
    if (!supply_sum_circulating(in->transparent_zat, sprout_v, sapling_v,
                                &circulating)) {
        LOG_WARN(SUPPLY_SUBSYS, "circulating supply sum overflow at h=%d", (int)in->height);
        return ZCL_ERR(-1, "circulating supply sum overflow at h=%d", (int)in->height);
    }

    out->height = in->height;
    out->transactions = in->transactions;
    out->utxo_count = in->utxo_count;
    out->transparent_zat = in->transparent_zat;
    out->sprout_monitored = in->sprout_monitored;
    out->sprout_zat = sprout_v;
    out->sapling_monitored = in->sapling_monitored;
    out->sapling_zat = sapling_v;
    out->pools_monitored = in->sprout_monitored && in->sapling_monitored;
    supply_apply_conservation(out, scheduled, circulating);

    if (in->block_audit) {
        out->has_block_audit = true;
        out->block_audit = *in->block_audit;
        supply_reconcile_provenance(out);
    }
    return ZCL_OK;
}

const char *supply_conservation_mode(const struct supply_report *rep)
{
    if (!rep || !rep->conservation_ok)
        return "unverified";
    if (rep->exact_provenance_complete)
        return "audited";
    if (rep->has_block_audit)
        return "partial_audit";
    return "derived";
}

void supply_format_zcl(int64_t zat, char *buf, size_t cap)
{
    if (!buf || cap == 0)
        return;
    bool neg = zat < 0;
    uint64_t mag = neg ? (uint64_t)(-(zat + 1)) + 1ULL : (uint64_t)zat;
    uint64_t whole = mag / (uint64_t)COIN;
    uint64_t frac = mag % (uint64_t)COIN;
    snprintf(buf, cap, "%s%llu.%08llu", neg ? "-" : "",
             (unsigned long long)whole, (unsigned long long)frac);
}
