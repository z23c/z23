/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcm_internal.h"

#include <math.h>

/* Quotient and reciprocal steps compare the ratios without cross-product
 * overflow. The direction reverses at each reciprocal step. */
static bool ratio_at_least(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    bool reversed = false;
    for (;;) {
        uint64_t lhs = a / b, rhs = c / d;
        if (lhs != rhs)
            return reversed ? lhs < rhs : lhs > rhs;
        uint64_t left = a % b, right = c % d;
        if (left == 0 || right == 0)
            return reversed ? left <= right : left >= right;
        a = b;
        b = left;
        c = d;
        d = right;
        reversed = !reversed;
    }
}

enum zcontract_err zcm_resolve_ratio(struct zcm_book *book, uint32_t market_id,
                                     uint64_t num, uint64_t den,
                                     zcontract_tick_t observed_tick, uint64_t evidence_digest)
{
    if (!zcm_open(book, market_id) || den == 0)
        return ZCONTRACT_INVALID_ARG;
    const struct zcm_market *market = &book->markets[market_id];
    if (market->outcome_count != 2 ||
        (market->kind != ZCM_MKT_LINE_SURVIVAL && market->kind != ZCM_MKT_PERF_BUDGET))
        return ZCONTRACT_DENIED;
    uint8_t winner = ratio_at_least(num, den, market->threshold_num, market->threshold_den);
    return zcm_resolve_outcome(book, market_id, winner, observed_tick, evidence_digest);
}

static void settle_positions(struct zcm_book *book, uint32_t market_id, uint8_t winner,
                             bool refund)
{
    struct zcm_market *market = &book->markets[market_id];
    /* During a void, refunds can precede collection of locked proceeds. */
    int64_t escrow = (int64_t)market->escrow;
    for (uint32_t i = 0; i < book->position_count; ++i) {
        const struct zcm_position *position = &book->positions[i];
        if (position->market_id != market_id)
            continue;
        struct zcm_trader *trader = &book->traders[position->trader_id];
        int64_t net_cost = position->net_cost;
        int64_t transfer = refund ? net_cost : (int64_t)position->shares[winner];
        trader->balance = (uint64_t)((int64_t)trader->balance + transfer);
        escrow -= transfer;
        if (net_cost < 0)
            trader->locked -= (uint64_t)-net_cost;
        if (!refund)
            trader->realized_pnl += transfer - net_cost;
    }
    book->reserve += (uint64_t)escrow;
    market->escrow = 0;
}

static void score_forecasts(struct zcm_book *book, uint32_t market_id, uint8_t winner)
{
    uint8_t k = book->markets[market_id].outcome_count;
    for (uint32_t i = 0; i < book->forecast_count; ++i) {
        const struct zcm_forecast *forecast = &book->forecasts[i];
        if (forecast->market_id != market_id)
            continue;
        struct zcm_trader *trader = &book->traders[forecast->trader_id];
        double brier = 0;
        for (uint8_t j = 0; j < k; ++j) {
            double error = forecast->p[j] - (j == winner);
            brier += error * error;
        }
        trader->brier_sum += brier;
        trader->log_loss_sum -= log(fmax(forecast->p[winner], 1e-6));
        ++trader->resolved_count;
    }
}

enum zcontract_err zcm_resolve_outcome(struct zcm_book *book, uint32_t market_id,
                                       uint8_t winning_outcome, zcontract_tick_t observed_tick,
                                       uint64_t evidence_digest)
{
    if (!zcm_open(book, market_id) || evidence_digest == 0)
        return ZCONTRACT_INVALID_ARG;
    struct zcm_market *market = &book->markets[market_id];
    if (winning_outcome >= market->outcome_count || observed_tick > market->deadline_tick)
        return ZCONTRACT_OUT_OF_RANGE;
    settle_positions(book, market_id, winning_outcome, false);
    score_forecasts(book, market_id, winning_outcome);
    market->winning_outcome = winning_outcome;
    market->observed_tick = observed_tick;
    market->evidence_digest = evidence_digest;
    market->state = ZCM_STATE_RESOLVED;
    return ZCONTRACT_OK;
}

enum zcontract_err zcm_void_market(struct zcm_book *book, uint32_t market_id)
{
    if (!zcm_open(book, market_id))
        return ZCONTRACT_INVALID_ARG;
    settle_positions(book, market_id, 0, true);
    book->markets[market_id].state = ZCM_STATE_VOID;
    return ZCONTRACT_OK;
}

static bool risk_market(const struct zcm_market *market, enum zcm_risk_scope scope, uint64_t id)
{
    return market->state == ZCM_STATE_OPEN &&
        id == (scope == ZCM_RISK_SUBJECT ? market->subject_id : market->chapter_id);
}

enum zcontract_err zcm_subject_risk(const struct zcm_book *book, enum zcm_risk_scope scope,
                                    uint64_t id, double *out)
{
    if (!zcm_external(book, out, sizeof *out) ||
        (scope != ZCM_RISK_SUBJECT && scope != ZCM_RISK_CHAPTER))
        return ZCONTRACT_INVALID_ARG;
    long double scale = 0;
    for (uint32_t i = 0; i < book->market_count; ++i) {
        const struct zcm_market *market = &book->markets[i];
        if (risk_market(market, scope, id))
            scale = fmaxl(scale, fmaxl(market->liquidity_b, market->volume));
    }
    if (scale == 0)
        return ZCONTRACT_NOT_FOUND;
    long double weight_sum = 0, weighted_risk = 0;
    for (uint32_t i = 0; i < book->market_count; ++i) {
        const struct zcm_market *market = &book->markets[i];
        if (!risk_market(market, scope, id))
            continue;
        double q[ZCM_MAX_OUTCOMES], p[ZCM_MAX_OUTCOMES];
        zcm_market_shares(market, q);
        enum zcontract_err rc = zcm_probabilities(q, market->outcome_count, market->liquidity_b, p);
        if (rc != ZCONTRACT_OK)
            return rc;
        long double weight = market->liquidity_b / scale + market->volume / scale;
        weight_sum += weight;
        weighted_risk += weight * (1 - p[1]);
    }
    *out = (double)(weighted_risk / weight_sum);
    return ZCONTRACT_OK;
}
