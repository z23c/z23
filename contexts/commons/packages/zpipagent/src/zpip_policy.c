/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zpip_internal.h"

bool zpip_market_valid(const struct zpip_market_obs *obs)
{
    return zpip_kind_valid(obs->contract_kind) && zpip_unit(obs->market_yes_prob) &&
           isfinite(obs->liquidity_b) && obs->liquidity_b > 0.0 &&
           isfinite(obs->available_credits) && obs->available_credits >= 0.0 &&
           zpip_unit(obs->min_edge) && zpip_unit(obs->max_stake_frac);
}

static enum zpip_reason trade_reason(const struct zpip_telemetry *tel, bool buy_yes)
{
    if (buy_yes)
        return tel->survival_30d >= tel->test_pass_rate ?
               ZPIP_REASON_HIGH_SURVIVAL : ZPIP_REASON_STRONG_TESTS;
    if (tel->stale_claim_ratio >= 0.4)
        return ZPIP_REASON_STALE_WIKI;
    if (tel->complexity_max > 15 || tel->open_bugs > 0)
        return ZPIP_REASON_COMPLEXITY_RISK;
    return ZPIP_REASON_CHURN_ALERT;
}

struct zpip_decision zpip_trade(const struct zpip_agent *agent,
                                const struct zpip_telemetry *tel,
                                const struct zpip_market_obs *obs)
{
    double estimate = zpip_forecast(agent, tel, obs->contract_kind);
    double edge = estimate - obs->market_yes_prob;
    double magnitude = fabs(edge);
    struct zpip_decision result = {
        .action = ZPIP_ACT_HOLD,
        .est_prob = estimate,
        .market_prob = obs->market_yes_prob,
        .edge = edge,
        .confidence = 2.0 * fabs(estimate - 0.5),
        .reason_code = ZPIP_REASON_HOLD_NOISE
    };
    if (magnitude == 0.0 || magnitude < obs->min_edge)
        return result;

    bool buy_yes = edge > 0.0;
    double denom = buy_yes ? 1.0 - obs->market_yes_prob : obs->market_yes_prob;
    double kelly = 0.25 * (magnitude / denom);
    result.stake_credits = fmin(obs->available_credits * obs->max_stake_frac,
                               fmin(obs->liquidity_b * 0.25, kelly * obs->available_credits));
    if (result.stake_credits > 0.0) {
        result.action = buy_yes ? ZPIP_ACT_BUY_YES : ZPIP_ACT_BUY_NO;
        result.reason_code = trade_reason(tel, buy_yes);
    }
    return result;
}

enum zcontract_err zpip_decide_trade(const struct zpip_agent *agent,
                                     const struct zpip_telemetry *tel,
                                     const struct zpip_market_obs *obs,
                                     struct zpip_decision *out)
{
    if (!ZPIP_REGIONS(ZPIP_OBJECT(agent), ZPIP_OBJECT(tel),
                      ZPIP_OBJECT(obs), ZPIP_OBJECT(out)) ||
        !zpip_agent_valid(agent) || !zpip_telemetry_valid(tel) || !zpip_market_valid(obs))
        return ZCONTRACT_INVALID_ARG;
    *out = zpip_trade(agent, tel, obs);
    return ZCONTRACT_OK;
}
