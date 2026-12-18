/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <float.h>
#include "zpip_internal.h"

static bool overlaps(struct zpip_region a, struct zpip_region b)
{
    if (a.size == 0 || b.size == 0)
        return false;
    uintptr_t x = (uintptr_t)a.ptr;
    uintptr_t y = (uintptr_t)b.ptr;
    return x <= y ? y - x < a.size : x - y < b.size;
}

bool zpip_regions_disjoint(const struct zpip_region *regions, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (regions[i].size != 0 && !regions[i].ptr)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (overlaps(regions[i], regions[j]))
                return false;
    }
    return true;
}

bool zpip_agent_valid(const struct zpip_agent *agent)
{
    return agent->calibration_temp >= 0.5 && agent->calibration_temp <= 2.5 &&
           zpip_unit(agent->brier_score) && zpip_unit(agent->hit_rate) &&
           agent->log_loss >= 0.0 && agent->log_loss <= 4.0 && isfinite(agent->pnl);
}

bool zpip_telemetry_valid(const struct zpip_telemetry *tel)
{
    return zpip_unit(tel->survival_30d) && zpip_unit(tel->fixup_density) &&
           zpip_unit(tel->stale_claim_ratio) && zpip_unit(tel->test_pass_rate) &&
           isfinite(tel->churn_rate) && tel->churn_rate >= 0.0;
}

static double log_odds(double p)
{
    return 2.0 * atanh(2.0 * p - 1.0);
}

static double logistic(double odds)
{
    double tail = exp(-fabs(odds));
    return odds >= 0.0 ? 1.0 / (1.0 + tail) : tail / (1.0 + tail);
}

double zpip_forecast(const struct zpip_agent *agent, const struct zpip_telemetry *tel,
                     enum zpip_contract_kind kind)
{
    /* Each row is a contract prior and its log-likelihood weights. */
    static const struct {
        double prior, survival, tests, churn, fixup, stale, complexity, bugs;
    } weights[] = {
        {0.0, 0.90, 0.35, 1.25, 0.75, 0.75, 0.40, 0.55},
        {-0.25, 0.50, 1.00, 0.65, 1.10, 0.80, 0.55, 0.75},
        {-0.40, 0.30, 0.70, 0.45, 0.60, 0.40, 1.40, 0.65}
    };
    double odds = weights[kind].prior +
                  weights[kind].survival * log_odds(zpip_clamp(tel->survival_30d, 0.01, 0.99)) +
                  weights[kind].tests * log_odds(zpip_clamp(tel->test_pass_rate, 0.01, 0.99)) -
                  weights[kind].churn * log1p(tel->churn_rate) -
                  weights[kind].fixup * tel->fixup_density -
                  weights[kind].stale * tel->stale_claim_ratio -
                  weights[kind].complexity * log1p(fmax(0.0, tel->complexity_max - 15.0) / 15.0) -
                  weights[kind].bugs * log1p(tel->open_bugs);
    return zpip_clamp(logistic(odds / agent->calibration_temp), ZPIP_PROB_MIN, ZPIP_PROB_MAX);
}

enum zcontract_err zpip_estimate_prob(const struct zpip_agent *agent,
                                      const struct zpip_telemetry *tel,
                                      enum zpip_contract_kind kind, double *out)
{
    if (!ZPIP_REGIONS(ZPIP_OBJECT(agent), ZPIP_OBJECT(tel), ZPIP_OBJECT(out)) ||
        !zpip_kind_valid(kind) || !zpip_agent_valid(agent) || !zpip_telemetry_valid(tel))
        return ZCONTRACT_INVALID_ARG;
    *out = zpip_forecast(agent, tel, kind);
    return ZCONTRACT_OK;
}

static bool pnl_overflows(double pnl, double change)
{
    if ((pnl < 0.0) != (change < 0.0))
        return false;
    double larger = fmax(fabs(pnl), fabs(change));
    double smaller = fmin(fabs(pnl), fabs(change));
    /* Any overflow candidate has larger >= DBL_MAX/2, making the
     * subtraction exact on binary floating point. */
    return smaller > DBL_MAX - larger;
}

enum zcontract_err zpip_record_settlement(struct zpip_agent *agent,
                                          double est_prob, bool resolved_yes,
                                          double realized_pnl)
{
    if (!agent || !zpip_agent_valid(agent) || !zpip_probability(est_prob) ||
        !isfinite(realized_pnl))
        return ZCONTRACT_INVALID_ARG;
    if (agent->settlements == UINT64_MAX || pnl_overflows(agent->pnl, realized_pnl))
        return ZCONTRACT_OVERFLOW;

    double error = est_prob - (double)resolved_yes;
    double brier = error * error;
    double loss = resolved_yes ? -log(est_prob) : -log1p(-est_prob);
    double hit = (est_prob >= 0.5) == resolved_yes;
    double n = (double)(agent->settlements + 1);
    /* Equal mix of log-loss and Brier gradients with respect to log temperature. */
    double gradient = -error * log_odds(est_prob) * (0.5 + est_prob * (1.0 - est_prob));
    double temp = agent->calibration_temp * exp(-0.04 * gradient);

    agent->brier_score += (brier - agent->brier_score) / n;
    agent->log_loss += (loss - agent->log_loss) / n;
    agent->hit_rate += (hit - agent->hit_rate) / n;
    agent->pnl += realized_pnl;
    ++agent->settlements;
    agent->calibration_temp = zpip_clamp(temp, 0.5, 2.5);
    return ZCONTRACT_OK;
}
