/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPIP_INTERNAL_H
#define ZPIP_INTERNAL_H

#include <math.h>
#include <zpipagent/zpipagent.h>

#define ZPIP_PI 3.14159265358979323846
#define ZPIP_TAU (2.0 * ZPIP_PI)
#define ZPIP_PROB_MIN 0.02
#define ZPIP_PROB_MAX 0.98

struct zpip_region { const void *ptr; size_t size; };

#define ZPIP_OBJECT(p) { (p), sizeof *(p) }
#define ZPIP_REGIONS(...) \
    zpip_regions_disjoint((const struct zpip_region[]){__VA_ARGS__}, \
                         sizeof((const struct zpip_region[]){__VA_ARGS__}) / \
                         sizeof(struct zpip_region))

bool zpip_regions_disjoint(const struct zpip_region *regions, size_t count);
bool zpip_agent_valid(const struct zpip_agent *agent);
bool zpip_telemetry_valid(const struct zpip_telemetry *tel);
bool zpip_market_valid(const struct zpip_market_obs *obs);
bool zpip_body_valid(const struct zpip_body *body);
double zpip_forecast(const struct zpip_agent *agent, const struct zpip_telemetry *tel,
                     enum zpip_contract_kind kind);
struct zpip_decision zpip_trade(const struct zpip_agent *agent,
                                const struct zpip_telemetry *tel,
                                const struct zpip_market_obs *obs);

static inline bool zpip_unit(double value)
{
    return value >= 0.0 && value <= 1.0;
}

static inline bool zpip_probability(double value)
{
    return value >= ZPIP_PROB_MIN && value <= ZPIP_PROB_MAX;
}

static inline bool zpip_kind_valid(enum zpip_contract_kind kind)
{
    return (unsigned)kind <= ZPIP_CONTRACT_PERF_BUDGET;
}

static inline double zpip_clamp(double value, double low, double high)
{
    return fmin(fmax(value, low), high);
}

#endif
