/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zpip_internal.h"

static bool alert_before(const struct zpip_alert *a, const struct zpip_alert *b)
{
    return a->value > b->value || (a->value == b->value && a->subject_id < b->subject_id);
}

static size_t insert_alert(struct zpip_alert *alerts, size_t count, size_t capacity,
                           struct zpip_alert alert)
{
    if (count == capacity && !alert_before(&alert, &alerts[count - 1]))
        return count;
    size_t end = count < capacity ? count + 1 : capacity;
    size_t pos = end - 1;
    while (pos > 0 && alert_before(&alert, &alerts[pos - 1])) {
        alerts[pos] = alerts[pos - 1];
        --pos;
    }
    alerts[pos] = alert;
    return end;
}

static enum zpip_mood advice_mood(const struct zpip_alert *top)
{
    if (top->value >= 0.25 && top->decision.est_prob < 0.40)
        return ZPIP_MOOD_CONCERNED;
    if (top->value >= 0.25)
        return ZPIP_MOOD_ALERT;
    if (top->decision.est_prob >= 0.65)
        return ZPIP_MOOD_HAPPY;
    return ZPIP_MOOD_CURIOUS;
}

static struct zpip_advice advice_for(size_t count, const struct zpip_alert *alerts)
{
    static const uint8_t colors[][3] = {
        [ZPIP_MOOD_HAPPY] = {72, 220, 140},
        [ZPIP_MOOD_CURIOUS] = {90, 172, 245},
        [ZPIP_MOOD_ALERT] = {255, 190, 60},
        [ZPIP_MOOD_CONCERNED] = {242, 105, 102}
    };
    enum zpip_mood mood = count ? advice_mood(alerts) : ZPIP_MOOD_CURIOUS;
    return (struct zpip_advice){count, mood, {colors[mood][0], colors[mood][1], colors[mood][2]}};
}

enum zcontract_err zpip_rank_alerts(const struct zpip_agent *agent,
                                    const struct zpip_telemetry *telemetry,
                                    const struct zpip_market_obs *markets,
                                    size_t count, struct zpip_alert *alerts,
                                    size_t capacity, struct zpip_advice *out)
{
    if (count > SIZE_MAX / sizeof *telemetry || count > SIZE_MAX / sizeof *markets ||
        capacity > SIZE_MAX / sizeof *alerts)
        return ZCONTRACT_OVERFLOW;
    if (!ZPIP_REGIONS(ZPIP_OBJECT(agent), {telemetry, count * sizeof *telemetry},
                      {markets, count * sizeof *markets}, {alerts, capacity * sizeof *alerts},
                      ZPIP_OBJECT(out)) || !zpip_agent_valid(agent))
        return ZCONTRACT_INVALID_ARG;

    for (size_t i = 0; i < count; ++i)
        if (!zpip_telemetry_valid(&telemetry[i]) || !zpip_market_valid(&markets[i]))
            return ZCONTRACT_INVALID_ARG;

    size_t used = 0;
    for (size_t i = 0; capacity > 0 && i < count; ++i) {
        struct zpip_decision decision = zpip_trade(agent, &telemetry[i], &markets[i]);
        double value = fabs(decision.edge) * (1.25 - decision.est_prob) +
                       0.25 * telemetry[i].stale_claim_ratio;
        if (value > 0.0) {
            struct zpip_alert alert = {
                telemetry[i].subject_id, telemetry[i].chapter_id, markets[i].market_id,
                value, decision
            };
            used = insert_alert(alerts, used, capacity, alert);
        }
    }
    *out = advice_for(used, alerts);
    return ZCONTRACT_OK;
}
