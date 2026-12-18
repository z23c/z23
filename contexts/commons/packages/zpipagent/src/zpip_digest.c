/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zpip_internal.h"

static bool decision_valid(const struct zpip_decision *decision)
{
    return (unsigned)decision->action <= ZPIP_ACT_BUY_NO &&
           (unsigned)decision->reason_code <= ZPIP_REASON_STRONG_TESTS &&
           zpip_probability(decision->est_prob) && zpip_unit(decision->market_prob) &&
           fabs(decision->edge) <= 1.0 && zpip_unit(decision->confidence) &&
           isfinite(decision->stake_credits) && decision->stake_credits >= 0.0;
}

static void hash_u64(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (uint8_t)value;
        value >>= 8;
    }
    zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void hash_real(struct zcontract_digest *digest, double value)
{
    int exponent;
    double fraction = frexp(fabs(value), &exponent);
    uint64_t significand = (uint64_t)ldexp(fraction, 53);
    if (value < 0.0)
        significand |= UINT64_C(1) << 63;
    hash_u64(digest, significand);
    hash_u64(digest, (uint64_t)exponent);
}

enum zcontract_err zpip_state_digest(const struct zpip_agent *agent,
                                     const struct zpip_body *body,
                                     const struct zpip_decision *decision,
                                     uint64_t *out)
{
    if (!ZPIP_REGIONS(ZPIP_OBJECT(agent), ZPIP_OBJECT(body),
                      ZPIP_OBJECT(decision), ZPIP_OBJECT(out)) ||
        !zpip_agent_valid(agent) || !zpip_body_valid(body) || !decision_valid(decision))
        return ZCONTRACT_INVALID_ARG;

    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    hash_real(&digest, agent->calibration_temp);
    hash_real(&digest, agent->brier_score);
    hash_real(&digest, agent->log_loss);
    hash_real(&digest, agent->hit_rate);
    hash_real(&digest, agent->pnl);
    hash_u64(&digest, agent->settlements);
    for (size_t i = 0; i < 3; ++i)
        hash_real(&digest, body->pos[i]);
    for (size_t i = 0; i < 3; ++i)
        hash_real(&digest, body->vel[i]);
    hash_real(&digest, body->yaw);
    hash_real(&digest, body->pitch);
    hash_real(&digest, body->bob_phase);
    hash_real(&digest, body->blink_timer);
    hash_real(&digest, body->beacon_pulse);
    hash_u64(&digest, body->mood);
    hash_u64(&digest, decision->action);
    hash_real(&digest, decision->est_prob);
    hash_real(&digest, decision->market_prob);
    hash_real(&digest, decision->edge);
    hash_real(&digest, decision->stake_credits);
    hash_real(&digest, decision->confidence);
    hash_u64(&digest, decision->reason_code);
    *out = zcontract_digest_finish(&digest);
    return ZCONTRACT_OK;
}
