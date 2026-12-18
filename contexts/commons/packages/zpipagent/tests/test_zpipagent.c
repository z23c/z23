/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "scenario.h"

#define SAVE_BYTES(name, obj) \
    unsigned char name[sizeof(obj)]; \
    memcpy(name, &(obj), sizeof(obj))
#define UNCHANGED(name, obj) assert(memcmp(name, &(obj), sizeof(obj)) == 0)

static double probability(const struct zpip_telemetry *tel, enum zpip_contract_kind kind)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    double p;
    assert(zpip_estimate_prob(&agent, tel, kind, &p) == ZCONTRACT_OK);
    assert(p >= 0.02 && p <= 0.98);
    return p;
}

static void monotonic_signals(enum zpip_contract_kind kind)
{
    struct zpip_telemetry base = neutral_telemetry();
    double p = probability(&base, kind);
    struct zpip_telemetry changed = base;
    changed.survival_30d = 0.7;
    assert(probability(&changed, kind) > p);
    changed = base;
    changed.test_pass_rate = 0.7;
    assert(probability(&changed, kind) > p);
    changed = base;
    changed.fixup_density = 0.5;
    assert(probability(&changed, kind) < p);
    changed = base;
    changed.stale_claim_ratio = 0.5;
    assert(probability(&changed, kind) < p);
    changed = base;
    changed.churn_rate = 0.5;
    assert(probability(&changed, kind) < p);
    changed = base;
    changed.open_bugs = 3;
    assert(probability(&changed, kind) < p);
    changed.complexity_max = UINT16_MAX;
    changed.churn_rate = DBL_MAX;
    assert(probability(&changed, kind) == 0.02);
    const struct zpip_telemetry good = {.survival_30d = 1.0, .test_pass_rate = 1.0};
    assert(probability(&good, kind) == 0.98);
}

static void invalid_forecasts(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_telemetry tel = neutral_telemetry();
    double out = -55.0;
    SAVE_BYTES(saved, out);
    SAVE_BYTES(saved_agent, agent);
    assert(zpip_estimate_prob(&agent, &tel, ZPIP_CONTRACT_LINE_SURVIVAL, &agent.pnl) != ZCONTRACT_OK);
    assert(zpip_estimate_prob(&agent, &tel, ZPIP_CONTRACT_LINE_SURVIVAL, &tel.test_pass_rate) != ZCONTRACT_OK);
    assert(zpip_estimate_prob(NULL, &tel, ZPIP_CONTRACT_LINE_SURVIVAL, &out) != ZCONTRACT_OK);
    assert(zpip_estimate_prob(&agent, NULL, ZPIP_CONTRACT_LINE_SURVIVAL, &out) != ZCONTRACT_OK);
    assert(zpip_estimate_prob(&agent, &tel, ZPIP_CONTRACT_LINE_SURVIVAL, NULL) != ZCONTRACT_OK);
    assert(zpip_estimate_prob(&agent, &tel, (enum zpip_contract_kind)90, &out) != ZCONTRACT_OK);
    UNCHANGED(saved_agent, agent);
    assert(tel.test_pass_rate == 0.5);

    double *fields[] = {&tel.survival_30d, &tel.test_pass_rate, &tel.fixup_density,
                        &tel.stale_claim_ratio, &tel.churn_rate};
    const double invalid[] = {NAN, INFINITY, -INFINITY, -0.1};
    for (size_t i = 0; i < sizeof fields / sizeof *fields; ++i) {
        for (size_t j = 0; j < sizeof invalid / sizeof *invalid; ++j) {
            tel = neutral_telemetry();
            *fields[i] = invalid[j];
            assert(zpip_estimate_prob(&agent, &tel, ZPIP_CONTRACT_LINE_SURVIVAL, &out) != ZCONTRACT_OK);
        }
    }
    tel = neutral_telemetry();
    tel.survival_30d = 1.01;
    assert(zpip_estimate_prob(&agent, &tel, ZPIP_CONTRACT_LINE_SURVIVAL, &out) != ZCONTRACT_OK);
    UNCHANGED(saved, out);
}

static struct zpip_decision trade(const struct zpip_market_obs *obs)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_telemetry tel = neutral_telemetry();
    struct zpip_decision out;
    assert(zpip_decide_trade(&agent, &tel, obs, &out) == ZCONTRACT_OK);
    assert(out.confidence >= 0.0 && out.confidence <= 1.0);
    assert(out.stake_credits >= 0.0 && out.stake_credits <= obs->available_credits);
    return out;
}

static void trade_policy(void)
{
    struct zpip_market_obs obs = example_market();
    obs.min_edge = 0.25;
    struct zpip_decision out = trade(&obs);
    assert(out.action == ZPIP_ACT_BUY_YES && out.stake_credits == 0.50);
    assert(out.edge == 0.25 && out.est_prob == 0.50 && out.market_prob == 0.25);
    obs.min_edge = 0.26;
    out = trade(&obs);
    assert(out.action == ZPIP_ACT_HOLD && out.stake_credits == 0.0);
    assert(out.reason_code == ZPIP_REASON_HOLD_NOISE);
    obs.min_edge = 0.0;
    obs.market_yes_prob = 0.5;
    assert(trade(&obs).action == ZPIP_ACT_HOLD);

    obs.market_yes_prob = 0.75;
    obs.liquidity_b = 1000;
    out = trade(&obs);
    assert(out.action == ZPIP_ACT_BUY_NO && fabs(out.stake_credits - 2.0 / 3.0) < 1e-12);
    obs.max_stake_frac = 0.015625;
    assert(trade(&obs).stake_credits == 0.125);
    obs.max_stake_frac = 1.0;
    obs.market_yes_prob = 0.0;
    assert(trade(&obs).action == ZPIP_ACT_BUY_YES);
    obs.market_yes_prob = 1.0;
    assert(trade(&obs).action == ZPIP_ACT_BUY_NO);
    obs.available_credits = 0.0;
    assert(trade(&obs).action == ZPIP_ACT_HOLD);
}

static void invalid_trades(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_telemetry tel = neutral_telemetry();
    struct zpip_market_obs obs = example_market();
    struct zpip_decision out;
    memset(&out, 0xa5, sizeof out);
    SAVE_BYTES(saved, out);
    assert(zpip_decide_trade(&agent, &tel, NULL, &out) != ZCONTRACT_OK);
    assert(zpip_decide_trade(&agent, &tel, &obs, NULL) != ZCONTRACT_OK);
    double *fields[] = {&obs.market_yes_prob, &obs.liquidity_b, &obs.available_credits,
                        &obs.max_stake_frac, &obs.min_edge};
    const double invalid[] = {NAN, INFINITY, -0.1};
    for (size_t i = 0; i < sizeof fields / sizeof *fields; ++i)
        for (size_t j = 0; j < sizeof invalid / sizeof *invalid; ++j) {
            obs = example_market();
            *fields[i] = invalid[j];
            assert(zpip_decide_trade(&agent, &tel, &obs, &out) != ZCONTRACT_OK);
        }
    obs = example_market();
    obs.liquidity_b = 0;
    assert(zpip_decide_trade(&agent, &tel, &obs, &out) != ZCONTRACT_OK);
    obs = example_market();
    obs.market_yes_prob = 1.01;
    assert(zpip_decide_trade(&agent, &tel, &obs, &out) != ZCONTRACT_OK);
    obs = example_market();
    obs.max_stake_frac = 1.01;
    assert(zpip_decide_trade(&agent, &tel, &obs, &out) != ZCONTRACT_OK);
    obs = example_market();
    obs.min_edge = 1.01;
    assert(zpip_decide_trade(&agent, &tel, &obs, &out) != ZCONTRACT_OK);
    UNCHANGED(saved, out);
}

static void overlapping_trade(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_telemetry tel = neutral_telemetry();
    union {
        struct zpip_market_obs market;
        struct { double prefix; struct zpip_decision decision; } partial;
    } shared = {.market = example_market()};
    SAVE_BYTES(saved, shared);
    assert(zpip_decide_trade(&agent, &tel, &shared.market, &shared.partial.decision) != ZCONTRACT_OK);
    UNCHANGED(saved, shared);
}

static void calibration(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    assert(zpip_record_settlement(&agent, 0.75, false, -2.0) == ZCONTRACT_OK);
    assert(agent.calibration_temp > 1.0 && agent.brier_score == 0.5625);
    assert(agent.hit_rate == 0.0 && fabs(agent.log_loss - log(4.0)) < 1e-12);
    double temp = agent.calibration_temp;
    assert(zpip_record_settlement(&agent, 0.75, true, 3.5) == ZCONTRACT_OK);
    assert(agent.calibration_temp < temp && agent.brier_score == 0.3125);
    assert(agent.hit_rate == 0.5 && agent.settlements == 2 && agent.pnl == 1.5);
    for (size_t i = 0; i < 500; ++i)
        assert(zpip_record_settlement(&agent, 0.97, false, 0.0) == ZCONTRACT_OK);
    assert(agent.calibration_temp == 2.5);
    for (size_t i = 0; i < 500; ++i)
        assert(zpip_record_settlement(&agent, 0.75, true, 0.0) == ZCONTRACT_OK);
    assert(agent.calibration_temp == 0.5);
}

static void invalid_settlements(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0, .pnl = DBL_MAX};
    SAVE_BYTES(saved, agent);
    assert(zpip_record_settlement(NULL, 0.5, true, 0.0) != ZCONTRACT_OK);
    assert(zpip_record_settlement(&agent, 0.01, true, 0.0) != ZCONTRACT_OK);
    assert(zpip_record_settlement(&agent, NAN, true, 0.0) != ZCONTRACT_OK);
    assert(zpip_record_settlement(&agent, 0.5, true, INFINITY) != ZCONTRACT_OK);
    assert(zpip_record_settlement(&agent, 0.5, true, DBL_MAX) == ZCONTRACT_OVERFLOW);
    UNCHANGED(saved, agent);
    agent.pnl = nextafter(DBL_MAX, 0.0);
    double gap = DBL_MAX - agent.pnl;
    SAVE_BYTES(almost_max, agent);
    assert(zpip_record_settlement(&agent, 0.5, true, 1.5 * gap) == ZCONTRACT_OVERFLOW);
    UNCHANGED(almost_max, agent);
    agent.settlements = UINT64_MAX;
    SAVE_BYTES(full, agent);
    assert(zpip_record_settlement(&agent, 0.5, true, 0.0) == ZCONTRACT_OVERFLOW);
    UNCHANGED(full, agent);
}

static void advice_ranking(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_telemetry tel[] = {neutral_telemetry(), neutral_telemetry(), neutral_telemetry()};
    struct zpip_market_obs obs[] = {example_market(), example_market(), example_market()};
    struct zpip_alert alerts[3];
    struct zpip_advice advice;
    tel[0].subject_id = 11;
    tel[1].subject_id = 2;
    tel[2].subject_id = 40;
    tel[2].stale_claim_ratio = 1.0;
    assert(zpip_rank_alerts(&agent, tel, obs, 3, alerts, 2, &advice) == ZCONTRACT_OK);
    assert(advice.count == 2 && alerts[0].subject_id == 40 && alerts[1].subject_id == 2);
    assert(alerts[0].value > alerts[1].value && alerts[1].value == 0.1875);
    assert(advice.mood == ZPIP_MOOD_CONCERNED && advice.rgb[0] == 242);

    SAVE_BYTES(saved_alerts, alerts);
    SAVE_BYTES(saved_advice, advice);
    obs[2].liquidity_b = -1.0;
    assert(zpip_rank_alerts(&agent, tel, obs, 3, alerts, 2, &advice) != ZCONTRACT_OK);
    assert(zpip_rank_alerts(&agent, NULL, obs, 3, alerts, 2, &advice) != ZCONTRACT_OK);
    assert(zpip_rank_alerts(&agent, tel, obs, SIZE_MAX, alerts, 2, &advice) == ZCONTRACT_OVERFLOW);
    UNCHANGED(saved_alerts, alerts);
    UNCHANGED(saved_advice, advice);
    assert(zpip_rank_alerts(&agent, NULL, NULL, 0, NULL, 0, &advice) == ZCONTRACT_OK);
    assert(advice.count == 0 && advice.mood == ZPIP_MOOD_CURIOUS && advice.rgb[2] == 245);
}

static void overlapping_advice(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_telemetry tel = neutral_telemetry();
    struct zpip_market_obs obs = example_market();
    union {
        struct zpip_alert alert;
        struct zpip_advice advice;
    } shared;
    memset(&shared, 0xa5, sizeof shared);
    SAVE_BYTES(saved, shared);
    assert(zpip_rank_alerts(&agent, &tel, &obs, 1, &shared.alert, 1,
                            &shared.advice) != ZCONTRACT_OK);
    UNCHANGED(saved, shared);
}

static void shoulder_follow(void)
{
    struct zpip_body body = {0};
    const double player[3] = {10, 20, 30};
    const double quarter_turn = 1.5707963267948966;
    assert(zpip_step_kinematics(&body, player, quarter_turn, 10.0, false) == ZCONTRACT_OK);
    assert(fabs(body.pos[0] - 10.45) < 1e-9);
    assert(fabs(body.pos[1] - 21.55) < 0.1);
    assert(fabs(body.pos[2] - 29.15) < 1e-9);
    assert(fabs(body.yaw - quarter_turn) < 1e-12);
    assert(body.beacon_pulse == 0.5);
    assert(fabs(body.blink_timer - 0.1) < 1e-12);

    struct zpip_body duplicate = body;
    assert(zpip_step_kinematics(&body, player, quarter_turn, 1.0, true) == ZCONTRACT_OK);
    assert(zpip_step_kinematics(&duplicate, player, quarter_turn, 1.0, true) == ZCONTRACT_OK);
    assert(body.yaw > 2.5 && body.pitch < -0.9);
    assert(body.yaw == duplicate.yaw && body.pitch == duplicate.pitch);
    assert(body.blink_timer == duplicate.blink_timer && body.beacon_pulse == duplicate.beacon_pulse);
    assert(zpip_step_kinematics(&body, player, -3.13, 1.0, false) == ZCONTRACT_OK);
    assert(fabs(body.yaw + 3.13) < 0.002);
}

static void invalid_kinematics(void)
{
    struct zpip_body body = example_body();
    const double player[3] = {0, 0, 0};
    const double invalid_pos[3] = {0, NAN, 0};
    const double invalid_dt[] = {NAN, INFINITY, -INFINITY, 0, -1, 10.01};
    SAVE_BYTES(saved, body);
    for (size_t i = 0; i < sizeof invalid_dt / sizeof *invalid_dt; ++i)
        assert(zpip_step_kinematics(&body, player, 0.0, invalid_dt[i], false) != ZCONTRACT_OK);
    assert(zpip_step_kinematics(&body, invalid_pos, 0.0, 1.0, false) != ZCONTRACT_OK);
    assert(zpip_step_kinematics(&body, player, INFINITY, 1.0, false) != ZCONTRACT_OK);
    assert(zpip_step_kinematics(&body, body.vel, 0.0, 1.0, false) != ZCONTRACT_OK);
    assert(zpip_step_kinematics(NULL, player, 0.0, 1.0, false) != ZCONTRACT_OK);
    assert(zpip_step_kinematics(&body, NULL, 0.0, 1.0, false) != ZCONTRACT_OK);
    UNCHANGED(saved, body);

    body.beacon_pulse = NAN;
    SAVE_BYTES(invalid, body);
    assert(zpip_step_kinematics(&body, player, 0.0, 1.0, false) != ZCONTRACT_OK);
    UNCHANGED(invalid, body);
}

static void golden_digest(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_body body = example_body();
    struct zpip_market_obs obs = example_market();
    struct zpip_decision decision = trade(&obs);
    uint64_t digest;
    assert(zpip_state_digest(&agent, &body, &decision, &digest) == ZCONTRACT_OK);
    assert(digest == ZPIP_GOLDEN);
    body.vel[0] = -0.0;
    assert(zpip_state_digest(&agent, &body, &decision, &digest) == ZCONTRACT_OK);
    assert(digest == ZPIP_GOLDEN);
    body.vel[0] = 0.25;
    assert(zpip_state_digest(&agent, &body, &decision, &digest) == ZCONTRACT_OK);
    assert(digest != ZPIP_GOLDEN);
    SAVE_BYTES(saved, digest);
    SAVE_BYTES(saved_agent, agent);
    assert(zpip_state_digest(&agent, &body, &decision, &agent.settlements) != ZCONTRACT_OK);
    assert(zpip_state_digest(&agent, &body, NULL, &digest) != ZCONTRACT_OK);
    decision.confidence = INFINITY;
    assert(zpip_state_digest(&agent, &body, &decision, &digest) != ZCONTRACT_OK);
    UNCHANGED(saved, digest);
    UNCHANGED(saved_agent, agent);
}

int main(void)
{
    monotonic_signals(ZPIP_CONTRACT_LINE_SURVIVAL);
    monotonic_signals(ZPIP_CONTRACT_FIRST_PASS_LAND);
    monotonic_signals(ZPIP_CONTRACT_PERF_BUDGET);
    invalid_forecasts();
    trade_policy();
    invalid_trades();
    overlapping_trade();
    calibration();
    invalid_settlements();
    advice_ranking();
    overlapping_advice();
    shoulder_follow();
    invalid_kinematics();
    golden_digest();
    printf("%016" PRIx64 "\n", ZPIP_GOLDEN);
    return 0;
}
