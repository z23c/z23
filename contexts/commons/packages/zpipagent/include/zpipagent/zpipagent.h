/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPIPAGENT_H
#define ZPIPAGENT_H

#include <zcontract/zcontract.h>

enum zpip_contract_kind {
    ZPIP_CONTRACT_LINE_SURVIVAL,
    ZPIP_CONTRACT_FIRST_PASS_LAND,
    ZPIP_CONTRACT_PERF_BUDGET
};

enum zpip_action { ZPIP_ACT_HOLD, ZPIP_ACT_BUY_YES, ZPIP_ACT_BUY_NO };

enum zpip_reason {
    ZPIP_REASON_HOLD_NOISE,
    ZPIP_REASON_HIGH_SURVIVAL,
    ZPIP_REASON_CHURN_ALERT,
    ZPIP_REASON_STALE_WIKI,
    ZPIP_REASON_COMPLEXITY_RISK,
    ZPIP_REASON_STRONG_TESTS
};

enum zpip_mood {
    ZPIP_MOOD_HAPPY,
    ZPIP_MOOD_CURIOUS,
    ZPIP_MOOD_ALERT,
    ZPIP_MOOD_CONCERNED
};

struct zpip_telemetry {
    uint64_t subject_id, chapter_id;
    double survival_30d, churn_rate, fixup_density, stale_claim_ratio, test_pass_rate;
    uint16_t complexity_max, open_bugs;
};

struct zpip_market_obs {
    uint64_t market_id;
    double market_yes_prob, liquidity_b, available_credits, min_edge, max_stake_frac;
    enum zpip_contract_kind contract_kind;
};

/* Initialize with { .calibration_temp = 1.0 }. Scores are running means. */
struct zpip_agent {
    double calibration_temp, brier_score, log_loss, hit_rate, pnl;
    uint64_t settlements;
};

struct zpip_decision {
    enum zpip_action action;
    double est_prob, market_prob, edge, stake_credits, confidence;
    enum zpip_reason reason_code;
};

struct zpip_alert {
    uint64_t subject_id, chapter_id, market_id;
    double value;
    struct zpip_decision decision;
};

struct zpip_advice {
    size_t count;
    enum zpip_mood mood;
    uint8_t rgb[3];
};

/* Initialize with {0}. Pose uses metres, seconds, and right-handed radians
 * with +Y up and -Z forward. Blink and pulse are cycle fractions in [0,1). */
struct zpip_body {
    double pos[3], vel[3], yaw, pitch, bob_phase, blink_timer, beacon_pulse;
    enum zpip_mood mood;
};

/* Supply disjoint, valid storage. Errors leave all caller bytes intact. */
enum zcontract_err zpip_estimate_prob(const struct zpip_agent *agent,
                                      const struct zpip_telemetry *tel,
                                      enum zpip_contract_kind kind, double *out);
enum zcontract_err zpip_decide_trade(const struct zpip_agent *agent,
                                     const struct zpip_telemetry *tel,
                                     const struct zpip_market_obs *obs,
                                     struct zpip_decision *out);

/* Record the original YES forecast (as emitted) and realized net credits. */
enum zcontract_err zpip_record_settlement(struct zpip_agent *agent,
                                          double est_prob, bool resolved_yes,
                                          double realized_pnl);

/* Parallel input arrays of count rows. Writes up to capacity eligible alerts
 * and an advice summary. A zero-length array may have a null pointer. */
enum zcontract_err zpip_rank_alerts(const struct zpip_agent *agent,
                                    const struct zpip_telemetry *telemetry,
                                    const struct zpip_market_obs *markets,
                                    size_t count, struct zpip_alert *alerts,
                                    size_t capacity, struct zpip_advice *out);

enum zcontract_err zpip_step_kinematics(struct zpip_body *body,
                                       const double player_pos[3], double player_yaw,
                                       double dt, bool alert_active);

/* Hashes the named fields in declaration order and ignores native padding. */
enum zcontract_err zpip_state_digest(const struct zpip_agent *agent,
                                     const struct zpip_body *body,
                                     const struct zpip_decision *decision,
                                     uint64_t *out);

#endif
