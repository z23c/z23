/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPIP_SCENARIO_H
#define ZPIP_SCENARIO_H

#include <zpipagent/zpipagent.h>

#define ZPIP_GOLDEN UINT64_C(0xc88286e5858e0355)

static inline struct zpip_telemetry neutral_telemetry(void)
{
    return (struct zpip_telemetry){
        .subject_id = 4, .chapter_id = 16, .survival_30d = 0.5, .test_pass_rate = 0.5
    };
}

static inline struct zpip_market_obs example_market(void)
{
    return (struct zpip_market_obs){
        .market_id = 164, .market_yes_prob = 0.25, .liquidity_b = 2.0,
        .available_credits = 8.0, .min_edge = 0.03125, .max_stake_frac = 0.5,
        .contract_kind = ZPIP_CONTRACT_LINE_SURVIVAL
    };
}

static inline struct zpip_body example_body(void)
{
    return (struct zpip_body){
        .pos = {1.0, 2.0, -3.0}, .vel = {0.0, 0.125, -0.25},
        .yaw = 0.5, .pitch = -0.25, .bob_phase = 1.0, .blink_timer = 0.125,
        .beacon_pulse = 0.75, .mood = ZPIP_MOOD_CURIOUS
    };
}
#endif
