/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <stdio.h>
#include "../tests/scenario.h"

int main(void)
{
    struct zpip_agent agent = {.calibration_temp = 1.0};
    struct zpip_telemetry telemetry = neutral_telemetry();
    struct zpip_market_obs market = example_market();
    struct zpip_body body = example_body();
    struct zpip_decision decision;
    struct zpip_alert alert;
    struct zpip_advice advice;
    uint64_t digest;
    if (zpip_decide_trade(&agent, &telemetry, &market, &decision) != ZCONTRACT_OK ||
        zpip_state_digest(&agent, &body, &decision, &digest) != ZCONTRACT_OK) {
        fputs("Pip could not prepare the forecast snapshot.\n", stderr);
        return 1;
    }
    printf("Pip forecasts %.1f%% YES, stakes %.2f credits, digest %016" PRIx64 "\n",
           100.0 * decision.est_prob, decision.stake_credits, digest);
    if (digest != ZPIP_GOLDEN ||
        zpip_rank_alerts(&agent, &telemetry, &market, 1, &alert, 1, &advice) != ZCONTRACT_OK ||
        zpip_record_settlement(&agent, decision.est_prob, true, 1.5) != ZCONTRACT_OK) {
        fputs("Pip could not verify the snapshot or update its advice.\n", stderr);
        return 1;
    }

    body.mood = advice.mood;
    const double player[3] = {0.0, 0.0, 0.0};
    if (zpip_step_kinematics(&body, player, 0.0, 1.0, advice.count > 0) != ZCONTRACT_OK) {
        fputs("Pip could not advance its hover pose.\n", stderr);
        return 1;
    }
    printf("Brier %.3f, PnL %.2f, hover (%.2f, %.2f, %.2f) m\n",
           agent.brier_score, agent.pnl, body.pos[0], body.pos[1], body.pos[2]);
    return 0;
}
