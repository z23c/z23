/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: live-editable C23 gameplay rules for Z23 Redshift (--redshift-live).
 *
 * TRY IT LIVE:
 *   Edit any value or condition below and save this file.
 *   Z23 compiles and hot-swaps your C23 code in ~100 ms without restarting
 *   the game, resetting the aircraft, or losing your score.
 */
#include "sky_combat/rs_live_rules.h"

RS_LIVE_MODULE_BOILERPLATE()

ZGM_EXPORT void rs_live_flight_rules(const struct rs_live_input *in,
                                     struct rs_live_output *out)
{
    rs_live_set_text(out->rule_name, "GOLDEN BULLSEYE RULES");

    /* 1. WINGTIP TRAILS (try cyan {0.15f, 0.90f, 1.0f} or crimson {1.0f, 0.25f, 0.15f}) */
    rs_live_set_rgb(out->trail_rgb, 0.85f, 0.94f, 1.00f);
    out->trail_intensity = 1.25f;
    out->trail_width_scale = 1.15f;
    out->trail_always_on = 0.35f;

    /* 2. RING SCORING & COMBO RULES (applied once per confirmed ring crossing) */
    if (in->ring_crossed) {
        int32_t speed_bonus = (in->speed_mps > 48.0f)
                                  ? (int32_t)((in->speed_mps - 48.0f) * 5.0f)
                                  : 0;
        int32_t base_points = 250 + speed_bonus;
        int32_t combo = in->current_combo + 1;

        /* Precise center crossing (< 35% of ring radius) earns DOUBLE POINTS
         * plus a golden visual burst! */
        if (in->ring_center_ratio < 0.35f) {
            out->ring_points = (base_points * 2) + (combo * 50);
            out->next_combo = combo;
            out->ring_burst_intensity = 2.0f;
            rs_live_set_rgb(out->ring_burst_rgb, 1.00f, 0.82f, 0.18f);
            rs_live_set_text(out->ring_callout, "BULLSEYE 2X! GOLDEN BURST");
        } else {
            out->ring_points = base_points + (combo * 25);
            out->next_combo = combo;
            out->ring_burst_intensity = 1.0f;
            rs_live_set_rgb(out->ring_burst_rgb, 0.35f, 0.95f, 0.60f);
            rs_live_set_text(out->ring_callout, "RING CLEARED!");
        }
    }

    /* 3. ENGINE VISUAL EFFECTS */
    rs_live_set_rgb(out->exhaust_rgb, 0.55f, 0.54f, 0.52f);
    out->exhaust_intensity = 1.0f;
    out->boost_flame_intensity = in->boosting ? 1.4f : 0.35f;

    /* 4. WEATHER & ATMOSPHERE (sun_warmth: -0.5 crisp blue .. +1.0 golden hour) */
    out->sun_warmth = 0.12f;
    out->haze_scale = 1.00f;
    rs_live_set_rgb(out->cloud_tint_rgb, 1.00f, 0.99f, 0.97f);
    out->bloom_scale = 1.05f;

    /* 5. AIRCRAFT HANDLING (1.0 = stock flight model) */
    out->roll_rate_scale = 1.00f;
    out->pitch_rate_scale = 1.00f;
    out->thrust_scale = 1.00f;
    out->boost_power_scale = 1.00f;

    /* 6. AI / RIVAL BEHAVIOR (1.0 = stock rival speed & agility) */
    out->rival_speed_scale = 1.00f;
    out->rival_agility_scale = 1.00f;
}
