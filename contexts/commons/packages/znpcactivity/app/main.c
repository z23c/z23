/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcactivity/znpcactivity.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zna_drives drives = {
        .values = {[ZNA_HUNGER] = 0.86, [ZNA_DUTY] = 0.62, [ZNA_SAFETY] = 0.1},
        .rates = {[ZNA_HUNGER] = 0.00003, [ZNA_DUTY] = 0.00001}
    };
    const struct zna_consideration considerations[] = {
        {ZNA_HUNGER, 1.0, {ZNA_CURVE_LINEAR, 1.0, 1.0, 0.0}},
        {ZNA_DUTY, 1.0, {ZNA_CURVE_QUADRATIC, 1.0, 2.0, 0.0}},
        {ZNA_SAFETY, 1.0, {ZNA_CURVE_LOGISTIC, 8.0, 1.0, 0.5}}
    };
    struct zna_activity activities[] = {
        {.activity_id = ZNA_EAT_MEAL, .considerations = &considerations[0],
         .consideration_count = 1, .required_affordances = ZNA_AFFORDANCE_FOOD,
         .required_locations = ZNA_LOCATION_INDOORS, .max_distance = 20.0,
         .distance = 4.0, .duration = 1800.0, .cooldown = 7200.0,
         .base_priority = 1.0, .emergency_threshold = 0.75,
         .drive_effect = {.rates = {[ZNA_HUNGER] = -0.0003}}},
        {.activity_id = ZNA_WORK, .considerations = &considerations[1],
         .consideration_count = 1, .required_affordances = ZNA_AFFORDANCE_WORKSITE,
         .required_locations = ZNA_LOCATION_WORK, .max_distance = 50.0,
         .distance = 12.0, .duration = 14400.0, .cooldown = 3600.0,
         .base_priority = 1.0, .emergency_threshold = 0.75},
        {.activity_id = ZNA_SEEK_SHELTER, .considerations = &considerations[2],
         .consideration_count = 1, .required_affordances = ZNA_AFFORDANCE_SHELTER,
         .required_locations = ZNA_LOCATION_INDOORS, .max_distance = 30.0,
         .distance = 6.0, .duration = 1800.0, .base_priority = 1.0,
         .emergency = ZNA_EMERGENCY_SHELTER, .emergency_threshold = 0.75}
    };
    const struct zna_context context = {
        .affordance_flags = ZNA_AFFORDANCE_FOOD | ZNA_AFFORDANCE_WORKSITE |
            ZNA_AFFORDANCE_SHELTER,
        .location_flags = ZNA_LOCATION_INDOORS | ZNA_LOCATION_WORK,
        .current_activity = ZNA_ACTIVITY_NONE, .current_activity_bonus = 0.08
    };
    struct zna_score_entry scores[3];
    struct zna_choice choice;
    if (zna_select(&drives, &context, activities, 3, scores, 3, &choice) != ZNA_OK) {
        fputs("activity selection rejected the input\n", stderr);
        return 1;
    }
    printf("selected=%s score=%.9f\n", zna_activity_name(choice.activity_id),
           choice.final_score);
    for (size_t i = 0; i < choice.score_count; ++i) {
        printf("rank=%zu activity=%s raw=%.9f final=%.9f reason=%d blocked=%" PRIu32 "\n",
               i + 1, zna_activity_name(scores[i].activity_id), scores[i].raw_score,
               scores[i].final_score, (int)scores[i].dominant_reason,
               scores[i].blocked_mask);
    }
    if (zna_step_drives(&drives, &activities[0].drive_effect, 1800.0) != ZNA_OK)
        return 1;
    printf("hunger_after_meal=%.9f\n", drives.values[ZNA_HUNGER]);
    return 0;
}
