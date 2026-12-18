/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zna_internal.h"

#include <math.h>
#include <string.h>

static enum zna_err validate_considerations(const struct zna_activity *activity,
                                            const struct zna_drives *drives)
{
    uint32_t seen = 0;
    if (activity->consideration_count == 0 ||
        activity->consideration_count > ZNA_MAX_CONSIDERATIONS)
        return ZNA_OUT_OF_RANGE;
    if (activity->considerations == NULL)
        return ZNA_INVALID_ARG;
    for (size_t i = 0; i < activity->consideration_count; ++i) {
        const struct zna_consideration *item = &activity->considerations[i];
        enum zna_err error;
        double value;
        uint32_t bit;
        if (item->drive < ZNA_HUNGER || item->drive >= ZNA_DRIVE_COUNT)
            return ZNA_OUT_OF_RANGE;
        bit = 1u << (unsigned)item->drive;
        if ((seen & bit) != 0)
            return ZNA_OUT_OF_RANGE;
        seen |= bit;
        if (!isfinite(item->weight) || item->weight <= 0.0)
            return ZNA_OUT_OF_RANGE;
        error = zna_curve_evaluate(&item->curve, drives->values[item->drive], &value);
        if (error != ZNA_OK)
            return error;
    }
    return ZNA_OK;
}
static enum zna_err validate_flags_and_priority(const struct zna_activity *activity)
{
    if (activity->activity_id <= ZNA_ACTIVITY_NONE ||
        activity->activity_id >= ZNA_ACTIVITY_COUNT)
        return ZNA_OUT_OF_RANGE;
    if ((activity->required_affordances & ~ZNA_AFFORDANCE_MASK) != 0 ||
        (activity->required_locations & ~ZNA_LOCATION_MASK) != 0)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(activity->weather_sensitivity) ||
        activity->weather_sensitivity < 0.0 || activity->weather_sensitivity > 1.0)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(activity->base_priority) || activity->base_priority < 0.0 ||
        activity->base_priority > 1.0)
        return ZNA_OUT_OF_RANGE;
    return ZNA_OK;
}
static enum zna_err validate_distances(const struct zna_activity *activity)
{
    if (!isfinite(activity->min_distance) || !isfinite(activity->max_distance) ||
        !isfinite(activity->distance) || activity->min_distance < 0.0 ||
        activity->max_distance < activity->min_distance || activity->distance < 0.0)
        return ZNA_OUT_OF_RANGE;
    return ZNA_OK;
}
static enum zna_err validate_times(const struct zna_activity *activity)
{
    if (!isfinite(activity->duration) || !isfinite(activity->cooldown) ||
        !isfinite(activity->cooldown_remaining) || activity->duration < 0.0 ||
        activity->cooldown < 0.0 || activity->cooldown_remaining < 0.0)
        return ZNA_OUT_OF_RANGE;
    return ZNA_OK;
}
static enum zna_err validate_emergency(const struct zna_activity *activity)
{
    if (activity->emergency < ZNA_EMERGENCY_NONE ||
        activity->emergency > ZNA_EMERGENCY_FLEE)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(activity->emergency_threshold) ||
        activity->emergency_threshold < 0.0 || activity->emergency_threshold > 1.0)
        return ZNA_OUT_OF_RANGE;
    for (size_t i = 0; i < ZNA_DRIVE_COUNT; ++i) {
        double rate = activity->drive_effect.rates[i];
        if (!isfinite(rate) || rate < -1.0 || rate > 1.0)
            return ZNA_OUT_OF_RANGE;
    }
    return ZNA_OK;
}
static enum zna_err validate_scalars(const struct zna_activity *activity)
{
    enum zna_err error = validate_flags_and_priority(activity);
    if (error != ZNA_OK)
        return error;
    error = validate_distances(activity);
    if (error != ZNA_OK)
        return error;
    error = validate_times(activity);
    if (error != ZNA_OK)
        return error;
    return validate_emergency(activity);
}
static enum zna_err validate_context(const struct zna_context *context)
{
    if (context == NULL)
        return ZNA_INVALID_ARG;
    if ((context->affordance_flags & ~ZNA_AFFORDANCE_MASK) != 0 ||
        (context->location_flags & ~ZNA_LOCATION_MASK) != 0)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(context->storm_severity) || context->storm_severity < 0.0 ||
        context->storm_severity > 1.0 || !isfinite(context->hazard_threat) ||
        context->hazard_threat < 0.0 || context->hazard_threat > 1.0)
        return ZNA_OUT_OF_RANGE;
    if (context->current_activity < ZNA_ACTIVITY_NONE ||
        context->current_activity >= ZNA_ACTIVITY_COUNT)
        return ZNA_OUT_OF_RANGE;
    if (!isfinite(context->current_activity_bonus) ||
        context->current_activity_bonus < 0.0 || context->current_activity_bonus > 1.0)
        return ZNA_OUT_OF_RANGE;
    return ZNA_OK;
}
static enum zna_err validate_aliases(const struct zna_drives *drives,
                                     const struct zna_context *context,
                                     const struct zna_activity *activities,
                                     size_t activity_count,
                                     const struct zna_score_entry *scores,
                                     size_t score_capacity,
                                     const struct zna_choice *choice)
{
    size_t score_bytes = score_capacity * sizeof(*scores);
    size_t activity_bytes = activity_count * sizeof(*activities);
    const void *inputs[3] = {drives, context, activities};
    size_t sizes[3] = {sizeof(*drives), sizeof(*context), activity_bytes};
    for (size_t i = 0; i < 3; ++i) {
        if (zna_internal_overlap(choice, sizeof(*choice), inputs[i], sizes[i]) ||
            zna_internal_overlap(scores, score_bytes, inputs[i], sizes[i]))
            return ZNA_INVALID_ARG;
    }
    if (zna_internal_overlap(choice, sizeof(*choice), scores, score_bytes))
        return ZNA_INVALID_ARG;
    for (size_t i = 0; i < activity_count; ++i) {
        size_t bytes = activities[i].consideration_count * sizeof(*activities[i].considerations);
        const void *items = activities[i].considerations;
        if (zna_internal_overlap(choice, sizeof(*choice), items, bytes) ||
            zna_internal_overlap(scores, score_bytes, items, bytes))
            return ZNA_INVALID_ARG;
    }
    return ZNA_OK;
}
static double emergency_stimulus(const struct zna_activity *activity,
                                 const struct zna_context *context)
{
    if (activity->emergency == ZNA_EMERGENCY_FLEE)
        return context->hazard_threat;
    if (activity->emergency == ZNA_EMERGENCY_SHELTER)
        return fmax(context->hazard_threat, context->storm_severity);
    return 0.0;
}
static enum zna_reason dominant_reason(const struct zna_activity *activity,
                                       const struct zna_drives *drives)
{
    enum zna_drive best_drive = ZNA_HUNGER;
    double best_value = -1.0;
    for (size_t i = 0; i < activity->consideration_count; ++i) {
        const struct zna_consideration *item = &activity->considerations[i];
        double response = zna_internal_curve_value(
            &item->curve, drives->values[item->drive]);
        double value = zna_internal_clamp01(response) * item->weight;
        if (value > best_value) {
            best_value = value;
            best_drive = item->drive;
        }
    }
    return (enum zna_reason)(ZNA_REASON_HUNGER + (int)best_drive);
}
static double raw_score(const struct zna_activity *activity,
                        const struct zna_drives *drives)
{
    double score = activity->base_priority;
    for (size_t i = 0; i < activity->consideration_count; ++i) {
        const struct zna_consideration *item = &activity->considerations[i];
        double response = zna_internal_curve_value(
            &item->curve, drives->values[item->drive]);
        score *= pow(zna_internal_clamp01(response), item->weight);
    }
    return zna_internal_clamp01(score);
}
static uint32_t blocked_mask(const struct zna_activity *activity,
                             const struct zna_context *context,
                             double weather, bool emergency)
{
    uint32_t mask = ZNA_BLOCK_NONE;
    if ((activity->required_affordances & context->affordance_flags) !=
        activity->required_affordances)
        mask |= ZNA_BLOCK_AFFORDANCE;
    if ((activity->required_locations & context->location_flags) !=
        activity->required_locations)
        mask |= ZNA_BLOCK_LOCATION;
    if (activity->distance < activity->min_distance ||
        activity->distance > activity->max_distance)
        mask |= ZNA_BLOCK_DISTANCE;
    if (!emergency && weather <= 0.0)
        mask |= ZNA_BLOCK_WEATHER;
    if (!emergency && activity->cooldown_remaining > 0.0)
        mask |= ZNA_BLOCK_COOLDOWN;
    return mask;
}
static void finish_score(struct zna_score_entry *entry,
                         const struct zna_activity *activity,
                         const struct zna_context *context,
                         double compensated, double weather,
                         double stimulus, bool emergency)
{
    if (emergency) {
        entry->dominant_reason = activity->emergency == ZNA_EMERGENCY_FLEE ||
            context->hazard_threat > context->storm_severity
            ? ZNA_REASON_HAZARD : ZNA_REASON_STORM;
    }
    if (entry->blocked_mask != ZNA_BLOCK_NONE) {
        entry->final_score = 0.0;
        return;
    }
    if (emergency) {
        entry->final_score = 2.0 + stimulus + compensated;
        return;
    }
    double base_utility = compensated * weather;
    entry->final_score = base_utility;
    if (activity->activity_id != context->current_activity || !(base_utility > 0.0))
        return;
    entry->final_score += context->current_activity_bonus;
    if (context->current_activity_bonus >= base_utility)
        entry->dominant_reason = ZNA_REASON_COMMITMENT;
}
static struct zna_score_entry score_activity(const struct zna_activity *activity,
                                             const struct zna_drives *drives,
                                             const struct zna_context *context)
{
    struct zna_score_entry entry;
    double stimulus = emergency_stimulus(activity, context);
    double weather = 1.0 - context->storm_severity * activity->weather_sensitivity;
    bool emergency = stimulus > 0.0 && stimulus >= activity->emergency_threshold;
    double modification = 1.0 - 1.0 / (double)activity->consideration_count;
    double compensated;
    memset(&entry, 0, sizeof(entry));
    entry.activity_id = activity->activity_id;
    entry.raw_score = raw_score(activity, drives);
    entry.dominant_reason = dominant_reason(activity, drives);
    compensated = entry.raw_score +
        (1.0 - entry.raw_score) * modification * entry.raw_score;
    entry.blocked_mask = blocked_mask(activity, context, weather, emergency);
    finish_score(&entry, activity, context, compensated, weather, stimulus, emergency);
    return entry;
}
static bool better(struct zna_score_entry a, struct zna_score_entry b)
{
    if (a.final_score != b.final_score)
        return a.final_score > b.final_score;
    return a.activity_id < b.activity_id;
}
static enum zna_err validate_request(const struct zna_drives *drives,
                                     const struct zna_context *context,
                                     const struct zna_activity *activities,
                                     size_t activity_count,
                                     const struct zna_score_entry *scores,
                                     size_t score_capacity,
                                     const struct zna_choice *choice)
{
    enum zna_err error = zna_internal_validate_drives(drives);
    if (error != ZNA_OK)
        return error;
    error = validate_context(context);
    if (error != ZNA_OK)
        return error;
    if (choice == NULL || (activity_count > 0 && activities == NULL) ||
        (score_capacity > 0 && scores == NULL))
        return ZNA_INVALID_ARG;
    if (activity_count >= ZNA_ACTIVITY_COUNT ||
        score_capacity > SIZE_MAX / sizeof(*scores))
        return ZNA_OVERFLOW;
    return ZNA_OK;
}
static enum zna_err validate_activities(const struct zna_activity *activities,
                                        size_t activity_count,
                                        const struct zna_drives *drives)
{
    uint32_t seen = 0;
    for (size_t i = 0; i < activity_count; ++i) {
        enum zna_err error = validate_scalars(&activities[i]);
        uint32_t bit;
        if (error != ZNA_OK)
            return error;
        error = validate_considerations(&activities[i], drives);
        if (error != ZNA_OK)
            return error;
        bit = 1u << (unsigned)activities[i].activity_id;
        if ((seen & bit) != 0)
            return ZNA_OUT_OF_RANGE;
        seen |= bit;
    }
    return ZNA_OK;
}
static struct zna_choice find_winner(const struct zna_activity *activities,
                                     size_t activity_count,
                                     size_t score_capacity,
                                     const struct zna_drives *drives,
                                     const struct zna_context *context)
{
    struct zna_choice choice = {ZNA_ACTIVITY_NONE, 0.0, 0.0};
    struct zna_score_entry winner;
    bool have_winner = false;
    memset(&winner, 0, sizeof(winner));
    choice.score_count = activity_count < score_capacity ? activity_count : score_capacity;
    for (size_t i = 0; i < activity_count; ++i) {
        struct zna_score_entry entry = score_activity(&activities[i], drives, context);
        if (entry.blocked_mask == ZNA_BLOCK_NONE && entry.final_score > 0.0 &&
            (!have_winner || better(entry, winner))) {
            winner = entry;
            have_winner = true;
        }
    }
    if (have_winner) {
        choice.activity_id = winner.activity_id;
        choice.final_score = winner.final_score;
    }
    return choice;
}
static void fill_scores(const struct zna_activity *activities,
                        size_t activity_count,
                        const struct zna_drives *drives,
                        const struct zna_context *context,
                        struct zna_score_entry *out_scores, size_t score_count)
{
    uint32_t emitted = 0;
    for (size_t rank = 0; rank < score_count; ++rank) {
        struct zna_score_entry best_entry;
        bool have_best = false;
        memset(&best_entry, 0, sizeof(best_entry));
        for (size_t i = 0; i < activity_count; ++i) {
            uint32_t bit = 1u << (unsigned)activities[i].activity_id;
            struct zna_score_entry entry;
            if ((emitted & bit) != 0)
                continue;
            entry = score_activity(&activities[i], drives, context);
            if (!have_best || better(entry, best_entry)) {
                best_entry = entry;
                have_best = true;
            }
        }
        out_scores[rank] = best_entry;
        emitted |= 1u << (unsigned)best_entry.activity_id;
    }
}

enum zna_err zna_select(const struct zna_drives *drives,
                        const struct zna_context *context,
                        const struct zna_activity *activities,
                        size_t activity_count,
                        struct zna_score_entry *out_scores,
                        size_t score_capacity,
                        struct zna_choice *out_choice)
{
    struct zna_choice choice;
    enum zna_err error = validate_request(drives, context, activities, activity_count,
                                          out_scores, score_capacity, out_choice);
    if (error != ZNA_OK)
        return error;
    error = validate_activities(activities, activity_count, drives);
    if (error != ZNA_OK)
        return error;
    error = validate_aliases(drives, context, activities, activity_count,
                             out_scores, score_capacity, out_choice);
    if (error != ZNA_OK)
        return error;
    choice = find_winner(activities, activity_count, score_capacity, drives, context);
    fill_scores(activities, activity_count, drives, context, out_scores, choice.score_count);
    *out_choice = choice;
    return ZNA_OK;
}
