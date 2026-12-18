/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNPCACTIVITY_H
#define ZNPCACTIVITY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZNA_DRIVE_COUNT 8u
#define ZNA_MAX_CONSIDERATIONS 8u

enum zna_err {
    ZNA_OK = 0,
    ZNA_INVALID_ARG = 1,
    ZNA_OUT_OF_RANGE = 2,
    ZNA_OVERFLOW = 3
};

enum zna_drive {
    ZNA_HUNGER = 0,
    ZNA_ENERGY = 1,
    ZNA_SOCIAL = 2,
    ZNA_FUN = 3,
    ZNA_SAFETY = 4,
    ZNA_DUTY = 5,
    ZNA_COMFORT = 6,
    ZNA_CURIOSITY = 7
};

enum zna_curve_kind {
    ZNA_CURVE_LINEAR = 1,
    ZNA_CURVE_QUADRATIC = 2,
    ZNA_CURVE_LOGISTIC = 3,
    ZNA_CURVE_EXPONENTIAL = 4,
    ZNA_CURVE_INVERSE = 5
};

enum zna_activity_id {
    ZNA_ACTIVITY_NONE = 0,
    ZNA_EAT_MEAL = 1,
    ZNA_SLEEP = 2,
    ZNA_WORK = 3,
    ZNA_SOCIALIZE = 4,
    ZNA_SEEK_SHELTER = 5,
    ZNA_FLEE = 6,
    ZNA_STROLL = 7,
    ZNA_PLAY = 8,
    ZNA_RELAX = 9,
    ZNA_EXPLORE = 10,
    ZNA_ACTIVITY_COUNT = 11
};

enum zna_reason {
    ZNA_REASON_NONE = 0,
    ZNA_REASON_HUNGER = 1,
    ZNA_REASON_ENERGY = 2,
    ZNA_REASON_SOCIAL = 3,
    ZNA_REASON_FUN = 4,
    ZNA_REASON_SAFETY = 5,
    ZNA_REASON_DUTY = 6,
    ZNA_REASON_COMFORT = 7,
    ZNA_REASON_CURIOSITY = 8,
    ZNA_REASON_COMMITMENT = 9,
    ZNA_REASON_STORM = 10,
    ZNA_REASON_HAZARD = 11
};

enum zna_affordance {
    ZNA_AFFORDANCE_FOOD = 1u << 0,
    ZNA_AFFORDANCE_BED = 1u << 1,
    ZNA_AFFORDANCE_WORKSITE = 1u << 2,
    ZNA_AFFORDANCE_PEOPLE = 1u << 3,
    ZNA_AFFORDANCE_SHELTER = 1u << 4,
    ZNA_AFFORDANCE_RECREATION = 1u << 5,
    ZNA_AFFORDANCE_MASK = (1u << 6) - 1u
};

enum zna_location {
    ZNA_LOCATION_INDOORS = 1u << 0,
    ZNA_LOCATION_OUTDOORS = 1u << 1,
    ZNA_LOCATION_HOME = 1u << 2,
    ZNA_LOCATION_WORK = 1u << 3,
    ZNA_LOCATION_PUBLIC = 1u << 4,
    ZNA_LOCATION_MASK = (1u << 5) - 1u
};

enum zna_block {
    ZNA_BLOCK_NONE = 0,
    ZNA_BLOCK_AFFORDANCE = 1u << 0,
    ZNA_BLOCK_LOCATION = 1u << 1,
    ZNA_BLOCK_DISTANCE = 1u << 2,
    ZNA_BLOCK_WEATHER = 1u << 3,
    ZNA_BLOCK_COOLDOWN = 1u << 4
};

enum zna_emergency {
    ZNA_EMERGENCY_NONE = 0,
    ZNA_EMERGENCY_SHELTER = 1,
    ZNA_EMERGENCY_FLEE = 2
};

struct zna_drives {
    double values[ZNA_DRIVE_COUNT];
    double rates[ZNA_DRIVE_COUNT];
};

struct zna_drive_effect {
    double rates[ZNA_DRIVE_COUNT];
};

struct zna_curve {
    enum zna_curve_kind kind;
    double slope;
    double exponent;
    double shift;
};

struct zna_consideration {
    enum zna_drive drive;
    double weight;
    struct zna_curve curve;
};

struct zna_activity {
    enum zna_activity_id activity_id;
    const struct zna_consideration *considerations;
    size_t consideration_count;
    uint32_t required_affordances;
    uint32_t required_locations;
    double weather_sensitivity;
    double min_distance;
    double max_distance;
    double distance;
    double duration;
    double cooldown;
    double cooldown_remaining;
    double base_priority;
    enum zna_emergency emergency;
    double emergency_threshold;
    struct zna_drive_effect drive_effect;
};

struct zna_context {
    uint32_t affordance_flags;
    uint32_t location_flags;
    double storm_severity;
    double hazard_threat;
    enum zna_activity_id current_activity;
    double current_activity_bonus;
};

struct zna_score_entry {
    enum zna_activity_id activity_id;
    double raw_score;
    double final_score;
    enum zna_reason dominant_reason;
    uint32_t blocked_mask;
};

struct zna_choice {
    enum zna_activity_id activity_id;
    double final_score;
    size_t score_count;
};

const char *zna_err_str(enum zna_err error);
const char *zna_activity_name(enum zna_activity_id activity_id);

/* All curves accept normalized input and saturate exactly to [0, 1].
 * Shift offsets the input. Exponent shapes quadratic, exponential,
 * and inverse-polynomial curves; linear and logistic curves ignore it. */
enum zna_err zna_curve_evaluate(const struct zna_curve *curve, double input,
                                double *out_value);

/* Rates and effects are per second. The active effect is added to passive
 * drive rates. The transaction clamps every resulting drive to [0, 1]. */
enum zna_err zna_step_drives(struct zna_drives *drives,
                             const struct zna_drive_effect *active_effect,
                             double dt);

/* The score buffer holds the top min(activity_count, score_capacity) entries.
 * It may be NULL only when its capacity is zero. No candidate is selected when
 * every candidate is blocked or has zero final score. Errors change no bytes. */
enum zna_err zna_select(const struct zna_drives *drives,
                        const struct zna_context *context,
                        const struct zna_activity *activities,
                        size_t activity_count,
                        struct zna_score_entry *out_scores,
                        size_t score_capacity,
                        struct zna_choice *out_choice);

#ifdef __cplusplus
}
#endif

#endif
