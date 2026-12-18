/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Allocation-free empirical model cost and effort recommendations. */
#ifndef ZCL_VCS_ZCODE_MODEL_ROUTER_H
#define ZCL_VCS_ZCODE_MODEL_ROUTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_ROUTER_MAX_OBSERVATIONS 256u
#define VCS_ZCODE_ROUTER_ENGINE_ID_BYTES 64u
#define VCS_ZCODE_ROUTER_FAMILY_BYTES 32u

enum vcs_zcode_router_task_class {
    VCS_ZCODE_ROUTER_TASK_KPI_PREDICT = 0,
    VCS_ZCODE_ROUTER_TASK_REVIEW_FAST,
    VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
    VCS_ZCODE_ROUTER_TASK_C23_SMALL,
    VCS_ZCODE_ROUTER_TASK_C23_COMPLEX,
    VCS_ZCODE_ROUTER_TASK_AUDIT,
};

enum vcs_zcode_effort_tier {
    VCS_ZCODE_EFFORT_LOW = 0,
    VCS_ZCODE_EFFORT_MEDIUM,
    VCS_ZCODE_EFFORT_HIGH,
    VCS_ZCODE_EFFORT_XHIGH,
};

enum vcs_zcode_router_selection {
    VCS_ZCODE_ROUTER_SELECT_BUILDER = 0,
    VCS_ZCODE_ROUTER_SELECT_REVIEWER,
    VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR,
};

enum vcs_zcode_router_error {
    VCS_ZCODE_ROUTER_OK = 0,
    VCS_ZCODE_ROUTER_NULL,
    VCS_ZCODE_ROUTER_ALIAS,
    VCS_ZCODE_ROUTER_CAPACITY,
    VCS_ZCODE_ROUTER_INVALID,
    VCS_ZCODE_ROUTER_OVERFLOW,
};

struct vcs_zcode_router_obs {
    const char *engine_id;
    const char *family;
    enum vcs_zcode_router_task_class task_class;
    enum vcs_zcode_effort_tier effort;
    bool accepted;
    bool first_attempt;
    uint64_t cost_micro_usd;
    uint64_t elapsed_ms;
};

struct vcs_zcode_router_summary_row {
    char engine_id[VCS_ZCODE_ROUTER_ENGINE_ID_BYTES];
    char family[VCS_ZCODE_ROUTER_FAMILY_BYTES];
    enum vcs_zcode_router_task_class task_class;
    enum vcs_zcode_effort_tier effort;
    uint64_t sample_count;
    uint64_t accepted_count;
    uint64_t first_attempt_count;
    uint32_t accept_rate_bp;
    uint64_t cost_known_count;
    uint64_t total_cost_micro_usd;
    uint64_t mean_elapsed_ms;
    uint64_t accepted_per_usd_x1000;
    bool cost_observed;
};

struct vcs_zcode_router_summary {
    size_t group_count;
    struct vcs_zcode_router_summary_row
        rows[VCS_ZCODE_ROUTER_MAX_OBSERVATIONS];
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
};

struct vcs_zcode_router_request {
    enum vcs_zcode_router_selection selection;
    enum vcs_zcode_router_task_class task_class;
    enum vcs_zcode_effort_tier effort;
    uint64_t min_samples;
    const char *author_family;
};

struct vcs_zcode_router_recommendation {
    enum vcs_zcode_router_selection selection;
    bool insufficient_evidence;
    struct vcs_zcode_router_summary_row primary;
    struct vcs_zcode_router_summary_row secondary;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
};

/* Groups are canonical by engine ID, effort, family, then task class. Unknown
 * cost is excluded from both the numerator and denominator of the USD ratio. */
enum vcs_zcode_router_error vcs_zcode_model_router_summarize(
    const struct vcs_zcode_router_obs *obs, size_t obs_count,
    struct vcs_zcode_router_summary *out);

/* Builder and reviewer selection use the requested task and effort. Predictor
 * pairs require KPI_PREDICT and compare all efforts, preferring the lowest.
 * Every selection requires min_samples; pairs also require distinct families
 * and engine IDs. Abstention is successful and sets insufficient_evidence. */
enum vcs_zcode_router_error vcs_zcode_model_router_recommend(
    const struct vcs_zcode_router_obs *obs, size_t obs_count,
    const struct vcs_zcode_router_request *request,
    struct vcs_zcode_router_recommendation *out);

#endif /* ZCL_VCS_ZCODE_MODEL_ROUTER_H */
