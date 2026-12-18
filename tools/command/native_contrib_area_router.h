/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: 7-day deficit round-robin and SHA3 anti-herd card choice.
 * Callers own every buffer. This header has no store of its own. */
#ifndef ZCL_NATIVE_CONTRIB_AREA_ROUTER_H
#define ZCL_NATIVE_CONTRIB_AREA_ROUTER_H

#include "command/native_contrib_schema.h"
#include "command/native_contrib_telemetry.h"

#include <stddef.h>
#include <stdint.h>

struct zcl_contrib_router_drop_counts {
    int denied_area;
    int not_allowed_area;
    int difficulty;
    int forbidden_path;
    int reserved_other;
};

struct zcl_contrib_router_choice {
    int best_index;
    int64_t best_rank;
    int target_bps;
    int actual_bps;
    int deficit_bps;
    uint32_t herd_jitter;
    struct zcl_contrib_router_drop_counts drops;
    char selection_reason[160];
};

/* 1 when out->best_index names a job. 0 when none is eligible
 * (out->best_index is -1). out is required. */
int zcl_contrib_router_pick(const struct zcl_contrib_worker_policy *policy,
                            const char *worker_pubkey_hex,
                            const struct zcl_contrib_job *jobs, size_t job_count,
                            const struct zcl_contrib_telemetry_event *recent_ev,
                            size_t ev_count, int64_t now_unix,
                            struct zcl_contrib_router_choice *out);

#endif
