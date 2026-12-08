/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: one fail-closed tick for the set-and-forget volunteer autopilot.
 *          Callers own every buffer. This header has no store of its own. */
#ifndef ZCL_NATIVE_CONTRIB_AUTOPILOT_H
#define ZCL_NATIVE_CONTRIB_AUTOPILOT_H

#include "command/native_contrib_schema.h"
#include "command/native_contrib_telemetry.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct zcl_contrib_host_snapshot;

enum zcl_contrib_tick_outcome {
    ZCL_AP_TICK_SUBMITTED = 0,     /* job executed, passed preflight, bundle exported */
    ZCL_AP_TICK_IDLE_NO_JOB,       /* no eligible pinned job available */
    ZCL_AP_TICK_YIELDED_TIEBREAK,  /* lost 15s SHA3 tie-break (0 AI tokens burned) */
    ZCL_AP_TICK_PAUSED,            /* pause sentinel present */
    ZCL_AP_TICK_BUDGET_COOLDOWN,   /* 24h/1h budget cap reached */
    ZCL_AP_TICK_CIRCUIT_BREAKER,   /* >= 5 consecutive local failures; auto-paused */
    ZCL_AP_TICK_NO_DRIVER,         /* no installed/ready AI driver found */
    ZCL_AP_TICK_EXEC_FAILED,       /* driver or local preflight failed (telemetry recorded) */
    ZCL_AP_TICK_YIELDED,           /* host guard refused before claim; 0 tokens */
    ZCL_AP_TICK_ERROR              /* invalid config/paths */
};

struct zcl_contrib_autopilot_candidate {
    struct zcl_contrib_job job;
    char need_post_id[65];
    char maintainer_pubkey[65];
    int64_t need_created_at;
    const struct zcl_contrib_claim_candidate *claims;
    size_t claim_count;
};

struct zcl_contrib_autopilot_cfg {
    const char *repo_root;
    const char *state_dir;          /* telemetry.jsonl, status.json, pause.sentinel, bundles */
    const char *scratch_parent;     /* optional parent for 0700 worktree scratch */
    const char *claimant_pubkey;    /* 64-hex volunteer Ed25519 pubkey */
    const struct zcl_contrib_worker_policy *policy;
    const struct zcl_contrib_budget_limits *limits;
    const char *driver_override;    /* optional driver id (empty = auto-pick from probe) */
    const char *driver_bin_override; /* optional resolved bin (tests and custom pins) */
    const char *model_opt;
    int timeout_ms;
    int64_t now_unix;
    bool dry_run;                   /* select + tie-break + status, no driver invoke */
    /* Injected sample wins. Live sampling runs only when use_host_guard is
     * set and host_snapshot is NULL, so a zeroed test config never touches
     * the machine. */
    const struct zcl_contrib_host_snapshot *host_snapshot;
    bool use_host_guard;
};

struct zcl_contrib_autopilot_result {
    enum zcl_contrib_tick_outcome outcome;
    enum zcl_contrib_fsm_state final_state;
    char card_id[65];
    char driver_used[16];
    char bundle_path[512];
    char bundle_sha256[65];
    int attempts_used;
    bool preflight_repaired;
    int64_t cooldown_s;
    char reason[64];
    /* Top-3 guardrail block for the picked card's area. Empty when
     * lessons.jsonl is absent or has no row for that area. */
    char guardrails[544];
    /* True only when this tick appended a fingerprinted lesson. */
    bool lesson_recorded;
    /* 74-column ASCII receipt and Markdown badge. Empty unless the tick
     * submitted and the contributor pubkey is 64 lowercase hex. */
    char receipt_ascii[4096];
    char badge_markdown[320];
};

/* Fail-closed tick. Writes status.json at each gate it enters.
 * Wire telemetry outcomes are submitted, local_fail, and yielded.
 * A host-guard refusal returns ZCL_AP_TICK_YIELDED before any driver run. */
enum zcl_contrib_tick_outcome zcl_contrib_autopilot_tick(
    const struct zcl_contrib_autopilot_cfg *cfg,
    const struct zcl_contrib_autopilot_candidate *candidates,
    size_t candidate_count,
    struct zcl_contrib_autopilot_result *out);

#endif
