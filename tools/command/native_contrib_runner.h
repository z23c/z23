/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pre-packed brief, ephemeral worktree, one repair turn, and a
 *          bounded git bundle for one volunteer job. diff_sha256 and
 *          bundle_sha256 are lowercase SHA3-256 hex. */
#ifndef ZCL_NATIVE_CONTRIB_RUNNER_H
#define ZCL_NATIVE_CONTRIB_RUNNER_H

#include "command/native_contrib_driver.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zcl_contrib_run_status {
    ZCL_CONTRIB_RUN_OK = 0,
    ZCL_CONTRIB_RUN_INVALID_INPUT,
    ZCL_CONTRIB_RUN_POLICY_REFUSED,
    ZCL_CONTRIB_RUN_WORKTREE_FAILED,
    ZCL_CONTRIB_RUN_DRIVER_FAILED,
    ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED,
    ZCL_CONTRIB_RUN_BUNDLE_FAILED
};

struct zcl_contrib_run_request {
    const char *repo_root;         /* local git checkout containing job->base_commit */
    const char *scratch_parent;    /* parent dir for ephemeral 0700 scratch dir (or temp) */
    const char *maintainer_pubkey; /* 64-hex signer of job card (checked vs policy) */
    const struct zcl_contrib_worker_policy *policy;
    const struct zcl_contrib_job *job;
    const char *driver_id;         /* allowlisted driver id: codex|claude|grok|opencode|agy|ollama|custom */
    const char *driver_bin;        /* resolved regular non-world-writable binary path */
    const char *model_opt;         /* optional model override (empty = driver default) */
    int timeout_ms;                /* per-attempt driver timeout (0 => 300000 ms) */
    int max_local_attempts;        /* 1..2 (0 => 2: initial + 1 bounded auto-repair turn) */
    int64_t remaining_ttl_s;       /* skip local repair turn if remaining_ttl_s < 120 */
    const char *bundle_out_path;   /* optional path to write <= 256 KiB git bundle on OK */
};

struct zcl_contrib_run_result {
    enum zcl_contrib_run_status status;
    int attempts_used;
    bool preflight_repaired;       /* true when attempt 1 failed preflight and attempt 2 passed */
    int driver_exit_code;
    bool driver_timed_out;
    zcl_contrib_diff_report diff_report;
    char diff_sha256[65];          /* SHA3-256 hex digest of the verified unified diff */
    size_t diff_bytes;
    size_t bundle_bytes;
    char bundle_sha256[65];        /* SHA3-256 hex digest of the published bundle */
    char error_code[64];
    char error_detail[256];
};

/* Compact ASCII brief.md. False on overflow or invalid input. */
bool zcl_contrib_runner_format_brief(const struct zcl_contrib_job *job,
                                    const zcl_contrib_diff_report *prev_failure,
                                    int attempt, char *out, size_t cap);

/* porcelain=v1 -z, including NUL-separated R/C pairs. False when any
 * changed path is outside owned_paths or is intake-restricted. */
bool zcl_contrib_runner_check_untracked(const char *porcelain_z, size_t len,
                                       const struct zcl_contrib_job *job,
                                       char *bad_path, size_t bad_cap);

/* Fail-closed volunteer lifecycle. Git and the driver are spawned with no shell. */
enum zcl_contrib_run_status zcl_contrib_runner_execute(
    const struct zcl_contrib_run_request *req,
    struct zcl_contrib_run_result *out);

#endif
