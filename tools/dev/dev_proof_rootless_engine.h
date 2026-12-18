/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Build scoped proof policies and dispatch budgeted children. */
#ifndef ZCL_DEV_PROOF_ROOTLESS_ENGINE_H
#define ZCL_DEV_PROOF_ROOTLESS_ENGINE_H
#include "dev_proof_budget.h"
#include "dev_proof_rootless_confinement.h"

enum { ZCL_DEV_ROOTLESS_READ_GRANTS = 64 };

struct zcl_dev_rootless_engine_policy {
    struct zcl_dev_proof_rootless_policy policy;
    char paths[4][4096];
    char worktree[4096];
    bool logs_fd_only;
    char read_paths[ZCL_DEV_ROOTLESS_READ_GRANTS][4096];
    const char *ro_dirs[ZCL_DEV_ROOTLESS_READ_GRANTS];
    const char *additional_rw_dirs[2];
};
bool zcl_dev_rootless_confinement_armed(void);
bool zcl_dev_rootless_build_policy(const char *generation, const char *logs,
    const char *scratch, const char *state, struct zcl_dev_rootless_engine_policy *out,
    char *why, size_t why_cap);
#ifndef _WIN32
int zcl_dev_rootless_run_watched(const char *root, const char *log_path,
    const char *const argv[], const struct zcl_dev_proof_budget *budget,
    struct zcl_dev_proof_step_report *report, const char *logs,
    const char *scratch, const char *state);
bool zcl_dev_rootless_step_start(struct zcl_dev_proof_step *step,
    const char *root, const char *log_path, const char *const argv[],
    const struct zcl_dev_proof_budget *budget, const char *logs,
    const char *scratch, const char *state);
bool zcl_dev_rootless_step_start_exact(struct zcl_dev_proof_step *step,
    const char *root, const char *log_path, const char *const argv[],
    const struct zcl_dev_proof_budget *budget, int executable_fd,
    const char *logs, const char *scratch, const char *state);
#endif
#endif
