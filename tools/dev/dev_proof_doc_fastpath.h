/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Fail-closed Git and impact-plan admission for docs and assets. */
#ifndef ZCL_DEV_PROOF_DOC_FASTPATH_H
#define ZCL_DEV_PROOF_DOC_FASTPATH_H

#include <stdbool.h>
#include <stddef.h>

bool zcl_dev_proof_doc_fastpath_diff_admit(
    const char *repo_root, const char *base_oid, const char *local_oid,
    char *reason_out, size_t reason_cap);

bool zcl_dev_proof_doc_fastpath_plan_admit(
    bool docs_only, bool closure_universal, bool consensus_risk,
    bool sealed_core, size_t tests_selected);

#define ZCL_DEV_PROOF_DOC_LINT "lint-docs-proof"
#define PROOF_LINT_ARGV_CAP 8u
bool zcl_dev_proof_private_dir(const char *path);

/* Jobs, timing environment and target must outlive argv. */
bool zcl_dev_proof_lint_argv_prepare(const char *logs, const char *jobs,
    char *timing_env, size_t timing_env_cap, const char **argv, size_t argv_cap,
    const char *target);

bool zcl_dev_proof_doc_fastpath_preplan(
    const char *root, const char *base, const char *local);
bool zcl_dev_proof_doc_fastpath_base_matches(bool diff_admitted,
    const char *base_source, const char *producer_source);
typedef bool (*zcl_dev_proof_doc_base_observe_fn)(void *ctx, const char *folder,
    const char *base, char source_id[65]);
bool zcl_dev_proof_doc_fastpath_base_observe(const char *root,
    const char *scratch_parent, const char *base,
    zcl_dev_proof_doc_base_observe_fn observe, void *ctx, char source_id[65]);
/* check-cookbook runs the qualified producer inside the sealed generation. */
bool zcl_dev_proof_doc_fastpath_cookbook(const char *generation,
                                       bool (*copy_image)(int input, int output));
const char *zcl_dev_proof_doc_fastpath_lint_target(bool diff_admitted,
    bool docs_only, bool closure_universal, bool consensus_risk,
    bool sealed_core, size_t tests_selected);

#endif
