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

#endif
