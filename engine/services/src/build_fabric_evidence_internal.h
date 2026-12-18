/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Shared, non-mutating build-fabric evidence primitives. */
#ifndef ZCL_BUILD_FABRIC_EVIDENCE_INTERNAL_H
#define ZCL_BUILD_FABRIC_EVIDENCE_INTERNAL_H

#include "services/build_fabric_service.h"
#include "vcs/zcode_dev.h"
#include <stddef.h>
#include <stdint.h>

struct zcl_result build_fabric_evidence_candidate_receipts_read(
    struct node_db *ndb, const struct db_build_action *action,
    struct db_build_receipt *rows, int *count);
struct zcl_result build_fabric_evidence_load_proof_inputs(
    const char *workspace, const struct db_build_action *action,
    struct vcs_zcode_task_v1 *task, struct vcs_zcode_candidate_v1 *candidate,
    struct vcs_zcode_proof_policy_v1 *policy);
struct zcl_result build_fabric_evidence_receipt_facts(
    const char *workspace, const struct db_build_action *action,
    const struct db_build_job *job, const struct db_build_receipt *row,
    const uint8_t *wire, size_t wire_len, int64_t now,
    const uint8_t *output_wire, size_t output_len,
    struct build_fabric_receipt_facts *out);
struct zcl_result build_fabric_evidence_supplied_output_root(
    const struct vcs_zcode_work_receipt_v1 *receipt,
    const uint8_t *wire, size_t wire_len);

#endif
