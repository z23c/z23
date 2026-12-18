/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: policy-bound, read-only reproduction qualification. */
#ifndef ZCL_VCS_ZCODE_REPRODUCTION_QUALIFICATION_H
#define ZCL_VCS_ZCODE_REPRODUCTION_QUALIFICATION_H

#include "vcs/package_reproduce.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum vcs_zcode_reproduction_qualification {
    VCS_ZCODE_QUALIFICATION_READY = 0,
    VCS_ZCODE_QUALIFICATION_NULL,
    VCS_ZCODE_QUALIFICATION_CAS,
    VCS_ZCODE_QUALIFICATION_POLICY,
    VCS_ZCODE_QUALIFICATION_SCORE,
    VCS_ZCODE_QUALIFICATION_REQUEST,
    VCS_ZCODE_QUALIFICATION_NO_RECEIPT,
    VCS_ZCODE_QUALIFICATION_RECEIPT,
    VCS_ZCODE_QUALIFICATION_OUTPUT_MISMATCH,
    VCS_ZCODE_QUALIFICATION_SIGNER_NOT_APPROVED,
    VCS_ZCODE_QUALIFICATION_SIGNER_NOT_DISTINCT,
    VCS_ZCODE_QUALIFICATION_APPROVAL_NOT_VALID,
    VCS_ZCODE_QUALIFICATION_CHALLENGE_EXPIRED,
    VCS_ZCODE_QUALIFICATION_CONFINEMENT_INSUFFICIENT,
    VCS_ZCODE_QUALIFICATION_DUPLICATE,
    VCS_ZCODE_QUALIFICATION_CONTRADICTION,
};

struct vcs_zcode_reproduction_qualification_report {
    enum vcs_zcode_reproduction_qualification verdict;
    bool exact_reproduction_match;
    bool distinct_signer;
    bool signer_policy_approved;
    bool declared_operator_group_distinct;
    bool remote_transport_used;
    bool physical_independence_proven;
    bool identity_linkage_complete;
    uint32_t reproduction_receipts;
    uint8_t reproduction_receipt_root[32];
    uint8_t reproducer_signer[32];
    uint8_t reproducer_contributor_binding_root[32];
    uint8_t operator_group_root[32];
    uint8_t reproduce_rule;
};

const char *vcs_zcode_reproduction_qualification_string(
    enum vcs_zcode_reproduction_qualification verdict);

/* Reloads and rederives every named authority from the existing workspace
 * CAS. It never creates a directory or object. `physical_independence_proven`
 * is deliberately false in v1: signatures cannot prove physical location. */
enum vcs_zcode_reproduction_qualification
vcs_zcode_reproduction_qualify_cas(
    const char *workspace, const uint8_t score_receipt_root[32],
    const uint8_t policy_candidate_root[32],
    const uint8_t reproduction_request_root[32],
    const uint8_t reproduction_proof_set_root[32],
    uint64_t epoch, int64_t now_unix,
    struct vcs_zcode_reproduction_qualification_report *out);

struct zcode_repro_pq_claim {
    uint8_t builder_pk[48];
    char target_triple[64];
    uint8_t source_root[32];
    uint8_t recipe_lock_root[32];
    uint8_t artifact_sha3[32];
    int64_t built_at_unix;
};

struct zcode_repro_pq_policy {
    uint8_t expected_source_root[32];
    uint8_t expected_recipe_root[32];
    size_t min_distinct_builders;
    size_t min_distinct_targets;
    bool allow_divergent_artifacts;
};

struct zcode_repro_pq_verdict {
    bool qualified;
    size_t distinct_builders;
    size_t distinct_targets;
    size_t equivocating_builders;
    size_t divergent_targets;
};

/* Read-only, allocation-free evaluation of already authenticated claims.
 * Key uniqueness does not prove independent operators. No signature or time
 * validation is performed here. Invalid claims are ignored. Targets must be
 * NUL-terminated lowercase ASCII components (letters, digits, _ or .), with
 * at least three nonempty hyphen-separated components, in at most 63 bytes.
 * Zero-initialized policy disallows divergence; both quorum minima must be
 * positive. Counts are unique keys/targets. Cross-target artifact differences
 * are permitted. Divergence is counted once per target. On the first detected
 * equivocating key, evaluation stops with equivocating_builders = 1 and
 * partial distinct/divergence counts. Returns false for invalid arguments and
 * clears a non-NULL verdict. Buffers must not overlap. O(n²) time, O(1) space. */
[[nodiscard]] bool zcode_repro_pq_evaluate(
    const struct zcode_repro_pq_claim *claims, size_t count,
    const struct zcode_repro_pq_policy *policy,
    struct zcode_repro_pq_verdict *out);

#endif /* ZCL_VCS_ZCODE_REPRODUCTION_QUALIFICATION_H */
