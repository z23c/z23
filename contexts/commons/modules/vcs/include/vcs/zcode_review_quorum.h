/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Structured machine-readable review findings and commutative
 *          cryptographic non-author review quorum admission over ZCODE
 *          dev objects (vcs/zcode_dev.h). */

#ifndef ZCL_VCS_ZCODE_REVIEW_QUORUM_H
#define ZCL_VCS_ZCODE_REVIEW_QUORUM_H

#include "vcs/zcode_dev.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct vcs_package_store;

#define VCS_ZCODE_REVIEW_FINDINGS_VERSION 1u
#define VCS_ZCODE_REVIEW_FINDINGS_DOMAIN "zcl.zcode.review_findings.v1"
#define VCS_ZCODE_REVIEW_QUORUM_DOMAIN "zcl.zcode.review_quorum.v1"

#define VCS_ZCODE_REVIEW_FINDINGS_MAX 16u
#define VCS_ZCODE_REVIEW_FINDING_PATH_MAX 128u
#define VCS_ZCODE_REVIEW_FINDING_SUMMARY_MAX 160u
#define VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX 6144u
#define VCS_ZCODE_REVIEW_QUORUM_MAX_ENVELOPES 64u

enum vcs_zcode_review_check_bit {
    VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED = 1u << 0,
    VCS_ZCODE_REVIEW_CHECK_TESTS_PASSED   = 1u << 1,
    VCS_ZCODE_REVIEW_CHECK_LINT_PASSED    = 1u << 2,
    VCS_ZCODE_REVIEW_CHECK_CAP_CLOSURE    = 1u << 3,
    VCS_ZCODE_REVIEW_CHECK_CROSS_ARCH     = 1u << 4,
    VCS_ZCODE_REVIEW_CHECK_CRYPTO_PARITY  = 1u << 5,
};

#define VCS_ZCODE_REVIEW_CHECK_V1_MASK \
    (VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED | \
     VCS_ZCODE_REVIEW_CHECK_TESTS_PASSED | \
     VCS_ZCODE_REVIEW_CHECK_LINT_PASSED | \
     VCS_ZCODE_REVIEW_CHECK_CAP_CLOSURE | \
     VCS_ZCODE_REVIEW_CHECK_CROSS_ARCH | \
     VCS_ZCODE_REVIEW_CHECK_CRYPTO_PARITY)

enum vcs_zcode_finding_severity {
    VCS_ZCODE_FINDING_INFO     = 1,
    VCS_ZCODE_FINDING_WARNING  = 2,
    VCS_ZCODE_FINDING_BLOCKING = 3,
};

enum vcs_zcode_failure_class {
    VCS_ZCODE_FAILURE_NONE        = 1,
    VCS_ZCODE_FAILURE_COMPILE     = 2,
    VCS_ZCODE_FAILURE_TEST        = 3,
    VCS_ZCODE_FAILURE_LINT        = 4,
    VCS_ZCODE_FAILURE_COMPLEXITY  = 5,
    VCS_ZCODE_FAILURE_KPI_FLOOR   = 6,
    VCS_ZCODE_FAILURE_CAP_CLOSURE = 7,
    VCS_ZCODE_FAILURE_SCOPE       = 8,
    VCS_ZCODE_FAILURE_SECURITY    = 9,
    VCS_ZCODE_FAILURE_LOGIC       = 10,
};

enum vcs_zcode_review_quorum_result {
    VCS_ZCODE_REVIEW_QUORUM_OK = 0,
    VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT,
    VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE,
    VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS,
    VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY,
    VCS_ZCODE_REVIEW_QUORUM_SELF_REVIEW,
    VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT,
    VCS_ZCODE_REVIEW_QUORUM_STALE,
    VCS_ZCODE_REVIEW_QUORUM_FINDINGS_MISMATCH,
    VCS_ZCODE_REVIEW_QUORUM_VERDICT_CONFLICT,
    VCS_ZCODE_REVIEW_QUORUM_UNAUTHORIZED,
    VCS_ZCODE_REVIEW_QUORUM_EQUIVOCATION,
    VCS_ZCODE_REVIEW_QUORUM_BLOCKED,
    VCS_ZCODE_REVIEW_QUORUM_INSUFFICIENT_REVIEWERS,
    VCS_ZCODE_REVIEW_QUORUM_MISSING_CHECKS,
    VCS_ZCODE_REVIEW_QUORUM_STORE_ERROR,
};

/* One machine-readable finding or repair instruction anchored to a repo-relative
 * path, line/column, typed failure class, and optional CAS diagnostic blob. */
struct vcs_zcode_review_finding_v1 {
    uint8_t severity;
    uint8_t failure_class;
    uint32_t line;
    uint32_t column;
    uint8_t evidence_blob_root[32];
    char file_path[VCS_ZCODE_REVIEW_FINDING_PATH_MAX];
    char summary[VCS_ZCODE_REVIEW_FINDING_SUMMARY_MAX];
};

/* Canonical structured payload hashed into vcs_zcode_review_v1.findings_root. */
struct vcs_zcode_review_findings_v1 {
    uint16_t schema_version;
    uint32_t verified_checks;
    uint32_t finding_count;
    struct vcs_zcode_review_finding_v1 findings[VCS_ZCODE_REVIEW_FINDINGS_MAX];
};

/* Signed non-author review envelope composing existing ZCODE dev objects. */
struct vcs_zcode_review_envelope_v1 {
    struct vcs_zcode_review_v1 review;
    struct vcs_zcode_work_receipt_v1 receipt;
    struct vcs_zcode_review_findings_v1 findings;
};

/* Caller-supplied policy layered atop vcs_zcode_proof_policy_v1. */
struct vcs_zcode_review_quorum_policy_v1 {
    uint32_t required_checks_mask;
    uint16_t min_approvals; /* 0 => proof_policy->minimum_reviews (or 1) */
    bool require_allowlist;
    const uint8_t (*allowed_reviewers)[32];
    size_t allowed_reviewer_count;
};

/* Deterministic, order-invariant quorum admission summary. */
struct vcs_zcode_review_quorum_verdict_v1 {
    uint16_t distinct_approvers;
    uint16_t distinct_blockers;
    uint32_t blocking_findings_total;
    uint32_t covered_checks_mask;
    uint32_t missing_checks_mask;
    uint8_t equivocator_pubkey[32];
    uint8_t quorum_root[32];
};

const char *vcs_zcode_review_quorum_result_string(
    enum vcs_zcode_review_quorum_result result);

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_validate(
    const struct vcs_zcode_review_findings_v1 *findings);

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_serialize(
    const struct vcs_zcode_review_findings_v1 *findings,
    uint8_t *out, size_t cap, size_t *out_len);

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_review_findings_v1 *out);

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_root(
    const struct vcs_zcode_review_findings_v1 *findings,
    uint8_t out_root[32]);

/* Store and retrieve verified structured findings in the package store CAS.
 * `blob_root_out` receives the content.v2 blob transport root; `findings_root_out`
 * (optional) receives the semantic findings_root matching review.findings_root. */
enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_put(
    struct vcs_package_store *store,
    const struct vcs_zcode_review_findings_v1 *findings,
    uint8_t blob_root_out[32],
    uint8_t findings_root_out[32]);

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_get(
    struct vcs_package_store *store,
    const uint8_t blob_root[32],
    const uint8_t expected_findings_root[32],
    struct vcs_zcode_review_findings_v1 *out);

/* Verify one signed non-author review envelope against task, proof_policy,
 * candidate, and wall clock `now_unix`. Writes review_root and blocking count
 * when non-NULL. */
enum vcs_zcode_review_quorum_result vcs_zcode_review_envelope_verify(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_review_envelope_v1 *envelope,
    int64_t now_unix,
    uint8_t review_root_out[32],
    uint32_t *blocking_count_out);

/* Evaluate a set of signed review envelopes in ANY arrival order. Enforces
 * cryptographic non-author separation, receipt Ed25519 verification, findings
 * hash binding, verdict-findings consistency, reviewer equivocation detection,
 * fail-closed blocking, multi-machine check-mask union, and canonical
 * order-invariant quorum_root computation. Distinct Ed25519 keys establish
 * operator independence only to the extent the caller's enrolled roster /
 * allowlist policy binds keys to independent operators. */
enum vcs_zcode_review_quorum_result vcs_zcode_review_quorum_evaluate(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_review_quorum_policy_v1 *quorum_policy,
    const struct vcs_zcode_review_envelope_v1 *envelopes,
    size_t envelope_count,
    int64_t now_unix,
    struct vcs_zcode_review_quorum_verdict_v1 *verdict_out);

/* Allocation-free HASH_PQ_ONLY review attestations. Wire is the canonical
 * 145-byte payload followed by a 16224-byte SHAKE-192s envelope signature.
 * Payload: candidate[32], author[48], reviewer[48], verdict, le64(reviewed),
 * le64(expires). The fixed domain binds its schema and algorithm. */
#define ZCODE_REVIEW_PQ_DOMAIN "z23.zcode.review.pq.v1"
#define ZCODE_REVIEW_PQ_PAYLOAD_BYTES 145u
#define ZCODE_REVIEW_PQ_SIGNATURE_BYTES 16224u
#define ZCODE_REVIEW_PQ_WIRE_BYTES 16369u
#define ZCODE_REVIEW_PQ_APPROVE 1u
#define ZCODE_REVIEW_PQ_REJECT 2u

struct zcode_review_pq_attestation {
    uint8_t candidate_root[32];
    uint8_t author_pk[48];
    uint8_t reviewer_pk[48];
    uint8_t verdict;
    uint64_t reviewed_at_unix;
    uint64_t expires_at_unix;
};

struct zcode_review_pq_wire {
    const uint8_t *wire;
    size_t wire_len;
};

struct zcode_review_pq_verdict {
    bool passed;
    size_t distinct_approvals;
    size_t rejections;
    size_t equivocations;
    size_t invalid;
};

/* Signing refuses any overlap among att, sk, out[cap], and len. Outputs are
 * untouched on failure. Verification writes out only on success; optional
 * pins bind candidate and reviewer. Freshness includes both endpoints. */
bool zcode_review_pq_sign(const struct zcode_review_pq_attestation *att,
    const uint8_t sk[96], uint8_t *out, size_t cap, size_t *len);
bool zcode_review_pq_verify(const uint8_t *wire, size_t wire_len,
    uint64_t now, const uint8_t expected_candidate_root_opt[32],
    const uint8_t expected_reviewer_pk_opt[48],
    struct zcode_review_pq_attestation *out);
/* Returns true when the input policy can be evaluated. passed reports quorum.
 * All wires authenticate before deduplication. Repeated approvals
 * count once; authenticated opposite verdicts for one reviewer equivocate.
 * An authenticated reject or equivocation vetoes quorum. Invalid wires are
 * counted individually and ignored. Keys identify signers, not independent
 * people. Space is independent of count. */
bool zcode_review_pq_evaluate(const struct zcode_review_pq_wire *wires,
    size_t count, const uint8_t candidate[32], const uint8_t author[48],
    size_t min_approvals, uint64_t now, struct zcode_review_pq_verdict *out);

#endif /* ZCL_VCS_ZCODE_REVIEW_QUORUM_H */
