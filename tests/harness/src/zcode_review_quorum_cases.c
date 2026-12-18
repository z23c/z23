/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Adversarial and commutativity tests for structured ZCODE review
 *          findings and cryptographic non-author review quorum admission. */

#include "test/test_core.h"

#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "vcs/package_store.h"
#include "vcs/zcode_review_quorum.h"

#include <stdio.h>
#include <string.h>

static void zrq_fill32(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0; i < 32u; i++)
        out[i] = (uint8_t)(tag ^ (uint8_t)(i * 17u + 3u));
}

struct zrq_keys {
    uint8_t author_sec[32], author_pub[32];
    uint8_t rev_a_sec[32], rev_a_pub[32];
    uint8_t rev_b_sec[32], rev_b_pub[32];
    uint8_t rev_c_sec[32], rev_c_pub[32];
};

static void zrq_keys_init(struct zrq_keys *k)
{
    uint8_t seed[32];
    zrq_fill32(seed, 0x11); ed25519_keypair(k->author_pub, k->author_sec, seed);
    zrq_fill32(seed, 0x22); ed25519_keypair(k->rev_a_pub, k->rev_a_sec, seed);
    zrq_fill32(seed, 0x33); ed25519_keypair(k->rev_b_pub, k->rev_b_sec, seed);
    zrq_fill32(seed, 0x44); ed25519_keypair(k->rev_c_pub, k->rev_c_sec, seed);
}

static bool zrq_fixture_init(struct zrq_keys *k,
                             struct vcs_zcode_proof_policy_v1 *policy,
                             struct vcs_zcode_task_v1 *task,
                             struct vcs_zcode_candidate_v1 *cand,
                             int64_t now)
{
    zrq_keys_init(k);
    memset(policy, 0, sizeof(*policy));
    policy->schema_version = VCS_ZCODE_DEV_VERSION;
    policy->required_proofs = VCS_ZCODE_PROOF_COMPILE | VCS_ZCODE_PROOF_TEST |
                              VCS_ZCODE_PROOF_REVIEW;
    policy->minimum_compile_receipts = 1;
    policy->minimum_test_receipts = 1;
    policy->minimum_reviews = 2;
    policy->minimum_matching_receipts = 1;
    policy->flags = VCS_ZCODE_POLICY_INDEPENDENT_SIGNERS;
    policy->maximum_proof_age_seconds = 3600;
    uint8_t policy_root[32];
    if (vcs_zcode_proof_policy_root(policy, policy_root) != VCS_ZCODE_DEV_OK)
        return false;

    memset(task, 0, sizeof(*task));
    task->schema_version = VCS_ZCODE_DEV_VERSION;
    zrq_fill32(task->source_root, 0x51);
    zrq_fill32(task->dependency_lock_root, 0x52);
    zrq_fill32(task->toolchain_capsule_root, 0x53);
    zrq_fill32(task->write_scope_root, 0x54);
    zrq_fill32(task->acceptance_tests_root, 0x55);
    memcpy(task->proof_policy_root, policy_root, 32u);
    zrq_fill32(task->model_policy_root, 0x56);
    zrq_fill32(task->goal_root, 0x57);
    task->capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    task->max_changed_files = 8;
    task->max_patch_bytes = 65536;
    task->max_context_bytes = 65536;
    task->max_cpu_seconds = 120;
    task->max_memory_bytes = UINT64_C(512) * 1024u * 1024u;
    task->max_output_bytes = UINT64_C(16) * 1024u * 1024u;
    task->expires_unix = now + 7200;

    uint8_t task_root[32];
    if (vcs_zcode_task_root(task, task_root) != VCS_ZCODE_DEV_OK)
        return false;
    memset(cand, 0, sizeof(*cand));
    cand->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(cand->task_root, task_root, 32u);
    memcpy(cand->base_source_root, task->source_root, 32u);
    zrq_fill32(cand->patch_root, 0x61);
    zrq_fill32(cand->candidate_source_root, 0x62);
    zrq_fill32(cand->adapter_policy_root, 0x63);
    memcpy(cand->author_pubkey, k->author_pub, 32u);
    cand->sequence = 1;
    cand->created_unix = now - 60;
    return vcs_zcode_candidate_validate_for_task(task, cand, now) ==
           VCS_ZCODE_DEV_OK;
}

static bool zrq_sign_envelope(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *cand,
    const uint8_t reviewer_sec[32], const uint8_t reviewer_pub[32],
    uint8_t verdict, uint64_t seq, int64_t at_unix,
    const struct vcs_zcode_review_findings_v1 *findings,
    struct vcs_zcode_review_envelope_v1 *out)
{
    memset(out, 0, sizeof(*out));
    out->findings = *findings;
    uint8_t task_root[32], cand_root[32], findings_root[32], review_root[32];
    if (vcs_zcode_task_root(task, task_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_root(cand, cand_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_review_findings_root(&out->findings, findings_root) !=
            VCS_ZCODE_REVIEW_QUORUM_OK)
        return false;
    out->review.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(out->review.task_root, task_root, 32u);
    memcpy(out->review.candidate_root, cand_root, 32u);
    memcpy(out->review.proof_policy_root, task->proof_policy_root, 32u);
    zrq_fill32(out->review.proof_set_root, (uint8_t)(0x70 + seq));
    memcpy(out->review.findings_root, findings_root, 32u);
    memcpy(out->review.reviewer_pubkey, reviewer_pub, 32u);
    out->review.verdict = verdict;
    out->review.sequence = seq;
    out->review.created_unix = at_unix;
    if (vcs_zcode_review_root(&out->review, review_root) != VCS_ZCODE_DEV_OK)
        return false;

    out->receipt.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(out->receipt.task_root, task_root, 32u);
    memcpy(out->receipt.candidate_root, cand_root, 32u);
    zrq_fill32(out->receipt.action_root, (uint8_t)(0x80 + seq));
    memcpy(out->receipt.input_root, cand_root, 32u);
    memcpy(out->receipt.output_root, review_root, 32u);
    memcpy(out->receipt.toolchain_capsule_root,
           task->toolchain_capsule_root, 32u);
    memcpy(out->receipt.proof_policy_root, task->proof_policy_root, 32u);
    zrq_fill32(out->receipt.lease_id, (uint8_t)(0x88 + seq));
    memcpy(out->receipt.evidence_root, findings_root, 32u);
    zrq_fill32(out->receipt.confinement_root, (uint8_t)(0x8c + seq));
    out->receipt.work_kind = VCS_ZCODE_WORK_REVIEW;
    out->receipt.status = VCS_ZCODE_WORK_PASS;
    out->receipt.started_unix = at_unix - 5;
    out->receipt.finished_unix = at_unix;
    return vcs_zcode_work_receipt_seal(&out->receipt, reviewer_sec,
                                       reviewer_pub) == VCS_ZCODE_DEV_OK;
}

static struct vcs_zcode_review_findings_v1 zrq_make_clean_findings(
    uint32_t checks, const char *note)
{
    struct vcs_zcode_review_findings_v1 f;
    memset(&f, 0, sizeof(f));
    f.schema_version = VCS_ZCODE_REVIEW_FINDINGS_VERSION;
    f.verified_checks = checks;
    if (note) {
        f.finding_count = 1;
        f.findings[0].severity = VCS_ZCODE_FINDING_INFO;
        f.findings[0].failure_class = VCS_ZCODE_FAILURE_NONE;
        (void)snprintf(f.findings[0].file_path, sizeof(f.findings[0].file_path),
                       "contexts/commons/modules/vcs/src/zcode_review_quorum.c");
        f.findings[0].line = 12;
        (void)snprintf(f.findings[0].summary, sizeof(f.findings[0].summary),
                       "%s", note);
    }
    return f;
}

static struct vcs_zcode_review_findings_v1 zrq_make_blocking_findings(void)
{
    struct vcs_zcode_review_findings_v1 f;
    memset(&f, 0, sizeof(f));
    f.schema_version = VCS_ZCODE_REVIEW_FINDINGS_VERSION;
    f.verified_checks = VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED |
                        VCS_ZCODE_REVIEW_CHECK_LINT_PASSED;
    f.finding_count = 2;
    f.findings[0].severity = VCS_ZCODE_FINDING_BLOCKING;
    f.findings[0].failure_class = VCS_ZCODE_FAILURE_COMPLEXITY;
    f.findings[0].line = 42;
    f.findings[0].column = 5;
    zrq_fill32(f.findings[0].evidence_blob_root, 0x91);
    (void)snprintf(f.findings[0].file_path, sizeof(f.findings[0].file_path),
                   "tools/command/native_fleet_bundle.c");
    (void)snprintf(f.findings[0].summary, sizeof(f.findings[0].summary),
                   "split helper to stay under cyclomatic cap 15");
    f.findings[1].severity = VCS_ZCODE_FINDING_BLOCKING;
    f.findings[1].failure_class = VCS_ZCODE_FAILURE_TEST;
    f.findings[1].line = 99;
    zrq_fill32(f.findings[1].evidence_blob_root, 0x92);
    (void)snprintf(f.findings[1].file_path, sizeof(f.findings[1].file_path),
                   "tests/harness/src/test_zcode_swarm_bundle.c");
    (void)snprintf(f.findings[1].summary, sizeof(f.findings[1].summary),
                   "add negative test for expired attestation");
    return f;
}

static int zrq_case_findings_wire_and_cas(void)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: findings wire, CAS roundtrip, bad paths refused") {
        struct vcs_zcode_review_findings_v1 f = zrq_make_blocking_findings();
        uint8_t wire[VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX];
        size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_review_findings_serialize(&f, wire, sizeof(wire),
                                                      &wire_len),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        struct vcs_zcode_review_findings_v1 parsed;
        ASSERT_EQ(vcs_zcode_review_findings_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(parsed.verified_checks, f.verified_checks);
        ASSERT_EQ(parsed.finding_count, 2u);
        ASSERT_EQ(parsed.findings[0].line, 42u);
        ASSERT_STR_EQ(parsed.findings[0].file_path, f.findings[0].file_path);
        ASSERT_STR_EQ(parsed.findings[1].summary, f.findings[1].summary);

        /* Trailing byte & corrupt magic refuse. */
        wire[wire_len] = 0;
        ASSERT_EQ(vcs_zcode_review_findings_parse(wire, wire_len + 1u, &parsed),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE);
        wire[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_review_findings_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE);

        /* Bad paths, control chars, and blocking+FAILURE_NONE refuse. */
        struct vcs_zcode_review_findings_v1 bad = f;
        (void)snprintf(bad.findings[0].file_path,
                       sizeof(bad.findings[0].file_path), "../escape.c");
        ASSERT_EQ(vcs_zcode_review_findings_validate(&bad),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS);
        bad = f;
        (void)snprintf(bad.findings[0].file_path,
                       sizeof(bad.findings[0].file_path), "/abs/path.c");
        ASSERT_EQ(vcs_zcode_review_findings_validate(&bad),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS);
        bad = f;
        bad.findings[0].failure_class = VCS_ZCODE_FAILURE_NONE;
        ASSERT_EQ(vcs_zcode_review_findings_validate(&bad),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS);
        bad = f;
        (void)snprintf(bad.findings[0].summary, sizeof(bad.findings[0].summary),
                       "bad\nnewline");
        ASSERT_EQ(vcs_zcode_review_findings_validate(&bad),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS);

        /* CAS store persistence + mismatch check. */
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "zcode_review_quorum", "cas");
        struct vcs_package_store *store = vcs_package_store_open(
            dir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
        ASSERT(store != NULL);
        uint8_t blob_root[32], froot[32], wrong_root[32];
        ASSERT_EQ(vcs_zcode_review_findings_put(store, &f, blob_root, froot),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT(memcmp(blob_root, froot, 32u) != 0);
        struct vcs_zcode_review_findings_v1 loaded;
        ASSERT_EQ(vcs_zcode_review_findings_get(store, blob_root, froot,
                                                &loaded),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(loaded.finding_count, 2u);
        memcpy(wrong_root, froot, 32u);
        wrong_root[0] ^= 0xffu;
        ASSERT_EQ(vcs_zcode_review_findings_get(store, blob_root, wrong_root,
                                                &loaded),
                  VCS_ZCODE_REVIEW_QUORUM_FINDINGS_MISMATCH);
        vcs_package_store_close(store);
        test_rm_rf_recursive(dir);
    } TEST_END
    return failures;
}

static int zrq_case_envelope_security(void)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: self-review, forged sig, stale, verdict conflict refused") {
        struct zrq_keys k;
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 cand;
        const int64_t now = 1796200000;
        ASSERT(zrq_fixture_init(&k, &policy, &task, &cand, now));

        struct vcs_zcode_review_findings_v1 clean = zrq_make_clean_findings(
            VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED, "diff clean");
        struct vcs_zcode_review_envelope_v1 env;

        /* Self-review is cryptographically refused even with valid signature. */
        ASSERT(zrq_sign_envelope(&task, &cand, k.author_sec, k.author_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 10,
                                 &clean, &env));
        ASSERT_EQ(vcs_zcode_review_envelope_verify(&task, &policy, &cand, &env,
                                                   now, NULL, NULL),
                  VCS_ZCODE_REVIEW_QUORUM_SELF_REVIEW);

        /* Valid non-author review passes. */
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 10,
                                 &clean, &env));
        uint8_t rroot[32];
        uint32_t blocking = 99;
        ASSERT_EQ(vcs_zcode_review_envelope_verify(&task, &policy, &cand, &env,
                                                   now, rroot, &blocking),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(blocking, 0u);

        /* Tampered Ed25519 signature refuses. */
        struct vcs_zcode_review_envelope_v1 bad = env;
        bad.receipt.signature[0] ^= 0x80u;
        ASSERT_EQ(vcs_zcode_review_envelope_verify(&task, &policy, &cand, &bad,
                                                   now, NULL, NULL),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT);

        /* Stale review beyond maximum_proof_age_seconds refuses. */
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 2, now - 4000,
                                 &clean, &bad));
        ASSERT_EQ(vcs_zcode_review_envelope_verify(&task, &policy, &cand, &bad,
                                                   now, NULL, NULL),
                  VCS_ZCODE_REVIEW_QUORUM_STALE);

        /* Tampered findings after signing refuses. */
        bad = env;
        bad.findings.verified_checks |= VCS_ZCODE_REVIEW_CHECK_TESTS_PASSED;
        ASSERT_EQ(vcs_zcode_review_envelope_verify(&task, &policy, &cand, &bad,
                                                   now, NULL, NULL),
                  VCS_ZCODE_REVIEW_QUORUM_FINDINGS_MISMATCH);

        /* Verdict/findings conflict: APPROVE with blocking or REJECT without. */
        struct vcs_zcode_review_findings_v1 blk = zrq_make_blocking_findings();
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 3, now - 5,
                                 &blk, &bad));
        ASSERT_EQ(vcs_zcode_review_envelope_verify(&task, &policy, &cand, &bad,
                                                   now, NULL, NULL),
                  VCS_ZCODE_REVIEW_QUORUM_VERDICT_CONFLICT);
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_REQUEST_CHANGES, 4, now - 5,
                                 &clean, &bad));
        ASSERT_EQ(vcs_zcode_review_envelope_verify(&task, &policy, &cand, &bad,
                                                   now, NULL, NULL),
                  VCS_ZCODE_REVIEW_QUORUM_VERDICT_CONFLICT);
    } TEST_END
    return failures;
}

static int zrq_case_commutative_quorum(void)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: multi-machine check union is commutative [A,B]==[B,A]") {
        struct zrq_keys k;
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 cand;
        const int64_t now = 1796200000;
        ASSERT(zrq_fixture_init(&k, &policy, &task, &cand, now));

        /* Reviewer A (Linux R2): diff + tests + lint. */
        struct vcs_zcode_review_findings_v1 fa = zrq_make_clean_findings(
            VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED |
            VCS_ZCODE_REVIEW_CHECK_TESTS_PASSED |
            VCS_ZCODE_REVIEW_CHECK_LINT_PASSED, "linux r2 pass");
        /* Reviewer B (Darwin Mac): cross-arch + crypto parity. */
        struct vcs_zcode_review_findings_v1 fb = zrq_make_clean_findings(
            VCS_ZCODE_REVIEW_CHECK_CROSS_ARCH |
            VCS_ZCODE_REVIEW_CHECK_CRYPTO_PARITY, "darwin arm64 pass");
        struct vcs_zcode_review_envelope_v1 env_a, env_b, env_c;
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 20,
                                 &fa, &env_a));
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_b_sec, k.rev_b_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 15,
                                 &fb, &env_b));

        uint8_t allowed[2][32];
        memcpy(allowed[0], k.rev_a_pub, 32u);
        memcpy(allowed[1], k.rev_b_pub, 32u);
        struct vcs_zcode_review_quorum_policy_v1 qpol = {
            .required_checks_mask = VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED |
                                    VCS_ZCODE_REVIEW_CHECK_TESTS_PASSED |
                                    VCS_ZCODE_REVIEW_CHECK_LINT_PASSED |
                                    VCS_ZCODE_REVIEW_CHECK_CROSS_ARCH |
                                    VCS_ZCODE_REVIEW_CHECK_CRYPTO_PARITY,
            .min_approvals = 2,
            .require_allowlist = true,
            .allowed_reviewers = allowed,
            .allowed_reviewer_count = 2,
        };

        /* One reviewer alone is insufficient and reports exact missing checks. */
        struct vcs_zcode_review_quorum_verdict_v1 v1;
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   &env_a, 1, now, &v1),
                  VCS_ZCODE_REVIEW_QUORUM_INSUFFICIENT_REVIEWERS);
        ASSERT_EQ(v1.distinct_approvers, 1u);
        ASSERT_EQ(v1.missing_checks_mask,
                  VCS_ZCODE_REVIEW_CHECK_CROSS_ARCH |
                  VCS_ZCODE_REVIEW_CHECK_CRYPTO_PARITY);

        /* Submitting one signed review twice in either order counts ONCE. */
        struct vcs_zcode_review_envelope_v1 aa[2] = { env_a, env_a };
        struct vcs_zcode_review_quorum_verdict_v1 v_aa;
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   aa, 2, now, &v_aa),
                  VCS_ZCODE_REVIEW_QUORUM_INSUFFICIENT_REVIEWERS);
        ASSERT_EQ(v_aa.distinct_approvers, 1u);

        /* [A, B], [B, A], [A, B, A], and [B, A, B] give identical root. */
        struct vcs_zcode_review_envelope_v1 ab[2] = { env_a, env_b };
        struct vcs_zcode_review_envelope_v1 ba[2] = { env_b, env_a };
        struct vcs_zcode_review_envelope_v1 aba[3] = { env_a, env_b, env_a };
        struct vcs_zcode_review_envelope_v1 bab[3] = { env_b, env_a, env_b };
        struct vcs_zcode_review_quorum_verdict_v1 v_ab, v_ba, v_aba, v_bab;
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   ab, 2, now, &v_ab),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   ba, 2, now, &v_ba),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   aba, 3, now, &v_aba),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   bab, 3, now, &v_bab),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(v_ab.distinct_approvers, 2u);
        ASSERT_EQ(v_aba.distinct_approvers, 2u);
        ASSERT_EQ(v_bab.distinct_approvers, 2u);
        ASSERT_EQ(v_ab.missing_checks_mask, 0u);
        ASSERT(memcmp(v_ab.quorum_root, v_ba.quorum_root, 32u) == 0);
        ASSERT(memcmp(v_ab.quorum_root, v_aba.quorum_root, 32u) == 0);
        ASSERT(memcmp(v_ab.quorum_root, v_bab.quorum_root, 32u) == 0);

        /* Missing a required check fails even with enough reviewers. */
        qpol.required_checks_mask |= VCS_ZCODE_REVIEW_CHECK_CAP_CLOSURE;
        struct vcs_zcode_review_quorum_verdict_v1 v_miss;
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   ab, 2, now, &v_miss),
                  VCS_ZCODE_REVIEW_QUORUM_MISSING_CHECKS);
        ASSERT_EQ(v_miss.missing_checks_mask,
                  VCS_ZCODE_REVIEW_CHECK_CAP_CLOSURE);

        /* Unauthorized reviewer is refused under allowlist. */
        qpol.required_checks_mask &= ~VCS_ZCODE_REVIEW_CHECK_CAP_CLOSURE;
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_c_sec, k.rev_c_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 10,
                                 &fa, &env_c));
        struct vcs_zcode_review_envelope_v1 ac[2] = { env_a, env_c };
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   ac, 2, now, &v_miss),
                  VCS_ZCODE_REVIEW_QUORUM_UNAUTHORIZED);
    } TEST_END
    return failures;
}

static int zrq_case_blocking_and_equivocation(void)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: blocking findings and reviewer equivocation fail closed") {
        struct zrq_keys k;
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 cand;
        const int64_t now = 1796200000;
        ASSERT(zrq_fixture_init(&k, &policy, &task, &cand, now));

        struct vcs_zcode_review_findings_v1 fa = zrq_make_clean_findings(
            VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED, "ok");
        struct vcs_zcode_review_findings_v1 fblk = zrq_make_blocking_findings();
        struct vcs_zcode_review_envelope_v1 env_a_ok, env_b_blk, env_a_blk;
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 20,
                                 &fa, &env_a_ok));
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_b_sec, k.rev_b_pub,
                                 VCS_ZCODE_REVIEW_REQUEST_CHANGES, 1, now - 10,
                                 &fblk, &env_b_blk));
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_REJECT, 2, now - 5,
                                 &fblk, &env_a_blk));

        struct vcs_zcode_review_quorum_policy_v1 qpol = {
            .required_checks_mask = VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED,
            .min_approvals = 0,
            .require_allowlist = false,
        };

        /* Blocking reviewer vetoes even when another reviewer approved. */
        struct vcs_zcode_review_envelope_v1 mixed[2] = { env_a_ok, env_b_blk };
        struct vcs_zcode_review_quorum_verdict_v1 v_blk;
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   mixed, 2, now, &v_blk),
                  VCS_ZCODE_REVIEW_QUORUM_BLOCKED);
        ASSERT_EQ(v_blk.distinct_approvers, 1u);
        ASSERT_EQ(v_blk.distinct_blockers, 1u);
        ASSERT_EQ(v_blk.blocking_findings_total, 2u);
        uint8_t zero32[32] = {0};
        ASSERT(memcmp(v_blk.quorum_root, zero32, 32u) == 0);

        /* Same reviewer signing conflicting reviews triggers EQUIVOCATION. */
        struct vcs_zcode_review_envelope_v1 equiv[2] = { env_a_ok, env_a_blk };
        struct vcs_zcode_review_quorum_verdict_v1 v_eq;
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(&task, &policy, &cand, &qpol,
                                                   equiv, 2, now, &v_eq),
                  VCS_ZCODE_REVIEW_QUORUM_EQUIVOCATION);
        ASSERT(memcmp(v_eq.equivocator_pubkey, k.rev_a_pub, 32u) == 0);
        ASSERT(memcmp(v_eq.quorum_root, zero32, 32u) == 0);
    } TEST_END
    return failures;
}

static int zrq_case_same_tree_different_base_or_policy(void)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: same tree under different base or policy does not advance candidate") {
        struct zrq_keys k;
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 cand;
        const int64_t now = 1796200000;
        ASSERT(zrq_fixture_init(&k, &policy, &task, &cand, now));

        struct vcs_zcode_review_findings_v1 fa = zrq_make_clean_findings(
            VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED, "same tree check");
        struct vcs_zcode_review_quorum_policy_v1 qpol = {
            .required_checks_mask = VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED,
            .min_approvals = 0,
            .require_allowlist = false,
        };

        /* Same candidate_source_root, different base_source_root. */
        struct vcs_zcode_task_v1 other_base_task = task;
        other_base_task.source_root[0] ^= 0x55u;
        uint8_t other_base_task_root[32];
        ASSERT_EQ(vcs_zcode_task_root(&other_base_task, other_base_task_root),
                  VCS_ZCODE_DEV_OK);
        struct vcs_zcode_candidate_v1 other_base_cand = cand;
        memcpy(other_base_cand.task_root, other_base_task_root, 32u);
        memcpy(other_base_cand.base_source_root, other_base_task.source_root,
               32u);
        ASSERT(memcmp(other_base_cand.candidate_source_root,
                      cand.candidate_source_root, 32u) == 0);
        struct vcs_zcode_review_envelope_v1 env_other_base;
        ASSERT(zrq_sign_envelope(&other_base_task, &other_base_cand,
                                 k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 10,
                                 &fa, &env_other_base));
        struct vcs_zcode_review_quorum_verdict_v1 verdict;
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(
                      &task, &policy, &cand, &qpol, &env_other_base, 1, now,
                      &verdict),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT);
        ASSERT_EQ(verdict.distinct_approvers, 0u);

        /* Same candidate_source_root and base, different proof_policy_root. */
        struct vcs_zcode_proof_policy_v1 other_pol = policy;
        other_pol.maximum_proof_age_seconds = 1800;
        uint8_t other_pol_root[32];
        ASSERT_EQ(vcs_zcode_proof_policy_root(&other_pol, other_pol_root),
                  VCS_ZCODE_DEV_OK);
        struct vcs_zcode_task_v1 other_pol_task = task;
        memcpy(other_pol_task.proof_policy_root, other_pol_root, 32u);
        uint8_t other_pol_task_root[32];
        ASSERT_EQ(vcs_zcode_task_root(&other_pol_task, other_pol_task_root),
                  VCS_ZCODE_DEV_OK);
        struct vcs_zcode_candidate_v1 other_pol_cand = cand;
        memcpy(other_pol_cand.task_root, other_pol_task_root, 32u);
        struct vcs_zcode_review_envelope_v1 env_other_pol;
        ASSERT(zrq_sign_envelope(&other_pol_task, &other_pol_cand,
                                 k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 10,
                                 &fa, &env_other_pol));
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(
                      &task, &policy, &cand, &qpol, &env_other_pol, 1, now,
                      &verdict),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT);
        ASSERT_EQ(verdict.distinct_approvers, 0u);
    } TEST_END
    return failures;
}

static int zrq_case_hardening_policy_nul_and_clear(void)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: policy floor, embedded NUL refusal, output clear") {
        struct zrq_keys k;
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 cand;
        const int64_t now = 1796200000;
        ASSERT(zrq_fixture_init(&k, &policy, &task, &cand, now));

        /* 1. Policy downgrade refused: proof_policy requires 2 reviews, so
         * min_approvals=1 MUST fail with BAD_POLICY, never downgrade. */
        policy.minimum_reviews = 2;
        uint8_t pol2_root[32];
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy, pol2_root),
                  VCS_ZCODE_DEV_OK);
        memcpy(task.proof_policy_root, pol2_root, 32u);
        uint8_t task2_root[32];
        ASSERT_EQ(vcs_zcode_task_root(&task, task2_root), VCS_ZCODE_DEV_OK);
        memcpy(cand.task_root, task2_root, 32u);

        struct vcs_zcode_review_findings_v1 fa = zrq_make_clean_findings(
            VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED, "clean");
        struct vcs_zcode_review_envelope_v1 env_a;
        ASSERT(zrq_sign_envelope(&task, &cand, k.rev_a_sec, k.rev_a_pub,
                                 VCS_ZCODE_REVIEW_APPROVE, 1, now - 5,
                                 &fa, &env_a));
        struct vcs_zcode_review_quorum_policy_v1 qpol = {
            .required_checks_mask = VCS_ZCODE_REVIEW_CHECK_DIFF_INSPECTED,
            .min_approvals = 1,
        };
        struct vcs_zcode_review_quorum_verdict_v1 verdict;
        memset(&verdict, 0xCC, sizeof(verdict));
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(
                      &task, &policy, &cand, &qpol, &env_a, 1, now, &verdict),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY);
        ASSERT_EQ(verdict.distinct_approvers, 0u);

        /* 2. Success-then-failure reuse clears verdict_out, root, blocking, out_len. */
        uint8_t root_out[32], zero32[32] = {0};
        uint32_t blocking = 7u;
        memset(root_out, 0xAA, sizeof(root_out));
        ASSERT_EQ(vcs_zcode_review_envelope_verify(
                      NULL, &policy, &cand, &env_a, now, root_out, &blocking),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT);
        ASSERT(memcmp(root_out, zero32, 32u) == 0);
        ASSERT_EQ(blocking, 0u);

        memset(&verdict, 0xDD, sizeof(verdict));
        ASSERT_EQ(vcs_zcode_review_quorum_evaluate(
                      &task, &policy, &cand, &qpol, NULL, 1, now, &verdict),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT);
        ASSERT(memcmp(verdict.quorum_root, zero32, 32u) == 0);

        /* 3. Embedded NUL inside findings path or summary is refused; valid
         * wire round-trips byte-for-byte. */
        struct vcs_zcode_review_findings_v1 blk = zrq_make_blocking_findings();
        uint8_t wire[VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX];
        uint8_t wire2[VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX];
        size_t wlen = 99u, wlen2 = 0u;
        ASSERT_EQ(vcs_zcode_review_findings_serialize(&blk, wire, 4u, &wlen),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE);
        ASSERT_EQ(wlen, 0u);
        ASSERT_EQ(vcs_zcode_review_findings_serialize(&blk, wire, sizeof(wire),
                                                      &wlen),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        struct vcs_zcode_review_findings_v1 parsed;
        ASSERT_EQ(vcs_zcode_review_findings_parse(wire, wlen, &parsed),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(vcs_zcode_review_findings_serialize(&parsed, wire2,
                                                      sizeof(wire2), &wlen2),
                  VCS_ZCODE_REVIEW_QUORUM_OK);
        ASSERT_EQ(wlen, wlen2);
        ASSERT(memcmp(wire, wire2, wlen) == 0);

        /* Inject NUL inside path (offset 16 + 46 + 1) -> BAD_WIRE. */
        uint8_t bad[VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX];
        memcpy(bad, wire, wlen);
        bad[16u + 46u + 1u] = '\0';
        ASSERT_EQ(vcs_zcode_review_findings_parse(bad, wlen, &parsed),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE);
        /* Inject NUL inside summary (last byte of wire) -> BAD_WIRE. */
        memcpy(bad, wire, wlen);
        bad[wlen - 1u] = '\0';
        ASSERT_EQ(vcs_zcode_review_findings_parse(bad, wlen, &parsed),
                  VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE);
    } TEST_END
    return failures;
}

/* Real SHAKE-192s fixture: deterministic bytes are exclusively test entropy. */
struct zrq_pq_fixture {
    uint8_t sk[3][96], pk[3][48];
    struct zcode_review_pq_attestation att;
    uint8_t wire[4][ZCODE_REVIEW_PQ_WIRE_BYTES + 1u];
};

static bool zrq_pq_random(void *context, uint8_t *out, size_t len)
{
    uint8_t *counter = context;
    for (size_t i = 0; i < len; ++i)
        out[i] = ++*counter;
    return true;
}

static bool zrq_pq_init(struct zrq_pq_fixture *f)
{
    memset(f, 0, sizeof(*f));
    for (size_t i = 0; i < 3u; ++i) {
        uint8_t counter = (uint8_t)(i * 79u);
        if (zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, zrq_pq_random, &counter,
                f->pk[i], 48u, f->sk[i], 96u) != ZCL_SLHDSA_OK)
            return false;
    }
    zrq_fill32(f->att.candidate_root, 0x93);
    memcpy(f->att.author_pk, f->pk[0], 48u);
    memcpy(f->att.reviewer_pk, f->pk[1], 48u);
    f->att.verdict = ZCODE_REVIEW_PQ_APPROVE;
    f->att.reviewed_at_unix = 100u;
    f->att.expires_at_unix = 200u;
    size_t len = 0;
    if (!zcode_review_pq_sign(&f->att, f->sk[1], f->wire[0],
                             ZCODE_REVIEW_PQ_WIRE_BYTES, &len))
        return false;
    struct zcode_review_pq_attestation b = f->att;
    memcpy(b.reviewer_pk, f->pk[2], 48u);
    if (!zcode_review_pq_sign(&b, f->sk[2], f->wire[1],
                             ZCODE_REVIEW_PQ_WIRE_BYTES, &len))
        return false;
    b = f->att;
    b.verdict = ZCODE_REVIEW_PQ_REJECT;
    return zcode_review_pq_sign(&b, f->sk[1], f->wire[2],
                               ZCODE_REVIEW_PQ_WIRE_BYTES, &len);
}

/* Re-sign arbitrary payload bytes to distinguish semantic checks from crypto. */
static bool zrq_pq_raw_sign(uint8_t *wire, const uint8_t sk[96],
                             const char *domain)
{
    size_t len = 0;
    return zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S, domain,
        wire, ZCODE_REVIEW_PQ_PAYLOAD_BYTES, sk, 96u,
        wire + ZCODE_REVIEW_PQ_PAYLOAD_BYTES,
        ZCODE_REVIEW_PQ_SIGNATURE_BYTES, &len);
}

static int zrq_pq_roundtrip(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: PQ roundtrip, inclusive freshness and pins") {
        struct zcode_review_pq_attestation out;
        ASSERT(zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            100u, f->att.candidate_root, f->pk[1], &out));
        ASSERT_EQ(out.reviewed_at_unix, 100u);
        ASSERT_EQ(out.expires_at_unix, 200u);
        ASSERT(memcmp(out.reviewer_pk, f->pk[1], 48u) == 0);
        ASSERT(zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            200u, NULL, NULL, &out));
        struct zcode_review_pq_attestation saved = out;
        ASSERT(!zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            99u, NULL, NULL, &out));
        ASSERT(!zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            201u, NULL, NULL, &out));
        ASSERT(!zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, f->pk[0], NULL, &out));
        ASSERT(!zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, NULL, f->pk[2], &out));
        ASSERT(memcmp(&out, &saved, sizeof(out)) == 0);
    } TEST_END
    return failures;
}

static int zrq_pq_corruption(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: PQ corruption and domain separation") {
        uint8_t *bad = f->wire[3];
        memcpy(bad, f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES);
        ASSERT(!zcode_review_pq_verify(bad, ZCODE_REVIEW_PQ_WIRE_BYTES - 1u,
            150u, NULL, NULL, NULL));
        ASSERT(!zcode_review_pq_verify(bad, ZCODE_REVIEW_PQ_WIRE_BYTES + 1u,
            150u, NULL, NULL, NULL));
        bad[0] ^= 1u;
        ASSERT(!zcode_review_pq_verify(bad, ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, NULL, NULL, NULL));
        bad[0] ^= 1u;
        bad[ZCODE_REVIEW_PQ_WIRE_BYTES - 1u] ^= 1u;
        ASSERT(!zcode_review_pq_verify(bad, ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, NULL, NULL, NULL));
        ASSERT(zrq_pq_raw_sign(bad, f->sk[1], "z23.other.pq.v1"));
        ASSERT(!zcode_review_pq_verify(bad, ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, NULL, NULL, NULL));
    } TEST_END
    return failures;
}

static int zrq_pq_semantics(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: authenticated malformed PQ payloads refuse") {
        /* Each mutation is cryptographically signed, including self-review. */
        const size_t starts[] = {0u, 32u, 80u, 128u, 129u, 137u, 80u, 137u};
        const size_t widths[] = {32u, 48u, 48u, 1u, 8u, 8u, 48u, 8u};
        for (size_t i = 0; i < 8u; ++i) {
            uint8_t *bad = f->wire[3];
            memcpy(bad, f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES);
            memset(bad + starts[i], 0, widths[i]);
            if (i == 3u) bad[128] = 3u;
            if (i == 4u) bad[129] = 151u;
            if (i == 6u) memcpy(bad + 80u, f->pk[0], 48u);
            if (i == 7u) bad[137] = 99u;
            const uint8_t *sk = i == 6u ? f->sk[0] : f->sk[1];
            ASSERT(zrq_pq_raw_sign(bad, sk, ZCODE_REVIEW_PQ_DOMAIN));
            ASSERT(!zcode_review_pq_verify(bad, ZCODE_REVIEW_PQ_WIRE_BYTES,
                150u, NULL, NULL, NULL));
            struct zcode_review_pq_wire item = {bad, ZCODE_REVIEW_PQ_WIRE_BYTES};
            struct zcode_review_pq_verdict verdict;
            ASSERT(zcode_review_pq_evaluate(&item, 1u, f->att.candidate_root,
                f->pk[0], 1u, 150u, &verdict));
            ASSERT(!verdict.passed);
            ASSERT_EQ(verdict.invalid, 1u);
        }
    } TEST_END
    return failures;
}

static int zrq_pq_sign_refusals(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: PQ signing failures preserve outputs and aliases") {
        size_t len = 77u;
        uint8_t *out = f->wire[3];
        memset(out, 0xa5, ZCODE_REVIEW_PQ_WIRE_BYTES);
        struct zcode_review_pq_attestation bad = f->att;
        memcpy(bad.reviewer_pk, bad.author_pk, 48u);
        ASSERT(!zcode_review_pq_sign(&bad, f->sk[0], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, &len));
        ASSERT(!zcode_review_pq_sign(&f->att, f->sk[2], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, &len));
        ASSERT(!zcode_review_pq_sign(&f->att, f->sk[1], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES - 1u, &len));
        ASSERT_EQ(len, 77u);
        for (size_t i = 0; i < ZCODE_REVIEW_PQ_WIRE_BYTES; ++i)
            ASSERT_EQ(out[i], 0xa5u);
        memcpy(out, &f->att, sizeof(f->att));
        ASSERT(!zcode_review_pq_sign((const struct zcode_review_pq_attestation *)out,
            f->sk[1], out, ZCODE_REVIEW_PQ_WIRE_BYTES, &len));
        ASSERT(memcmp(out, &f->att, sizeof(f->att)) == 0);
        ASSERT(!zcode_review_pq_sign(&f->att, f->sk[1], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, (size_t *)out));
        ASSERT_EQ(len, 77u);
    } TEST_END
    return failures;
}

static int zrq_pq_quorum(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: PQ deduplication vetoes and order invariance") {
        struct zcode_review_pq_wire items[4] = {
            {f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES},
            {f->wire[1], ZCODE_REVIEW_PQ_WIRE_BYTES},
            {f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES},
            {f->wire[2], ZCODE_REVIEW_PQ_WIRE_BYTES}};
        struct zcode_review_pq_verdict v, reverse;
        ASSERT(zcode_review_pq_evaluate(items, 3u, f->att.candidate_root,
            f->pk[0], 2u, 150u, &v));
        ASSERT(v.passed);
        ASSERT_EQ(v.distinct_approvals, 2u);
        ASSERT(zcode_review_pq_evaluate(items, 3u, f->att.candidate_root,
            f->pk[0], 3u, 150u, &v));
        ASSERT(!v.passed);
        ASSERT(zcode_review_pq_evaluate(items + 3u, 1u, f->att.candidate_root,
            f->pk[0], 1u, 150u, &v));
        ASSERT(!v.passed);
        ASSERT_EQ(v.rejections, 1u);
        ASSERT(zcode_review_pq_evaluate(items, 4u, f->att.candidate_root,
            f->pk[0], 1u, 150u, &v));
        ASSERT(!v.passed);
        ASSERT_EQ(v.equivocations, 1u);
        struct zcode_review_pq_wire reversed[4];
        for (size_t i = 0; i < 4u; ++i) reversed[i] = items[3u - i];
        ASSERT(zcode_review_pq_evaluate(reversed, 4u, f->att.candidate_root,
            f->pk[0], 1u, 150u, &reverse));
        ASSERT_EQ(v.distinct_approvals, reverse.distinct_approvals);
        ASSERT_EQ(v.rejections, reverse.rejections);
        ASSERT_EQ(v.equivocations, reverse.equivocations);
        ASSERT_EQ(v.invalid, reverse.invalid);
        ASSERT_EQ(v.passed, reverse.passed);
        ASSERT(zcode_review_pq_evaluate(items, 1u, f->pk[0], f->pk[0],
            1u, 150u, &v));
        ASSERT(!v.passed);
        ASSERT_EQ(v.invalid, 1u);
        ASSERT(zcode_review_pq_evaluate(items, 1u, f->att.candidate_root,
            f->pk[2], 1u, 150u, &v));
        ASSERT(!v.passed);
        ASSERT_EQ(v.invalid, 1u);
    } TEST_END
    return failures;
}

static int zrq_pq_aliases(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: PQ null and additional alias refusals") {
        uint8_t *out = f->wire[3];
        size_t len = 91u;
        ASSERT(!zcode_review_pq_sign(NULL, f->sk[1], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, &len));
        ASSERT(!zcode_review_pq_sign(&f->att, NULL, out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, &len));
        ASSERT(!zcode_review_pq_sign(&f->att, f->sk[1], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, NULL));
        memcpy(out, f->sk[1], 96u);
        ASSERT(!zcode_review_pq_sign(&f->att, out, out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, &len));
        ASSERT(memcmp(out, f->sk[1], 96u) == 0);
        ASSERT(!zcode_review_pq_sign(&f->att, f->sk[1], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, (size_t *)&f->att));
        ASSERT(!zcode_review_pq_sign(&f->att, f->sk[1], out,
            ZCODE_REVIEW_PQ_WIRE_BYTES, (size_t *)f->sk[1]));
        ASSERT_EQ(len, 91u);
        ASSERT(!zcode_review_pq_verify(NULL, ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, NULL, NULL, NULL));
    } TEST_END
    return failures;
}

static int zrq_pq_timestamp_dedup(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: PQ same reviewer different timestamp deduplicates") {
        struct zcode_review_pq_attestation att = f->att;
        att.reviewed_at_unix = 101u;
        size_t len = 0;
        ASSERT(zcode_review_pq_sign(&att, f->sk[1], f->wire[3],
            ZCODE_REVIEW_PQ_WIRE_BYTES, &len));
        ASSERT_EQ(len, ZCODE_REVIEW_PQ_WIRE_BYTES);
        struct zcode_review_pq_wire wires[2] = {
            {f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES},
            {f->wire[3], ZCODE_REVIEW_PQ_WIRE_BYTES}};
        struct zcode_review_pq_verdict v;
        ASSERT(zcode_review_pq_evaluate(wires, 2u, f->att.candidate_root,
            f->pk[0], 1u, 150u, &v));
        ASSERT(v.passed);
        ASSERT_EQ(v.distinct_approvals, 1u);
        ASSERT_EQ(v.equivocations, 0u);
        struct zcode_review_pq_verdict saved = v;
        ASSERT(!zcode_review_pq_evaluate(wires, 2u, f->att.candidate_root,
            f->pk[0], 0u, 150u, &v));
        ASSERT(memcmp(&v, &saved, sizeof(v)) == 0);
    } TEST_END
    return failures;
}

static int zrq_pq_invalid_first(struct zrq_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("zcode_review_quorum: PQ malformed duplicates cannot suppress valid votes") {
        memcpy(f->wire[3], f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES);
        f->wire[3][ZCODE_REVIEW_PQ_WIRE_BYTES - 1u] ^= 1u;
        struct zcode_review_pq_wire wires[3] = {
            {f->wire[3], ZCODE_REVIEW_PQ_WIRE_BYTES},
            {f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES},
            {f->wire[1], ZCODE_REVIEW_PQ_WIRE_BYTES}};
        struct zcode_review_pq_verdict v;
        ASSERT(zcode_review_pq_evaluate(wires, 3u, f->att.candidate_root,
            f->pk[0], 2u, 150u, &v));
        ASSERT(v.passed);
        ASSERT_EQ(v.invalid, 1u);
        ASSERT_EQ(v.distinct_approvals, 2u);
        wires[1].wire = f->wire[2];
        ASSERT(zcode_review_pq_evaluate(wires, 3u, f->att.candidate_root,
            f->pk[0], 1u, 150u, &v));
        ASSERT(!v.passed);
        ASSERT_EQ(v.rejections, 1u);
        ASSERT_EQ(v.invalid, 1u);
        ASSERT(!zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, NULL, NULL, (struct zcode_review_pq_attestation *)f->wire[0]));
        struct zcode_review_pq_attestation out = f->att;
        ASSERT(!zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, out.candidate_root, NULL, &out));
        ASSERT(!zcode_review_pq_verify(f->wire[0], ZCODE_REVIEW_PQ_WIRE_BYTES,
            150u, NULL, out.reviewer_pk, &out));
        ASSERT(memcmp(&out, &f->att, sizeof(out)) == 0);
    } TEST_END
    return failures;
}

static int zrq_pq_cases(void)
{
    int failures = 0;
    struct zrq_pq_fixture fixture;
    TEST_CASE("zcode_review_quorum: real PQ fixture") {
        ASSERT(zrq_pq_init(&fixture));
        failures += zrq_pq_roundtrip(&fixture);
        failures += zrq_pq_corruption(&fixture);
        failures += zrq_pq_semantics(&fixture);
        failures += zrq_pq_sign_refusals(&fixture);
        failures += zrq_pq_quorum(&fixture);
        failures += zrq_pq_aliases(&fixture);
        failures += zrq_pq_timestamp_dedup(&fixture);
        failures += zrq_pq_invalid_first(&fixture);
    } TEST_END
    /* TEST_END's failure label is above this unconditional cleanup. */
    memory_cleanse(fixture.sk, sizeof(fixture.sk));
    memory_cleanse(fixture.wire, sizeof(fixture.wire));
    return failures;
}

int test_zcode_review_quorum_cases(void)
{
    int failures = 0;
    failures += zrq_case_findings_wire_and_cas();
    failures += zrq_pq_cases();
    failures += zrq_case_envelope_security();
    failures += zrq_case_commutative_quorum();
    failures += zrq_case_blocking_and_equivocation();
    failures += zrq_case_same_tree_different_base_or_policy();
    failures += zrq_case_hardening_policy_nul_and_clear();
    return failures;
}
