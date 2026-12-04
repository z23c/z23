/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove canonical ZCODE scientific object and action identities. */

#include "test/test_core.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/build_action.h"
#include "vcs/signed_evidence.h"
#include "vcs/zcode_science.h"

#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void zs_root(uint8_t out[32], uint8_t value)
{
    memset(out, value, 32);
}

static void zs_study(struct vcs_zcode_study_spec_v1 *study)
{
    memset(study, 0, sizeof(*study));
    study->schema_version = VCS_ZCODE_SCIENCE_VERSION;
    zs_root(study->hypothesis_root, 1);
    zs_root(study->null_hypothesis_root, 2);
    zs_root(study->source_root, 3);
    zs_root(study->dependency_lock_root, 4);
    zs_root(study->toolchain_capsule_root, 5);
    zs_root(study->protocol_root, 6);
    zs_root(study->workloads_root, 7);
    zs_root(study->metrics_root, 8);
    zs_root(study->estimator_tolerance_root, 9);
    zs_root(study->environment_policy_root, 10);
    zs_root(study->citations_root, 11);
    zs_root(study->preregistration_policy_root, 12);
    study->required_reproductions = 2;
    study->required_reviews = 3;
    study->sequence = 17;
    study->created_unix = 1000;
    study->expires_unix = 5000;
}

static void zs_task_candidate(
    const struct vcs_zcode_study_spec_v1 *study,
    struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_candidate_v1 *candidate,
    uint8_t task_root[32], uint8_t candidate_root[32])
{
    uint8_t study_root[32];
    (void)vcs_zcode_study_spec_root(study, study_root);
    memset(task, 0, sizeof(*task));
    task->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(task->source_root, study->source_root, 32);
    memcpy(task->dependency_lock_root, study->dependency_lock_root, 32);
    memcpy(task->toolchain_capsule_root, study->toolchain_capsule_root, 32);
    zs_root(task->write_scope_root, 20);
    zs_root(task->acceptance_tests_root, 21);
    zs_root(task->proof_policy_root, 22);
    zs_root(task->model_policy_root, 23);
    memcpy(task->goal_root, study_root, 32);
    task->capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    task->max_changed_files = 32;
    task->max_patch_bytes = 1024 * 1024;
    task->max_context_bytes = 2 * 1024 * 1024;
    task->max_cpu_seconds = 120;
    task->max_memory_bytes = UINT64_C(512) * 1024 * 1024;
    task->max_output_bytes = UINT64_C(64) * 1024 * 1024;
    task->expires_unix = study->expires_unix;
    (void)vcs_zcode_task_root(task, task_root);

    memset(candidate, 0, sizeof(*candidate));
    candidate->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(candidate->task_root, task_root, 32);
    memcpy(candidate->base_source_root, task->source_root, 32);
    zs_root(candidate->patch_root, 24);
    zs_root(candidate->candidate_source_root, 25);
    zs_root(candidate->adapter_policy_root, 26);
    zs_root(candidate->author_pubkey, 27);
    candidate->sequence = 1;
    candidate->created_unix = 1100;
    (void)vcs_zcode_candidate_root(candidate, candidate_root);
}

static void zs_action(struct vcs_build_action_v1 *action, const char *kind,
                      uint64_t sequence)
{
    const char *workdir = NULL, *output = NULL, *resource = NULL;
    memset(action, 0, sizeof(*action));
    zs_root(action->source_sha256, 60);
    zs_root(action->source_cas_sha3, 61);
    zs_root(action->input_root_sha3, 62);
    zs_root(action->toolchain_capsule_sha3, 63);
    (void)vcs_build_action_v1_fixed_flags_root_for_kind(
        kind, action->flags_sha3);
    (void)vcs_build_action_v1_fixed_environment_root_for_kind(
        kind, action->environment_sha3);
    (void)snprintf(action->target, sizeof(action->target), "%s",
                   VCS_BUILD_TARGET_V1);
    (void)snprintf(action->profile, sizeof(action->profile), "science");
    (void)vcs_build_action_v1_descriptors(
        kind, &workdir, &output, &resource);
    (void)snprintf(action->virtual_workdir,
                   sizeof(action->virtual_workdir), "%s", workdir);
    (void)snprintf(action->declared_outputs,
                   sizeof(action->declared_outputs), "%s", output);
    (void)snprintf(action->resource_policy,
                   sizeof(action->resource_policy), "%s", resource);
    action->sequence = sequence;
}

static void zs_benchmark_action(struct vcs_build_action_v1 *action)
{
    zs_action(action, VCS_BUILD_ACTION_KIND_BENCHMARK_V1, 1);
}

static void zs_result(
    const struct vcs_zcode_study_spec_v1 *study,
    const uint8_t task_root[32], const uint8_t candidate_root[32],
    struct vcs_zcode_benchmark_result_v1 *result)
{
    struct vcs_build_action_v1 action;
    memset(result, 0, sizeof(*result));
    result->schema_version = VCS_ZCODE_SCIENCE_VERSION;
    (void)vcs_zcode_study_spec_root(study, result->study_root);
    memcpy(result->task_root, task_root, 32);
    memcpy(result->candidate_root, candidate_root, 32);
    zs_benchmark_action(&action);
    (void)vcs_build_action_v1_root_for_kind(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, &action, result->action_root);
    zs_root(result->achieved_environment_root, 31);
    zs_root(result->raw_sample_root, 32);
    zs_root(result->evidence_root, 33);
    result->status = VCS_ZCODE_BENCHMARK_NULL_RESULT;
    result->challenge_block_height = 3200000;
    zs_root(result->challenge_block_hash, 34);
    result->sequence = 1;
    result->started_unix = 1200;
    result->finished_unix = 1300;
}

/* Deterministic hardware-profile fixture (fixed bytes, NOT a capture) —
 * the golden KAT below pins this exact object. */
static void zs_hardware_profile(struct vcs_zcode_hardware_profile_v1 *profile)
{
    memset(profile, 0, sizeof(*profile));
    profile->schema_version = VCS_ZCODE_HARDWARE_PROFILE_VERSION;
    memcpy(profile->cpu_vendor, "GenuineIntel", 12);
    memcpy(profile->cpu_brand, "ZClassic23 Test CPU", 19);
    profile->physical_cores = 8;
    profile->logical_cores = 16;
    profile->ram_mib = 32768;
    profile->isa_bits = VCS_ZCODE_HW_ISA_SSE4_2 | VCS_ZCODE_HW_ISA_BMI2 |
                        VCS_ZCODE_HW_ISA_FMA | VCS_ZCODE_HW_ISA_AES_NI |
                        VCS_ZCODE_HW_ISA_AVX2;
    memcpy(profile->os_sysname, "Linux", 5);
    memcpy(profile->os_machine, "x86_64", 6);
    memcpy(profile->os_release, "6.9.0-test", 10);
    profile->tsc_freq_hz = UINT64_C(3000000000);
    memcpy(profile->timer_source, "tsc", 3);
    profile->captured_unix = 1000;
}

static void zs_method(struct vcs_zcode_benchmark_method_v1 *method)
{
    memset(method, 0, sizeof(*method));
    method->schema_version = VCS_ZCODE_BENCHMARK_METHOD_VERSION;
    zs_root(method->workload_root, 0x41);
    zs_root(method->timer_root, 0x42);
    zs_root(method->estimator_root, 0x43);
    method->tolerance_ppm = 5000;
    method->warmup_samples = 10;
    method->measured_samples = 1000;
    method->sample_distribution = VCS_ZCODE_SAMPLE_DIST_TRIMMED_MEAN;
    method->trim_percent = 10;
}

/* v2 result bound to the study/task/candidate/action plus the given method
 * and hardware profile. */
static void zs_result_v2(
    const struct vcs_zcode_study_spec_v1 *study,
    const uint8_t task_root[32], const uint8_t candidate_root[32],
    const struct vcs_zcode_benchmark_method_v1 *method,
    const struct vcs_zcode_hardware_profile_v1 *profile,
    struct vcs_zcode_benchmark_result_v2 *result)
{
    struct vcs_zcode_benchmark_result_v1 v1;
    zs_result(study, task_root, candidate_root, &v1);
    memset(result, 0, sizeof(*result));
    memcpy(result, &v1,
           offsetof(struct vcs_zcode_benchmark_result_v2, method_root));
    result->schema_version = VCS_ZCODE_BENCHMARK_RESULT_V2_VERSION;
    (void)vcs_zcode_benchmark_method_root(method, result->method_root);
    (void)vcs_zcode_hardware_profile_root(
        profile, result->hardware_profile_root);
}

static int test_zs_study_codec(void)
{
    int failures = 0;
    TEST("zcode_science: preregistered study wire is exact and canonical") {
        struct vcs_zcode_study_spec_v1 study, parsed;
        zs_study(&study);
        uint8_t wire[VCS_ZCODE_STUDY_SPEC_WIRE_BYTES + 1], root[32];
        char root_hex[65];
        ASSERT_EQ(vcs_zcode_study_spec_validate_at(&study, 1500),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_study_spec_serialize(&study, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(wire, "ZCSTUD\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_study_spec_parse(
                      wire, VCS_ZCODE_STUDY_SPEC_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&study, &parsed, sizeof(study)) == 0);
        ASSERT_EQ(vcs_zcode_study_spec_root(&study, root),
                  VCS_ZCODE_SCIENCE_OK);
        zcl_hex_encode(root, 32, root_hex);
        ASSERT_STR_EQ(root_hex,
            "36c02aa95792e0fb1698a2da0e51badb6cb7b715f8774e419681a1bfb56d2098");

        ASSERT_EQ(vcs_zcode_study_spec_parse(
                      wire, VCS_ZCODE_STUDY_SPEC_WIRE_BYTES + 1, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        wire[0] ^= 1;
        ASSERT_EQ(vcs_zcode_study_spec_parse(
                      wire, VCS_ZCODE_STUDY_SPEC_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_MAGIC);
        ASSERT(parsed.schema_version == 0);
        study.null_hypothesis_root[0] = study.hypothesis_root[0];
        memset(study.null_hypothesis_root, 1, 32);
        ASSERT_EQ(vcs_zcode_study_spec_validate(&study),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_REUSED);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_result_and_reproduction(void)
{
    int failures = 0;
    TEST("zcode_science: results are observations and reproductions are local verdicts") {
        struct vcs_zcode_study_spec_v1 study;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 candidate;
        struct vcs_zcode_benchmark_result_v1 original, reproduced, parsed;
        struct vcs_zcode_reproduction_v1 reproduction, reproduction_parsed;
        struct vcs_build_action_v1 action;
        uint8_t task_root[32], candidate_root[32];
        zs_study(&study);
        zs_task_candidate(&study, &task, &candidate,
                          task_root, candidate_root);
        zs_result(&study, task_root, candidate_root, &original);
        zs_benchmark_action(&action);
        ASSERT_EQ(vcs_zcode_benchmark_result_validate_for_study(
                      &study, &task, &candidate, &action, &original, 2000),
                  VCS_ZCODE_SCIENCE_OK);
        struct vcs_zcode_benchmark_result_v1 tampered = original;
        tampered.action_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_benchmark_result_validate_for_study(
                      &study, &task, &candidate, &action, &tampered, 2000),
                  VCS_ZCODE_SCIENCE_ERR_ACTION_MISMATCH);
        uint8_t result_wire[VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES + 1];
        uint8_t original_root[32], reproduced_root[32];
        char result_hex[65];
        ASSERT_EQ(vcs_zcode_benchmark_result_serialize(&original, result_wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_benchmark_result_parse(
                      result_wire, VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES,
                      &parsed), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(parsed.status, VCS_ZCODE_BENCHMARK_NULL_RESULT);
        ASSERT_EQ(vcs_zcode_benchmark_result_root(&original, original_root),
                  VCS_ZCODE_SCIENCE_OK);
        zcl_hex_encode(original_root, 32, result_hex);
#if defined(__APPLE__)
        ASSERT_STR_EQ(result_hex,
            "c2572c73bb7d7e73e4e6017cc160534703ca900e62db675c41be2d09fa73bf3e");
#else
        ASSERT_STR_EQ(result_hex,
            "342df9de90e8f61d5ef5b69ab980e940b4dde347087fd71fb5a652e47c4f6afe");
#endif
        ASSERT_EQ(vcs_zcode_benchmark_result_parse(
                      result_wire,
                      VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES + 1, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);

        reproduced = original;
        zs_root(reproduced.achieved_environment_root, 36);
        zs_root(reproduced.raw_sample_root, 37);
        zs_root(reproduced.evidence_root, 38);
        reproduced.status = VCS_ZCODE_BENCHMARK_NEGATIVE_RESULT;
        reproduced.sequence = 2;
        reproduced.started_unix = 1400;
        reproduced.finished_unix = 1500;
        ASSERT_EQ(vcs_zcode_benchmark_result_root(&reproduced,
                                                   reproduced_root),
                  VCS_ZCODE_SCIENCE_OK);
        memset(&reproduction, 0, sizeof(reproduction));
        reproduction.schema_version = VCS_ZCODE_SCIENCE_VERSION;
        memcpy(reproduction.study_root, original.study_root, 32);
        memcpy(reproduction.original_result_root, original_root, 32);
        memcpy(reproduction.reproduced_result_root, reproduced_root, 32);
        zs_root(reproduction.comparison_policy_root, 39);
        memcpy(reproduction.original_environment_root,
               original.achieved_environment_root, 32);
        memcpy(reproduction.reproduced_environment_root,
               reproduced.achieved_environment_root, 32);
        zs_root(reproduction.reproducer_pubkey, 40);
        reproduction.verdict = VCS_ZCODE_REPRODUCTION_CONTRADICTED;
        reproduction.sequence = 1;
        reproduction.created_unix = 1600;
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &reproduced, &reproduction, 2000),
                  VCS_ZCODE_SCIENCE_OK);
        uint8_t reproduction_wire[VCS_ZCODE_REPRODUCTION_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_reproduction_serialize(
                      &reproduction, reproduction_wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_reproduction_parse(
                      reproduction_wire, sizeof(reproduction_wire),
                      &reproduction_parsed), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(reproduction_parsed.verdict,
                  VCS_ZCODE_REPRODUCTION_CONTRADICTED);
        uint8_t reproduction_root[32];
        char reproduction_hex[65];
        ASSERT_EQ(vcs_zcode_reproduction_root(
                      &reproduction, reproduction_root),
                  VCS_ZCODE_SCIENCE_OK);
        zcl_hex_encode(reproduction_root, 32, reproduction_hex);
#if defined(__APPLE__)
        ASSERT_STR_EQ(reproduction_hex,
            "b955e4fa2a992bcb78e94c5a6ed7061132398c61195380653a3e67a71f1a8905");
#else
        ASSERT_STR_EQ(reproduction_hex,
            "d19c4242ea42a290f3982b4765b4624b7680022b3a8aa629dff4e48d41dfa10f");
#endif

        reproduction_parsed.reproduced_environment_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &reproduced,
                      &reproduction_parsed, 2000),
                  VCS_ZCODE_SCIENCE_ERR_ENVIRONMENT_MISMATCH);
        struct vcs_zcode_benchmark_result_v1 off_task = reproduced;
        off_task.task_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &off_task, &reproduction, 2000),
                  VCS_ZCODE_SCIENCE_ERR_TASK_MISMATCH);
        struct vcs_zcode_benchmark_result_v1 off_candidate = reproduced;
        off_candidate.candidate_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &off_candidate, &reproduction, 2000),
                  VCS_ZCODE_SCIENCE_ERR_CANDIDATE_MISMATCH);
        struct vcs_zcode_benchmark_result_v1 off_action = reproduced;
        off_action.action_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &off_action, &reproduction, 2000),
                  VCS_ZCODE_SCIENCE_ERR_ACTION_MISMATCH);
        original.status = 0;
        ASSERT_EQ(vcs_zcode_benchmark_result_validate(&original),
                  VCS_ZCODE_SCIENCE_ERR_STATUS);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_findings(void)
{
    int failures = 0;
    TEST("zcode_science: structured findings bind the existing review without a hash cycle") {
        struct vcs_zcode_study_spec_v1 study;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 candidate;
        struct vcs_zcode_benchmark_result_v1 result;
        struct vcs_zcode_science_findings_v1 findings, parsed;
        struct vcs_zcode_review_v1 review;
        uint8_t task_root[32], candidate_root[32], result_root[32];
        zs_study(&study);
        zs_task_candidate(&study, &task, &candidate,
                          task_root, candidate_root);
        zs_result(&study, task_root, candidate_root, &result);
        (void)vcs_zcode_benchmark_result_root(&result, result_root);
        memset(&findings, 0, sizeof(findings));
        findings.schema_version = VCS_ZCODE_SCIENCE_VERSION;
        memcpy(findings.study_root, result.study_root, 32);
        memcpy(findings.task_root, task_root, 32);
        memcpy(findings.candidate_root, candidate_root, 32);
        memcpy(findings.result_root, result_root, 32);
        zs_root(findings.proof_set_root, 41);
        zs_root(findings.methods_root, 42);
        zs_root(findings.limitations_root, 43);
        zs_root(findings.conflicts_root, 44);
        findings.flags = VCS_ZCODE_FINDING_NULL;
        findings.severity = VCS_ZCODE_FINDING_MATERIAL;
        findings.sequence = 1;
        findings.created_unix = 1500;
        uint8_t findings_root[32];
        char findings_hex[65];
        ASSERT_EQ(vcs_zcode_science_findings_root(&findings, findings_root),
                  VCS_ZCODE_SCIENCE_OK);
        zcl_hex_encode(findings_root, 32, findings_hex);
#if defined(__APPLE__)
        ASSERT_STR_EQ(findings_hex,
            "84d12ba7cc95cfd623e14eb4db0f1b7820e382d3098e2f5705d1fc0090c49a51");
#else
        ASSERT_STR_EQ(findings_hex,
            "c311fd29f538c65bdd635feec84649b540d8eada42c8d7f02c1c9cc6c2118816");
#endif

        memset(&review, 0, sizeof(review));
        review.schema_version = VCS_ZCODE_DEV_VERSION;
        memcpy(review.task_root, task_root, 32);
        memcpy(review.candidate_root, candidate_root, 32);
        memcpy(review.proof_policy_root, task.proof_policy_root, 32);
        memcpy(review.proof_set_root, findings.proof_set_root, 32);
        memcpy(review.findings_root, findings_root, 32);
        zs_root(review.reviewer_pubkey, 45);
        review.verdict = VCS_ZCODE_REVIEW_APPROVE;
        review.sequence = 1;
        review.created_unix = 1600;
        ASSERT_EQ(vcs_zcode_science_findings_validate_for_review(
                      &study, &review, &result, &findings, 2000),
                  VCS_ZCODE_SCIENCE_OK);
        struct vcs_zcode_review_v1 early_review = review;
        early_review.created_unix = findings.created_unix - 1;
        ASSERT_EQ(vcs_zcode_science_findings_validate_for_review(
                      &study, &early_review, &result, &findings, 2000),
                  VCS_ZCODE_SCIENCE_ERR_EXPIRED);
        struct vcs_zcode_science_findings_v1 off_task = findings;
        off_task.task_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_findings_validate_for_review(
                      &study, &review, &result, &off_task, 2000),
                  VCS_ZCODE_SCIENCE_ERR_TASK_MISMATCH);
        struct vcs_zcode_science_findings_v1 off_candidate = findings;
        off_candidate.candidate_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_findings_validate_for_review(
                      &study, &review, &result, &off_candidate, 2000),
                  VCS_ZCODE_SCIENCE_ERR_CANDIDATE_MISMATCH);
        uint8_t wire[VCS_ZCODE_SCIENCE_FINDINGS_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_science_findings_serialize(&findings, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_findings_parse(
                      wire, sizeof(wire), &parsed), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(parsed.flags, VCS_ZCODE_FINDING_NULL);

        review.findings_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_findings_validate_for_review(
                      &study, &review, &result, &findings, 2000),
                  VCS_ZCODE_SCIENCE_ERR_REVIEW_MISMATCH);
        findings.flags |= VCS_ZCODE_FINDING_RETRACTION;
        ASSERT_EQ(vcs_zcode_science_findings_validate(&findings),
                  VCS_ZCODE_SCIENCE_ERR_FLAGS);
        zs_root(findings.retraction_target_root, 46);
        ASSERT_EQ(vcs_zcode_science_findings_validate(&findings),
                  VCS_ZCODE_SCIENCE_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_submission_window(void)
{
    int failures = 0;
    TEST("zcode_science: expiry gates new submissions, never historical re-verification") {
        struct vcs_zcode_study_spec_v1 study;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 candidate;
        struct vcs_zcode_benchmark_result_v1 original, reproduced;
        struct vcs_zcode_reproduction_v1 reproduction;
        struct vcs_zcode_science_findings_v1 findings;
        struct vcs_zcode_review_v1 review;
        struct vcs_build_action_v1 action;
        uint8_t task_root[32], candidate_root[32];
        uint8_t original_root[32], reproduced_root[32], findings_root[32];
        zs_study(&study);
        zs_task_candidate(&study, &task, &candidate,
                          task_root, candidate_root);
        zs_result(&study, task_root, candidate_root, &original);
        zs_benchmark_action(&action);
        (void)vcs_zcode_benchmark_result_root(&original, original_root);

        ASSERT(vcs_zcode_study_spec_accepts_submission_at(&study, 1000));
        ASSERT(vcs_zcode_study_spec_accepts_submission_at(&study, 4999));
        ASSERT(!vcs_zcode_study_spec_accepts_submission_at(&study, 999));
        ASSERT(!vcs_zcode_study_spec_accepts_submission_at(&study, 5000));

        reproduced = original;
        zs_root(reproduced.achieved_environment_root, 36);
        zs_root(reproduced.raw_sample_root, 37);
        zs_root(reproduced.evidence_root, 38);
        reproduced.status = VCS_ZCODE_BENCHMARK_NEGATIVE_RESULT;
        reproduced.sequence = 2;
        reproduced.started_unix = 1400;
        reproduced.finished_unix = 1500;
        (void)vcs_zcode_benchmark_result_root(&reproduced, reproduced_root);
        memset(&reproduction, 0, sizeof(reproduction));
        reproduction.schema_version = VCS_ZCODE_SCIENCE_VERSION;
        memcpy(reproduction.study_root, original.study_root, 32);
        memcpy(reproduction.original_result_root, original_root, 32);
        memcpy(reproduction.reproduced_result_root, reproduced_root, 32);
        zs_root(reproduction.comparison_policy_root, 39);
        memcpy(reproduction.original_environment_root,
               original.achieved_environment_root, 32);
        memcpy(reproduction.reproduced_environment_root,
               reproduced.achieved_environment_root, 32);
        zs_root(reproduction.reproducer_pubkey, 40);
        reproduction.verdict = VCS_ZCODE_REPRODUCTION_CONTRADICTED;
        reproduction.sequence = 1;
        reproduction.created_unix = 1600;

        memset(&findings, 0, sizeof(findings));
        findings.schema_version = VCS_ZCODE_SCIENCE_VERSION;
        memcpy(findings.study_root, original.study_root, 32);
        memcpy(findings.task_root, task_root, 32);
        memcpy(findings.candidate_root, candidate_root, 32);
        memcpy(findings.result_root, original_root, 32);
        zs_root(findings.proof_set_root, 41);
        zs_root(findings.methods_root, 42);
        zs_root(findings.limitations_root, 43);
        zs_root(findings.conflicts_root, 44);
        findings.flags = VCS_ZCODE_FINDING_NULL;
        findings.severity = VCS_ZCODE_FINDING_MATERIAL;
        findings.sequence = 1;
        findings.created_unix = 1700;
        (void)vcs_zcode_science_findings_root(&findings, findings_root);

        memset(&review, 0, sizeof(review));
        review.schema_version = VCS_ZCODE_DEV_VERSION;
        memcpy(review.task_root, task_root, 32);
        memcpy(review.candidate_root, candidate_root, 32);
        memcpy(review.proof_policy_root, task.proof_policy_root, 32);
        memcpy(review.proof_set_root, findings.proof_set_root, 32);
        memcpy(review.findings_root, findings_root, 32);
        zs_root(review.reviewer_pubkey, 45);
        review.verdict = VCS_ZCODE_REVIEW_APPROVE;
        review.sequence = 1;
        review.created_unix = 1800;

        /* History is preserved: every layer re-verifies after the window. */
        ASSERT_EQ(vcs_zcode_benchmark_result_validate_for_study(
                      &study, &task, &candidate, &action, &original, 6000),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &reproduced, &reproduction, 6000),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_findings_validate_for_review(
                      &study, &review, &original, &findings, 6000),
                  VCS_ZCODE_SCIENCE_OK);

        /* Evidence created after the window closed is still rejected. */
        struct vcs_zcode_benchmark_result_v1 late = original;
        late.started_unix = 4900;
        late.finished_unix = 5000;
        ASSERT_EQ(vcs_zcode_benchmark_result_validate_for_study(
                      &study, &task, &candidate, &action, &late, 5200),
                  VCS_ZCODE_SCIENCE_ERR_EXPIRED);
        struct vcs_zcode_reproduction_v1 late_reproduction = reproduction;
        late_reproduction.created_unix = 5000;
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &reproduced,
                      &late_reproduction, 5200),
                  VCS_ZCODE_SCIENCE_ERR_EXPIRED);

        /* Evidence from the future is a distinct failure class. */
        struct vcs_zcode_benchmark_result_v1 future = original;
        future.finished_unix = 2100;
        ASSERT_EQ(vcs_zcode_benchmark_result_validate_for_study(
                      &study, &task, &candidate, &action, &future, 2000),
                  VCS_ZCODE_SCIENCE_ERR_EVIDENCE_FUTURE);
        struct vcs_zcode_reproduction_v1 future_reproduction = reproduction;
        future_reproduction.created_unix = 2100;
        ASSERT_EQ(vcs_zcode_reproduction_validate_for_results(
                      &study, &original, &reproduced,
                      &future_reproduction, 2000),
                  VCS_ZCODE_SCIENCE_ERR_EVIDENCE_FUTURE);
        struct vcs_zcode_science_findings_v1 future_findings = findings;
        future_findings.created_unix = 2100;
        struct vcs_zcode_review_v1 future_review = review;
        future_review.created_unix = 2200;
        (void)vcs_zcode_science_findings_root(&future_findings,
                                              future_review.findings_root);
        ASSERT_EQ(vcs_zcode_science_findings_validate_for_review(
                      &study, &future_review, &original,
                      &future_findings, 2000),
                  VCS_ZCODE_SCIENCE_ERR_EVIDENCE_FUTURE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_curation_vote(void)
{
    int failures = 0;
    TEST("zcode_science: curation is signed network-bound discovery input only") {
        struct vcs_zcode_curation_vote_v1 vote, parsed;
        memset(&vote, 0, sizeof(vote));
        vote.schema_version = VCS_ZCODE_SCIENCE_VERSION;
        zs_root(vote.network_genesis_root, 50);
        zs_root(vote.voter_zid_root, 51);
        zs_root(vote.property_root, 52);
        vote.signal = VCS_ZCODE_CURATION_INTERESTING;
        vote.sequence = 9;
        vote.expires_unix = 5000;
        uint8_t seed[32], secret[32], pubkey[32], id[32], wrong[32];
        char id_hex[65];
        zs_root(seed, 53);
        ed25519_keypair(pubkey, secret, seed);
        ASSERT_EQ(vcs_zcode_curation_vote_seal(&vote, secret, pubkey),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_curation_vote_verify(
                      &vote, vote.network_genesis_root, vote.voter_zid_root,
                      pubkey, 2000), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_curation_vote_id(&vote, id),
                  VCS_ZCODE_SCIENCE_OK);
        zcl_hex_encode(id, 32, id_hex);
        ASSERT_STR_EQ(id_hex,
            "442ac3dc808c8fd6ecebb3091c08cdbaef218fabe79ab9b8df5630fb2f4306c1");
        uint8_t wire[VCS_ZCODE_CURATION_VOTE_WIRE_BYTES + 1];
        ASSERT_EQ(vcs_zcode_curation_vote_serialize(&vote, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_curation_vote_parse(
                      wire, VCS_ZCODE_CURATION_VOTE_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_curation_vote_parse(
                      wire, VCS_ZCODE_CURATION_VOTE_WIRE_BYTES + 1, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        zs_root(wrong, 54);
        ASSERT_EQ(vcs_zcode_curation_vote_verify(
                      &vote, wrong, vote.voter_zid_root, pubkey, 2000),
                  VCS_ZCODE_SCIENCE_ERR_NETWORK_MISMATCH);
        ASSERT_EQ(vcs_zcode_curation_vote_verify(
                      &vote, vote.network_genesis_root, wrong, pubkey, 2000),
                  VCS_ZCODE_SCIENCE_ERR_IDENTITY_MISMATCH);
        vote.property_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_curation_vote_verify(
                      &vote, vote.network_genesis_root, vote.voter_zid_root,
                      pubkey, 2000), VCS_ZCODE_SCIENCE_ERR_SIGNATURE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_fixed_actions(void)
{
    int failures = 0;
    TEST("zcode_science: benchmark and reproduction actions are closed identities") {
        ASSERT_EQ(vcs_build_action_v1_work_kind(
                      VCS_BUILD_ACTION_KIND_BENCHMARK_V1),
                  VCS_ZCODE_WORK_TEST);
        ASSERT_EQ(vcs_build_action_v1_work_kind(
                      VCS_BUILD_ACTION_KIND_BENCHMARK_REPRODUCE_V1),
                  VCS_ZCODE_WORK_REPRODUCE);
        ASSERT_EQ(vcs_build_action_v1_work_kind("c23.benchmark.shell.v1"), 0);
        struct vcs_build_action_v1 benchmark, reproduction;
        uint8_t benchmark_root[32], reproduction_root[32];
        zs_action(&benchmark, VCS_BUILD_ACTION_KIND_BENCHMARK_V1, 1);
        zs_action(&reproduction,
                  VCS_BUILD_ACTION_KIND_BENCHMARK_REPRODUCE_V1, 1);
        ASSERT(vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_BENCHMARK_V1,
            &benchmark, benchmark_root));
        ASSERT(vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_BENCHMARK_REPRODUCE_V1,
            &reproduction, reproduction_root));
        ASSERT(memcmp(benchmark_root, reproduction_root, 32) != 0);
        ASSERT(!vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_BENCHMARK_REPRODUCE_V1,
            &benchmark, reproduction_root));
        ASSERT_STR_EQ(benchmark.resource_policy,
                      VCS_BUILD_BENCHMARK_RESOURCE_POLICY_V1);
        ASSERT(strstr(benchmark.resource_policy, "network=0") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_source_manifest_id_is_sha3(void)
{
    int failures = 0;
    TEST("zcode source-manifest identity is SHA3-256, not SHA-256") {
        static const uint8_t wire[] = { 'c', '2', '3', 1, 2, 3 };
        uint8_t id[32], sha3[32], sha2[32];
        struct sha3_256_ctx s3;
        struct sha256_ctx s2;
        static const char domain[] = VCS_SOURCE_MANIFEST_ID_SCHEMA;

        ASSERT_STR_EQ(VCS_SOURCE_MANIFEST_ID_SCHEMA,
                      "zcl.zcode.source_manifest_sha3.v1");
        vcs_source_manifest_id(wire, sizeof(wire), id);
        sha3_256_init(&s3);
        sha3_256_write(&s3, (const uint8_t *)domain, sizeof(domain));
        sha3_256_write(&s3, wire, sizeof(wire));
        sha3_256_finalize(&s3, sha3);
        sha256_init(&s2);
        sha256_write(&s2, (const uint8_t *)domain, sizeof(domain));
        sha256_write(&s2, wire, sizeof(wire));
        sha256_finalize(&s2, sha2);
        ASSERT(memcmp(id, sha3, 32) == 0);
        ASSERT(memcmp(id, sha2, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_hardware_profile(void)
{
    int failures = 0;
    TEST("zcode_science: hardware profile is a canonical observed host description") {
        struct vcs_zcode_hardware_profile_v1 profile, parsed;
        zs_hardware_profile(&profile);
        uint8_t wire[VCS_ZCODE_HARDWARE_PROFILE_WIRE_BYTES + 1];
        uint8_t root[32], root_again[32];
        char wire_hex[2 * VCS_ZCODE_HARDWARE_PROFILE_WIRE_BYTES + 1];
        char root_hex[65];
        ASSERT_EQ(vcs_zcode_hardware_profile_validate(&profile),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_hardware_profile_serialize(&profile, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(wire, "ZCHWPF\r\n", 8) == 0);
        zcl_hex_encode(wire, VCS_ZCODE_HARDWARE_PROFILE_WIRE_BYTES,
                       wire_hex);
        ASSERT_STR_EQ(wire_hex,
            "5a43485750460d0a010047656e75696e65496e74656c000000005a436c617373"
            "6963323320546573742043505500000000000000000000000000000000000000"
            "000000000000000000000800100000800000000000001f000000000000004c69"
            "6e757800000000000000000000007838365f363400000000000000000000362e"
            "392e302d74657374000000000000000000000000000000000000000000000000"
            "000000000000000000000000000000000000000000000000000000000000005e"
            "d0b20000000074736300000000000000000000000000e803000000000000");
        ASSERT_EQ(vcs_zcode_hardware_profile_root(&profile, root),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_hardware_profile_root(&profile, root_again),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(root, root_again, 32) == 0);
        zcl_hex_encode(root, 32, root_hex);
        ASSERT_STR_EQ(root_hex,
            "8679e5bf0c083a1b6bfa964ee8be695dc2d15fbe714b9aa31bfc199672ba275d");
        ASSERT_EQ(vcs_zcode_hardware_profile_parse(
                      wire, VCS_ZCODE_HARDWARE_PROFILE_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&profile, &parsed, sizeof(profile)) == 0);
        ASSERT_EQ(vcs_zcode_hardware_profile_parse(
                      wire, VCS_ZCODE_HARDWARE_PROFILE_WIRE_BYTES + 1,
                      &parsed), VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        wire[0] ^= 1;
        ASSERT_EQ(vcs_zcode_hardware_profile_parse(
                      wire, VCS_ZCODE_HARDWARE_PROFILE_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_MAGIC);
        ASSERT(parsed.schema_version == 0);

        /* NUL-padding violations: content after the first NUL, and a full
         * field with no NUL at all. */
        struct vcs_zcode_hardware_profile_v1 bad = profile;
        bad.cpu_brand[47] = '!';
        ASSERT_EQ(vcs_zcode_hardware_profile_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_PADDING);
        bad = profile;
        memset(bad.cpu_vendor, 'A', sizeof(bad.cpu_vendor));
        ASSERT_EQ(vcs_zcode_hardware_profile_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_PADDING);
        /* Reserved ISA bits are rejected. */
        bad = profile;
        bad.isa_bits |= UINT64_C(1) << 13;
        ASSERT_EQ(vcs_zcode_hardware_profile_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_ISA);
        bad = profile;
        bad.physical_cores = 0;
        ASSERT_EQ(vcs_zcode_hardware_profile_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_LIMIT);

        /* Live capture on this host always yields a valid object. */
        struct vcs_zcode_hardware_profile_v1 captured, captured_parsed;
        ASSERT(vcs_zcode_hardware_profile_capture(&captured, 2000));
        ASSERT_EQ(vcs_zcode_hardware_profile_validate(&captured),
                  VCS_ZCODE_SCIENCE_OK);
        uint8_t captured_wire[VCS_ZCODE_HARDWARE_PROFILE_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_hardware_profile_serialize(
                      &captured, captured_wire), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_hardware_profile_parse(
                      captured_wire, sizeof(captured_wire), &captured_parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&captured, &captured_parsed, sizeof(captured)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_benchmark_method(void)
{
    int failures = 0;
    TEST("zcode_science: benchmark method pins workload, timer, estimator, and sampling") {
        struct vcs_zcode_benchmark_method_v1 method, parsed;
        zs_method(&method);
        uint8_t wire[VCS_ZCODE_BENCHMARK_METHOD_WIRE_BYTES + 1];
        uint8_t root[32];
        char wire_hex[2 * VCS_ZCODE_BENCHMARK_METHOD_WIRE_BYTES + 1];
        char root_hex[65];
        ASSERT_EQ(vcs_zcode_benchmark_method_validate(&method),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_benchmark_method_serialize(&method, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(wire, "ZCBMTH\r\n", 8) == 0);
        zcl_hex_encode(wire, VCS_ZCODE_BENCHMARK_METHOD_WIRE_BYTES,
                       wire_hex);
        ASSERT_STR_EQ(wire_hex,
            "5a43424d54480d0a010041414141414141414141414141414141414141414141"
            "4141414141414141414142424242424242424242424242424242424242424242"
            "4242424242424242424243434343434343434343434343434343434343434343"
            "43434343434343434343881300000a000000e8030000040a00");
        ASSERT_EQ(vcs_zcode_benchmark_method_root(&method, root),
                  VCS_ZCODE_SCIENCE_OK);
        zcl_hex_encode(root, 32, root_hex);
        ASSERT_STR_EQ(root_hex,
            "dba5920e4b47fd67434e7cdafb51856519656ecaee8694645370905f85ead121");
        ASSERT_EQ(vcs_zcode_benchmark_method_parse(
                      wire, VCS_ZCODE_BENCHMARK_METHOD_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&method, &parsed, sizeof(method)) == 0);
        ASSERT_EQ(vcs_zcode_benchmark_method_parse(
                      wire, VCS_ZCODE_BENCHMARK_METHOD_WIRE_BYTES + 1,
                      &parsed), VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        wire[0] ^= 1;
        ASSERT_EQ(vcs_zcode_benchmark_method_parse(
                      wire, VCS_ZCODE_BENCHMARK_METHOD_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_MAGIC);

        /* trim_percent is meaningful only for a trimmed mean. */
        struct vcs_zcode_benchmark_method_v1 bad = method;
        bad.sample_distribution = VCS_ZCODE_SAMPLE_DIST_MINIMUM;
        ASSERT_EQ(vcs_zcode_benchmark_method_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_DISTRIBUTION);
        bad.sample_distribution = VCS_ZCODE_SAMPLE_DIST_TRIMMED_MEAN;
        bad.trim_percent = 50;
        ASSERT_EQ(vcs_zcode_benchmark_method_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_DISTRIBUTION);
        bad = method;
        bad.sample_distribution = 0;
        ASSERT_EQ(vcs_zcode_benchmark_method_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_DISTRIBUTION);
        bad = method;
        bad.measured_samples = 0;
        ASSERT_EQ(vcs_zcode_benchmark_method_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_LIMIT);
        bad.measured_samples =
            VCS_ZCODE_BENCHMARK_METHOD_MAX_MEASURED_SAMPLES + 1;
        ASSERT_EQ(vcs_zcode_benchmark_method_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_LIMIT);
        bad = method;
        bad.reserved = 1;
        ASSERT_EQ(vcs_zcode_benchmark_method_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_FLAGS);

        ASSERT_STR_EQ(vcs_zcode_benchmark_method_distribution_name(
                          VCS_ZCODE_SAMPLE_DIST_RAW_ALL), "raw_all");
        ASSERT_STR_EQ(vcs_zcode_benchmark_method_distribution_name(
                          VCS_ZCODE_SAMPLE_DIST_MINIMUM), "minimum");
        ASSERT_STR_EQ(vcs_zcode_benchmark_method_distribution_name(
                          VCS_ZCODE_SAMPLE_DIST_MEDIAN_QUARTILES),
                      "median_quartiles");
        ASSERT_STR_EQ(vcs_zcode_benchmark_method_distribution_name(
                          VCS_ZCODE_SAMPLE_DIST_TRIMMED_MEAN),
                      "trimmed_mean");
        ASSERT_STR_EQ(vcs_zcode_benchmark_method_distribution_name(0),
                      "unknown");
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_result_v2(void)
{
    int failures = 0;
    TEST("zcode_science: result v2 binds the method and hardware profile, still an observation") {
        struct vcs_zcode_study_spec_v1 study;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 candidate;
        struct vcs_zcode_benchmark_method_v1 method;
        struct vcs_zcode_hardware_profile_v1 profile;
        struct vcs_zcode_benchmark_result_v2 result, parsed;
        struct vcs_build_action_v1 action;
        uint8_t task_root[32], candidate_root[32];
        zs_study(&study);
        zs_task_candidate(&study, &task, &candidate,
                          task_root, candidate_root);
        zs_method(&method);
        ASSERT(vcs_zcode_hardware_profile_capture(&profile, 1250));
        zs_benchmark_action(&action);
        zs_result_v2(&study, task_root, candidate_root, &method, &profile,
                     &result);

        /* Happy path: structural + cross-validation with real method and
         * captured profile objects. */
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate(&result),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate_for_study(
                      &study, &task, &candidate, &action, &method, &profile,
                      &result, 2000), VCS_ZCODE_SCIENCE_OK);

        uint8_t wire[VCS_ZCODE_BENCHMARK_RESULT_V2_WIRE_BYTES + 1];
        uint8_t root[32], root_again[32];
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_serialize(&result, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(wire, "ZCBEN2\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_root(&result, root),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_root(&result, root_again),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(root, root_again, 32) == 0);
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_parse(
                      wire, VCS_ZCODE_BENCHMARK_RESULT_V2_WIRE_BYTES,
                      &parsed), VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&result, &parsed, sizeof(result)) == 0);
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_parse(
                      wire, VCS_ZCODE_BENCHMARK_RESULT_V2_WIRE_BYTES + 1,
                      &parsed), VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        /* The frozen 299-byte v1 wire is not a v2 wire. */
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_parse(
                      wire, VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);

        /* Tampered bindings reject. */
        struct vcs_zcode_benchmark_result_v2 tampered = result;
        tampered.method_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate_for_study(
                      &study, &task, &candidate, &action, &method, &profile,
                      &tampered, 2000),
                  VCS_ZCODE_SCIENCE_ERR_METHOD_MISMATCH);
        tampered = result;
        tampered.hardware_profile_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate_for_study(
                      &study, &task, &candidate, &action, &method, &profile,
                      &tampered, 2000),
                  VCS_ZCODE_SCIENCE_ERR_HARDWARE_MISMATCH);
        tampered = result;
        memset(tampered.method_root, 0, 32);
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate(&tampered),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);

        /* Inherited H2 behaviors: post-expiry revalidation passes; future
         * evidence is its own failure class. */
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate_for_study(
                      &study, &task, &candidate, &action, &method, &profile,
                      &result, 6000), VCS_ZCODE_SCIENCE_OK);
        struct vcs_zcode_benchmark_result_v2 future = result;
        future.finished_unix = 2100;
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate_for_study(
                      &study, &task, &candidate, &action, &method, &profile,
                      &future, 2000),
                  VCS_ZCODE_SCIENCE_ERR_EVIDENCE_FUTURE);
        struct vcs_zcode_benchmark_result_v2 late = result;
        late.started_unix = 4900;
        late.finished_unix = 5000;
        ASSERT_EQ(vcs_zcode_benchmark_result_v2_validate_for_study(
                      &study, &task, &candidate, &action, &method, &profile,
                      &late, 5200), VCS_ZCODE_SCIENCE_ERR_EXPIRED);
        PASS();
    } _test_next:;
    return failures;
}

static void zs_relations(struct vcs_zcode_science_relation_set_v1 *relations)
{
    memset(relations, 0, sizeof(*relations));
    relations->schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION;
    relations->row_count = 4;
    relations->rows[0].type = VCS_ZCODE_SCIENCE_RELATION_SUPPORT;
    relations->rows[1].type = VCS_ZCODE_SCIENCE_RELATION_CONFLICT;
    relations->rows[2].type = VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION;
    relations->rows[3].type = VCS_ZCODE_SCIENCE_RELATION_RETRACTION;
    for (size_t i = 0; i < relations->row_count; i++)
        zs_root(relations->rows[i].statement_root, (uint8_t)(0xa1u + i));
}

static void zs_statement(struct vcs_zcode_science_statement_v1 *statement,
                         const uint8_t predicate_body_root[32])
{
    struct vcs_zcode_science_relation_set_v1 relations;
    memset(statement, 0, sizeof(*statement));
    statement->schema_version = VCS_ZCODE_SCIENCE_STATEMENT_VERSION;
    statement->profile = VCS_ZCODE_SCIENCE_PROFILE_PREREGISTRATION;
    statement->access = VCS_ZCODE_SCIENCE_ACCESS_PUBLIC;
    statement->privacy = VCS_ZCODE_SCIENCE_PRIVACY_PUBLIC;
    statement->redistribution = VCS_ZCODE_SCIENCE_REDISTRIBUTION_PERMITTED;
    statement->authorship = VCS_ZCODE_SCIENCE_AUTHORSHIP_ASSERTED;
    statement->relation_types = VCS_ZCODE_SCIENCE_RELATION_KNOWN_MASK;
    statement->relation_count = 4;
    zs_root(statement->subject_root, 0x81);
    memcpy(statement->predicate_body_root, predicate_body_root, 32);
    zs_root(statement->profile_schema_root, 0x83);
    zs_root(statement->provenance_root, 0x84);
    zs_root(statement->activity_root, 0x85);
    zs_root(statement->input_root, 0x86);
    zs_root(statement->authorship_assertion_root, 0x87);
    zs_root(statement->license_root, 0x88);
    zs_root(statement->access_policy_root, 0x89);
    zs_root(statement->privacy_policy_root, 0x8a);
    zs_root(statement->external_identifiers_root, 0x8b);
    zs_root(statement->citations_root, 0x8c);
    zs_relations(&relations);
    (void)vcs_zcode_science_relation_set_root(
        &relations, statement->relations_root);
    statement->observed_unix = 1500;
}

static void zs_vector_navigation_preregistration(
    const struct vcs_zcode_study_spec_v1 *study,
    struct vcs_zcode_vector_navigation_preregistration_v1 *prereg)
{
    memset(prereg, 0, sizeof(*prereg));
    prereg->schema_version =
        VCS_ZCODE_VECTOR_NAVIGATION_PREREGISTRATION_VERSION;
    prereg->arm_count = VCS_ZCODE_VECTOR_NAVIGATION_ARM_COUNT - 1u;
    prereg->gate_count = VCS_ZCODE_VECTOR_NAVIGATION_GATE_COUNT - 1u;
    prereg->evidence_kind = VCS_ZCODE_VECTOR_NAVIGATION_EVIDENCE_MODEL_HINT;
    prereg->prohibited_claims =
        VCS_ZCODE_VECTOR_NAVIGATION_REQUIRED_PROHIBITIONS;
    prereg->development_queries =
        VCS_ZCODE_VECTOR_NAVIGATION_DEVELOPMENT_QUERIES;
    prereg->sealed_holdout_queries =
        VCS_ZCODE_VECTOR_NAVIGATION_SEALED_HOLDOUT_QUERIES;
    prereg->paired_bootstrap_samples =
        VCS_ZCODE_VECTOR_NAVIGATION_BOOTSTRAP_SAMPLES;
    prereg->bootstrap_seed = UINT64_C(0x0123456789abcdef);
    prereg->bootstrap_confidence_bp =
        VCS_ZCODE_VECTOR_NAVIGATION_BOOTSTRAP_CONFIDENCE_BP;
    prereg->paraphrase_hit_at_10_gain_bp =
        VCS_ZCODE_VECTOR_NAVIGATION_HIT_AT_10_GAIN_BP;
    prereg->overall_ndcg_at_10_gain_ppm =
        VCS_ZCODE_VECTOR_NAVIGATION_NDCG_AT_10_GAIN_PPM;
    prereg->agent_noninferiority_bp =
        VCS_ZCODE_VECTOR_NAVIGATION_AGENT_NONINFERIORITY_BP;
    prereg->efficiency_gain_bp =
        VCS_ZCODE_VECTOR_NAVIGATION_EFFICIENCY_GAIN_BP;
    prereg->approximate_recall_at_20_bp =
        VCS_ZCODE_VECTOR_NAVIGATION_APPROX_RECALL_AT_20_BP;
    (void)vcs_zcode_study_spec_root(study, prereg->study_spec_root);
    memcpy(prereg->source_root, study->source_root, 32);
    zs_root(prereg->task_root, 0xb1);
    zs_root(prereg->ontology_root, 0xb2);
    zs_root(prereg->concept_card_root, 0xb3);
    zs_root(prereg->model_root, 0xb4);
    zs_root(prereg->embedding_profile_root, 0xb5);
    zs_root(prereg->result_root, 0xb6);
    for (size_t i = 0; i < prereg->arm_count; i++)
        zs_root(prereg->arm_roots[i], (uint8_t)(0xc1u + i));
    for (size_t i = 0; i < prereg->gate_count; i++)
        zs_root(prereg->gate_roots[i], (uint8_t)(0xd1u + i));
}

static int test_zs_wire_enum_values(void)
{
    int failures = 0;
    TEST("zcode_science: immutable statement enums keep explicit wire values") {
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_IDEA, 1);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_QUESTION, 2);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_HYPOTHESIS, 3);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_PREREGISTRATION, 4);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_PROTOCOL, 5);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_DATASET, 6);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_OBSERVATION, 7);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_COMPUTATIONAL_RUN, 8);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_RESULT, 9);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_CLAIM, 10);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_REVIEW, 11);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_REPLICATION, 12);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_COUNTEREVIDENCE, 13);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION, 14);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_RETRACTION, 15);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PROFILE_COUNT, 16);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_ACCESS_PUBLIC, 1);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_ACCESS_CONTROLLED, 2);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_ACCESS_METADATA_ONLY, 3);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_ACCESS_COUNT, 4);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PRIVACY_PUBLIC, 1);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PRIVACY_DEIDENTIFIED, 2);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PRIVACY_SENSITIVE, 3);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_PRIVACY_COUNT, 4);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_REDISTRIBUTION_PERMITTED, 1);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_REDISTRIBUTION_METADATA_ONLY, 2);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_REDISTRIBUTION_PROHIBITED, 3);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_REDISTRIBUTION_COUNT, 4);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_AUTHORSHIP_ASSERTED, 1);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_AUTHORSHIP_SIGNED, 2);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_AUTHORSHIP_COUNT, 3);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RELATION_SUPPORT, 1);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RELATION_CONFLICT, 2);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION, 3);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RELATION_RETRACTION, 4);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RELATION_COUNT, 5);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RELATION_KNOWN_MASK, 0x0f);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_relation_set_codec(void)
{
    int failures = 0;
    TEST("zcode_science: statement relations are canonical bounded typed rows") {
        struct vcs_zcode_science_relation_set_v1 relations, parsed, changed;
        struct vcs_zcode_science_relation_set_v1 zero = {0};
        uint8_t wire[VCS_ZCODE_SCIENCE_RELATION_SET_MAX_WIRE_BYTES];
        uint8_t root[32], again[32];
        char root_hex[65];
        size_t wire_len = 0;
        zs_relations(&relations);
        ASSERT_EQ(vcs_zcode_science_relation_set_validate(&relations),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_relation_set_serialize(
                      &relations, wire, &wire_len), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(wire_len,
                  VCS_ZCODE_SCIENCE_RELATION_SET_HEADER_BYTES +
                      4u * VCS_ZCODE_SCIENCE_RELATION_ROW_BYTES);
        ASSERT(memcmp(wire, "ZCSREL\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_science_relation_set_parse(
                      wire, wire_len, &parsed), VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&relations, &parsed, sizeof(relations)) == 0);
        ASSERT_EQ(vcs_zcode_science_relation_set_root(&relations, root),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_relation_set_root(&parsed, again),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(root, again, sizeof(root)) == 0);
        zcl_hex_encode(root, sizeof(root), root_hex);
        ASSERT_STR_EQ(root_hex,
            "d19ffc862ca29987a01bae3ea37bf263e070f2ce508416707fb556c37b19d092");

        changed = relations;
        changed.rows[0].type = VCS_ZCODE_SCIENCE_RELATION_COUNT;
        ASSERT_EQ(vcs_zcode_science_relation_set_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_RELATION_TYPE);
        changed = relations;
        changed.rows[1] = changed.rows[0];
        ASSERT_EQ(vcs_zcode_science_relation_set_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_RELATION_ORDER);
        ASSERT_EQ(vcs_zcode_science_relation_set_parse(
                      wire, wire_len - 1, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        wire[VCS_ZCODE_SCIENCE_RELATION_SET_HEADER_BYTES] = 0xff;
        ASSERT_EQ(vcs_zcode_science_relation_set_parse(
                      wire, wire_len, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_RELATION_TYPE);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_statement_codec(void)
{
    int failures = 0;
    TEST("zcode_science: universal statement is an exact inert envelope") {
        struct vcs_zcode_study_spec_v1 study;
        struct vcs_zcode_science_relation_set_v1 relations;
        struct vcs_zcode_science_relation_set_v1 empty_relations = {
            .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
        };
        struct vcs_zcode_science_statement_v1 statement, original, parsed, zero;
        uint8_t study_root[32], root[32], changed_root[32], alternate[32];
        uint8_t wire[VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES + 1];
        uint8_t seed[32], secret[32], pubkey[32], wrong[32];
        uint8_t other_seed[32], other_secret[32], other_pubkey[32];
        char root_hex[65];
        zs_study(&study);
        zs_relations(&relations);
        ASSERT_EQ(vcs_zcode_study_spec_root(&study, study_root),
                  VCS_ZCODE_SCIENCE_OK);
        zs_statement(&statement, study_root);
        original = statement;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&statement),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_validate_relations(
                      &statement, &relations), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_serialize(&statement, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_parse(
                      wire, VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(parsed.predicate_body_root, study_root, 32) == 0);
        ASSERT(memcmp(parsed.subject_root, statement.subject_root, 32) == 0);
        ASSERT(memcmp(&parsed, &statement, sizeof(statement)) == 0);

        memset(&zero, 0, sizeof(zero));
        memset(&parsed, 0xa5, sizeof(parsed));
        ASSERT_EQ(vcs_zcode_science_statement_parse(
                      wire, VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES + 1,
                      &parsed), VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        wire[0] ^= 1;
        memset(&parsed, 0xa5, sizeof(parsed));
        ASSERT_EQ(vcs_zcode_science_statement_parse(
                      wire, VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_MAGIC);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        wire[0] ^= 1;

        ASSERT_EQ(vcs_zcode_science_statement_root(&statement, root),
                  VCS_ZCODE_SCIENCE_OK);
        zcl_hex_encode(root, 32, root_hex);
        ASSERT_STR_EQ(root_hex,
            "395e3b477dd1429b5d4a8c7d926886a2ae5994b5c531bcbff29125f5f6e2a1ac");
        struct vcs_zcode_science_statement_v1 changed = statement;
        changed.predicate_body_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_statement_root(&changed, changed_root),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(root, changed_root, 32) != 0);
        ASSERT(vcs_signed_evidence_root(
            "zcl.science_statement.alternate.v1",
            sizeof("zcl.science_statement.alternate.v1"), wire,
            VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES, alternate));
        ASSERT(memcmp(root, alternate, 32) != 0);

        changed = statement;
        memset(changed.subject_root, 0, 32);
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);
        changed = statement;
        changed.profile = VCS_ZCODE_SCIENCE_PROFILE_COUNT;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_PROFILE);
        changed = statement;
        changed.access = 0;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_RIGHTS);
        changed = statement;
        changed.privacy = VCS_ZCODE_SCIENCE_PRIVACY_COUNT;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_RIGHTS);
        changed = statement;
        changed.redistribution = 0;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_RIGHTS);
        changed = statement;
        changed.relation_types |= 0x80u;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_RELATION_TYPE);
        changed = statement;
        changed.relation_count++;
        ASSERT_EQ(vcs_zcode_science_statement_validate_relations(
                      &changed, &relations),
                  VCS_ZCODE_SCIENCE_ERR_RELATION_MISMATCH);
        changed = statement;
        changed.relations_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_statement_validate_relations(
                      &changed, &relations),
                  VCS_ZCODE_SCIENCE_ERR_RELATION_MISMATCH);
        changed = statement;
        changed.relation_types = 0;
        changed.relation_count = 0;
        ASSERT_EQ(vcs_zcode_science_relation_set_root(
                      &empty_relations, changed.relations_root),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_validate_relations(
                      &changed, &empty_relations), VCS_ZCODE_SCIENCE_OK);
        changed.relations_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_RELATION_MISMATCH);
        changed = statement;
        changed.observed_unix = 0;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_TIME_ORDER);
        changed = statement;
        changed.embargo_until_unix = changed.observed_unix - 1;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_EMBARGO);
        changed = statement;
        changed.signer_pubkey[0] = 1;
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_AUTHORSHIP);

        zs_root(seed, 0x91);
        ed25519_keypair(pubkey, secret, seed);
        zs_root(other_seed, 0x93);
        ed25519_keypair(other_pubkey, other_secret, other_seed);
        changed = original;
        ASSERT_EQ(vcs_zcode_science_statement_seal(
                      &changed, secret, other_pubkey),
                  VCS_ZCODE_SCIENCE_ERR_SIGNATURE);
        ASSERT(memcmp(&changed, &original, sizeof(changed)) == 0);
        ASSERT_EQ(vcs_zcode_science_statement_seal(
                      &statement, secret, pubkey), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(statement.authorship, VCS_ZCODE_SCIENCE_AUTHORSHIP_SIGNED);
        ASSERT_EQ(vcs_zcode_science_statement_verify(&statement, pubkey),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_serialize(&statement, wire),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_parse(
                      wire, VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_verify(&parsed, pubkey),
                  VCS_ZCODE_SCIENCE_OK);
        wire[18] ^= 1u;
        ASSERT_EQ(vcs_zcode_science_statement_parse(
                      wire, VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_statement_verify(&parsed, pubkey),
                  VCS_ZCODE_SCIENCE_ERR_SIGNATURE);
        wire[18] ^= 1u;
        zs_root(wrong, 0x92);
        ASSERT_EQ(vcs_zcode_science_statement_verify(&statement, wrong),
                  VCS_ZCODE_SCIENCE_ERR_SIGNATURE);
        changed = statement;
        changed.signature[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_statement_verify(&changed, pubkey),
                  VCS_ZCODE_SCIENCE_ERR_SIGNATURE);
        memset(changed.signature, 0, sizeof(changed.signature));
        ASSERT_EQ(vcs_zcode_science_statement_validate(&changed),
                  VCS_ZCODE_SCIENCE_ERR_AUTHORSHIP);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_vector_navigation_preregistration(void)
{
    int failures = 0;
    TEST("zcode_science: vector navigation adoption is exactly preregistered") {
        struct vcs_zcode_study_spec_v1 study, changed_study;
        struct vcs_zcode_vector_navigation_preregistration_v1 prereg, parsed;
        struct vcs_zcode_vector_navigation_preregistration_v1 changed, zero;
        struct vcs_zcode_science_statement_v1 statement, changed_statement;
        uint8_t wire[VCS_ZCODE_VECTOR_NAVIGATION_PREREGISTRATION_WIRE_BYTES];
        uint8_t root[32], again[32];
        char root_hex[65];

        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_EXACT, 1);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_BM25, 2);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_TRIGRAM, 3);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_DETERMINISTIC, 4);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_LEARNED, 5);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_RERANK, 6);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_HYBRID, 7);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_ARM_COUNT, 8);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_GATE_QUALITY, 1);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_GATE_PRIVACY, 2);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_GATE_RIGHTS, 3);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_GATE_DETERMINISM, 4);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_GATE_RESOURCE, 5);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_GATE_COUNT, 6);
        ASSERT_EQ(VCS_ZCODE_VECTOR_NAVIGATION_EVIDENCE_MODEL_HINT, 1);

        zs_study(&study);
        zs_vector_navigation_preregistration(&study, &prereg);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &prereg), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_serialize(
                      &prereg, wire), VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(wire, "ZCVNAV\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_parse(
                      wire, sizeof(wire), &parsed), VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&prereg, &parsed, sizeof(prereg)) == 0);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_root(
                      &prereg, root), VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_root(
                      &parsed, again), VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(root, again, sizeof(root)) == 0);
        zcl_hex_encode(root, sizeof(root), root_hex);
        ASSERT_STR_EQ(root_hex,
            "002d9da8cb2014f65b0fa5832b626db281b037cffb70cbf336c54a9db06b6d43");

        zs_statement(&statement, root);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate_bindings(
                      &prereg, &study, &statement), VCS_ZCODE_SCIENCE_OK);

        changed = prereg;
        changed.model_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_root(
                      &changed, again), VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(root, again, sizeof(root)) != 0);
        changed = prereg;
        changed.development_queries--;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_LIMIT);
        changed = prereg;
        changed.sealed_holdout_queries--;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_LIMIT);
        changed = prereg;
        changed.paired_bootstrap_samples--;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_LIMIT);
        changed = prereg;
        changed.bootstrap_seed = 0;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_LIMIT);
        changed = prereg;
        changed.prohibited_claims &= (uint16_t)~
            VCS_ZCODE_VECTOR_NAVIGATION_CANNOT_OMIT_MANDATORY_PROOF;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_FLAGS);
        changed = prereg;
        changed.maximum_mandatory_proof_omissions = 1;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_FLAGS);
        changed = prereg;
        memset(changed.arm_roots[VCS_ZCODE_VECTOR_NAVIGATION_ARM_HYBRID - 1u],
               0, 32);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);
        changed = prereg;
        memset(changed.gate_roots[VCS_ZCODE_VECTOR_NAVIGATION_GATE_RIGHTS - 1u],
               0, 32);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);
        changed = prereg;
        memcpy(changed.arm_roots[VCS_ZCODE_VECTOR_NAVIGATION_ARM_HYBRID - 1u],
               changed.arm_roots[VCS_ZCODE_VECTOR_NAVIGATION_ARM_EXACT - 1u],
               32);
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate(
                      &changed), VCS_ZCODE_SCIENCE_ERR_ROOT_REUSED);

        memset(&zero, 0, sizeof(zero));
        memset(&parsed, 0xa5, sizeof(parsed));
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_parse(
                      wire, sizeof(wire) - 1u, &parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        wire[12] = 0xff;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_parse(
                      wire, sizeof(wire), &parsed),
                  VCS_ZCODE_SCIENCE_ERR_FLAGS);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        wire[12] = VCS_ZCODE_VECTOR_NAVIGATION_EVIDENCE_MODEL_HINT;
        wire[13] = 1;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_parse(
                      wire, sizeof(wire), &parsed),
                  VCS_ZCODE_SCIENCE_ERR_FLAGS);
        ASSERT(memcmp(&parsed, &zero, sizeof(parsed)) == 0);
        wire[13] = 0;

        changed_statement = statement;
        changed_statement.profile = VCS_ZCODE_SCIENCE_PROFILE_PROTOCOL;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate_bindings(
                      &prereg, &study, &changed_statement),
                  VCS_ZCODE_SCIENCE_ERR_PROFILE);
        changed_statement = statement;
        changed_statement.predicate_body_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate_bindings(
                      &prereg, &study, &changed_statement),
                  VCS_ZCODE_SCIENCE_ERR_STUDY_MISMATCH);
        changed_study = study;
        changed_study.source_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_vector_navigation_preregistration_validate_bindings(
                      &prereg, &changed_study, &statement),
                  VCS_ZCODE_SCIENCE_ERR_STUDY_MISMATCH);
        PASS();
    } _test_next:;
    return failures;
}

/* ── FIPS 205 SLH-DSA-SHAKE-192s signed experiment receipts (pq.v1) ────── */

#define ZS_PQ_PK VCS_ZCODE_SCIENCE_RECEIPT_PQ_PK_BYTES
#define ZS_PQ_SK VCS_ZCODE_SCIENCE_RECEIPT_PQ_SK_BYTES
#define ZS_PQ_SIG VCS_ZCODE_SCIENCE_RECEIPT_PQ_SIG_BYTES
#define ZS_PQ_BODY VCS_ZCODE_SCIENCE_RECEIPT_PQ_BODY_BYTES
#define ZS_PQ_WIRE VCS_ZCODE_SCIENCE_RECEIPT_PQ_WIRE_BYTES
#define ZS_PQ_RECEIPT struct vcs_zcode_science_receipt_pq

/* Where each bound field sits on the wire: magic 8 + version 2 + alg 2. */
enum {
    ZS_PQ_AT_HYPOTHESIS = 12,
    ZS_PQ_AT_DATASET = 44,
    ZS_PQ_AT_RESULT = 76,
    ZS_PQ_AT_RESEARCHER = 108,
    ZS_PQ_AT_RECORDED = 156,
    ZS_PQ_AT_COUNT = 164,
    ZS_PQ_AT_OUTCOME = 172,
    ZS_PQ_AT_METRIC = 173,
    ZS_PQ_AT_FLAGS = 175,
    ZS_PQ_AT_SLUG = 177
};

/* Public test material: ACVP keyGen SHAKE-192s tcId 51, the key
 * test_appb_bundle.c already pins. It is no secret; it is cleansed after
 * use anyway, as every secret key in a test should be. */
static const char zs_pq_sk_hex[] =
    "8732621860e9a6e1887be55f7af692b98eb4c10b2599f94a"
    "d5cc9d6470d8b21136158e8b1710f1fbe03eced37ed4ac68"
    "53fc64d46d7e1653ebbb36ed5fbc12c6e7cef3cb756482c8"
    "c620452e864e8497e1b38a7b04449219acd9e4393f9c88ef";
static const char zs_pq_slug[] = "retrieval.pair-measure.v1";

/* One SLH-DSA-SHAKE-192s signature costs about a second on scalar SHAKE, so
 * the group buys exactly three: this canonical wire, a second researcher's
 * wire, and one in the alias test. The 64 bytes after the canonical wire are
 * a sentinel proving that sign never writes past the length it reports. */
static struct {
    bool ready;
    uint8_t wire[ZS_PQ_WIRE + 64];
    uint8_t researcher_b[ZS_PQ_PK];
    uint8_t wire_b[ZS_PQ_WIRE];
} zs_pq;

static void zs_receipt_pq_fields(ZS_PQ_RECEIPT *receipt,
                                 const uint8_t pk[ZS_PQ_PK])
{
    zs_root(receipt->hypothesis_root, 0x11);
    zs_root(receipt->dataset_root, 0x22);
    zs_root(receipt->result_root, 0x33);
    memcpy(receipt->researcher_pk, pk, ZS_PQ_PK);
    receipt->recorded_at_unix = 1700000000;
    receipt->sample_count = 10000;
    receipt->outcome_code =
        VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_SUPPORTS_HYPOTHESIS;
    receipt->metric_bps = 9500;
    receipt->receipt_flags = 0;
    memset(receipt->experiment_slug, 0, sizeof(receipt->experiment_slug));
    memcpy(receipt->experiment_slug, zs_pq_slug, sizeof zs_pq_slug);
}

static void zs_receipt_pq(ZS_PQ_RECEIPT *receipt, const uint8_t pk[ZS_PQ_PK])
{
    memset(receipt, 0, sizeof(*receipt));
    zs_receipt_pq_fields(receipt, pk);
}

static bool zs_pq_public_key(uint8_t pk[ZS_PQ_PK])
{
    uint8_t sk[ZS_PQ_SK];
    bool ok = zcl_hex_decode_lower(zs_pq_sk_hex, sk, ZS_PQ_SK);
    if (ok) memcpy(pk, sk + ZS_PQ_SK - ZS_PQ_PK, ZS_PQ_PK);
    memory_cleanse(sk, sizeof sk);
    return ok;
}

static bool zs_pq_secret_key(uint8_t sk[ZS_PQ_SK])
{
    return zcl_hex_decode_lower(zs_pq_sk_hex, sk, ZS_PQ_SK);
}

static bool zs_pq_sign(const uint8_t pk[ZS_PQ_PK], const uint8_t sk[ZS_PQ_SK],
                       const ZS_PQ_RECEIPT *receipt,
                       uint8_t out[ZS_PQ_WIRE])
{
    size_t out_len = 0;
    return vcs_zcode_science_receipt_pq_sign(receipt, pk, sk, out, ZS_PQ_WIRE,
                                             &out_len) ==
               VCS_ZCODE_SCIENCE_OK &&
           out_len == ZS_PQ_WIRE;
}

static bool zs_pq_all(const uint8_t *bytes, size_t len, uint8_t value)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != value) return false;
    return true;
}

static void zs_sha3(const uint8_t *bytes, size_t len, uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, bytes, len);
    sha3_256_finalize(&ctx, out);
}

/* Deterministic randomness callback for the second researcher's key. */
static bool zs_pq_rng(void *context, uint8_t *out, size_t len)
{
    unsigned *counter = context;
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)((*counter += 1u) ^ 0x5au);
    return true;
}

static bool zs_pq_fixtures(void)
{
    uint8_t pk[ZS_PQ_PK], sk[ZS_PQ_SK], sk_b[ZS_PQ_SK];
    ZS_PQ_RECEIPT receipt;
    unsigned counter = 0;
    if (zs_pq.ready) return true;
    memset(zs_pq.wire, 0xa5, sizeof zs_pq.wire);
    bool ok = zs_pq_secret_key(sk);
    if (ok) {
        memcpy(pk, sk + ZS_PQ_SK - ZS_PQ_PK, ZS_PQ_PK);
        zs_receipt_pq(&receipt, pk);
        ok = zs_pq_sign(pk, sk, &receipt, zs_pq.wire);
    }
    memory_cleanse(sk, sizeof sk);
    ok = ok && zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, zs_pq_rng, &counter,
                                 zs_pq.researcher_b, ZS_PQ_PK, sk_b,
                                 ZS_PQ_SK) == ZCL_SLHDSA_OK;
    if (ok) {
        zs_receipt_pq(&receipt, zs_pq.researcher_b);
        ok = zs_pq_sign(zs_pq.researcher_b, sk_b, &receipt, zs_pq.wire_b);
    }
    memory_cleanse(sk_b, sizeof sk_b);
    zs_pq.ready = ok;
    return ok;
}

static int test_zs_receipt_pq_kat(void)
{
    int failures = 0;
    TEST("zcode_science: pq.v1 receipt signs one canonical body under a pinned digest") {
        uint8_t wire[ZS_PQ_WIRE], pk[ZS_PQ_PK], digest[32], payload[32];
        char body_hex[2 * ZS_PQ_BODY + 1], hash_hex[65];
        ZS_PQ_RECEIPT expected, parsed;
        ASSERT_EQ(ZS_PQ_BODY, 241u);
        ASSERT_EQ(ZS_PQ_WIRE, 16465u);
        ASSERT_EQ(sizeof(ZS_PQ_RECEIPT), 16456u);
        ASSERT_EQ(offsetof(ZS_PQ_RECEIPT, recorded_at_unix), 144u);
        ASSERT_EQ(offsetof(ZS_PQ_RECEIPT, signature), 230u);
        ASSERT(zs_pq_fixtures());
        memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
        ASSERT(memcmp(wire, "ZCSRPQ\r\n", 8) == 0);
        ASSERT(memcmp(wire + 8, "\x01\x00\x01\x00", 4) == 0);
        zcl_hex_encode(wire, ZS_PQ_BODY, body_hex);
        ASSERT_STR_EQ(body_hex,
            "5a43535250510d0a010001001111111111111111111111111111111111111111111111111111"
            "1111111111112222222222222222222222222222222222222222222222222222222222222222"
            "333333333333333333333333333333333333333333333333333333333333333353fc64d46d7e"
            "1653ebbb36ed5fbc12c6e7cef3cb756482c8c620452e864e8497e1b38a7b04449219acd9e439"
            "3f9c88ef00f15365000000001027000000000000011c25000072657472696576616c2e706169"
            "722d6d6561737572652e76310000000000000000000000000000000000000000000000000000"
            "00000000000000000000000000");

        /* The signature covers exactly this digest. The value was derived
         * with OpenSSL SHA3-256 over the documented frame: "z23.slhdsa.env.v1"
         * NUL || alg 01 || domain length 1f || domain || le64(241) ||
         * SHA3-256(body). */
        ASSERT(zcl_slhdsa_envelope_digest(
            VCS_ZCODE_SCIENCE_RECEIPT_PQ_ALG,
            VCS_ZCODE_SCIENCE_RECEIPT_PQ_DOMAIN, wire, ZS_PQ_BODY, digest));
        zcl_hex_encode(digest, 32, hash_hex);
        ASSERT_STR_EQ(hash_hex,
            "a4eaa2878d391a5b2789e8a239048dc7613f5c0be8cecd14e869db90858055e7");
        zs_sha3(wire, ZS_PQ_BODY, payload);
        zcl_hex_encode(payload, 32, hash_hex);
        ASSERT_STR_EQ(hash_hex,
            "68988a96a948c3ee5046f21d4e82f17d06fb14cefe3890728f7f19b60335e4f0");

        /* A pure FIPS 205 signature over that digest with an empty context:
         * any conforming verifier reproduces the verdict from the key. */
        ASSERT(zs_pq_public_key(pk));
        ASSERT_EQ(zcl_slhdsa_verify(
                      ZCL_SLHDSA_SHAKE_192S, pk, ZS_PQ_PK, digest, 32, NULL, 0,
                      wire + ZS_PQ_BODY, ZS_PQ_SIG),
                  ZCL_SLHDSA_OK);
        zs_sha3(wire + ZS_PQ_BODY, ZS_PQ_SIG, digest);
        zcl_hex_encode(digest, 32, hash_hex);
        ASSERT_STR_EQ(hash_hex,
            "fb6bc3f8bce3760b04602c20acc9615ec974dc23ac7be1ec1355d2c791df3f7e");
        zs_sha3(wire, ZS_PQ_WIRE, digest);
        zcl_hex_encode(digest, 32, hash_hex);
        ASSERT_STR_EQ(hash_hex,
            "1433b0ee7bcdeb3dc6a69741835474b9e704bff3ad5de6cd53bb288d3c183d0a");
        ASSERT(zs_pq_all(zs_pq.wire + ZS_PQ_WIRE, 64, 0xa5));

        /* Round trip: the fields, the zero padding, then the signature. */
        zs_receipt_pq(&expected, pk);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(&parsed, &expected,
                      offsetof(ZS_PQ_RECEIPT, signature)) == 0);
        ASSERT(zs_pq_all((const uint8_t *)&parsed + sizeof parsed - 2, 2, 0));
        ASSERT(memcmp(parsed.signature, wire + ZS_PQ_BODY, ZS_PQ_SIG) == 0);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, pk, &parsed),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(parsed.signature, wire + ZS_PQ_BODY, ZS_PQ_SIG) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static void zs_receipt_pq_slug(ZS_PQ_RECEIPT *receipt, const char *text)
{
    memset(receipt->experiment_slug, 0, sizeof(receipt->experiment_slug));
    memcpy(receipt->experiment_slug, text, strlen(text));
}

static int test_zs_receipt_pq_validate(void)
{
    int failures = 0;
    TEST("zcode_science: pq.v1 receipt fields form a closed vocabulary") {
        uint8_t pk[ZS_PQ_PK];
        ZS_PQ_RECEIPT receipt, bad;
        ASSERT(zs_pq_public_key(pk));
        zs_receipt_pq(&receipt, pk);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(NULL),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&receipt),
                  VCS_ZCODE_SCIENCE_OK);
        /* The slot verify fills is not a field. */
        bad = receipt;
        bad.signature[0] = 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);

        bad = receipt;
        memset(bad.hypothesis_root, 0, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);
        bad = receipt;
        memset(bad.dataset_root, 0, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);
        bad = receipt;
        memset(bad.result_root, 0, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);
        bad = receipt;
        memset(bad.researcher_pk, 0, ZS_PQ_PK);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_PUBKEY_ZERO);
        /* All 48 key bytes are judged, not only the first 32: a key that is
         * zero through byte 31 still names a researcher. */
        bad = receipt;
        memset(bad.researcher_pk, 0, 32);
        memset(bad.researcher_pk + 32, 1, ZS_PQ_PK - 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);
        /* One object cannot play two roles. */
        bad = receipt;
        memcpy(bad.dataset_root, bad.hypothesis_root, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_REUSED);
        bad = receipt;
        memcpy(bad.result_root, bad.dataset_root, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_REUSED);
        bad = receipt;
        memcpy(bad.result_root, bad.hypothesis_root, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_REUSED);

        bad = receipt;
        bad.recorded_at_unix = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_TIME_ORDER);
        bad.recorded_at_unix = -1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_TIME_ORDER);
        bad.recorded_at_unix = 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);
        bad.recorded_at_unix = INT64_MAX;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);

        bad = receipt;
        bad.sample_count = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_LIMIT);
        bad.sample_count = 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);
        bad.sample_count = UINT64_MAX;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);
        bad = receipt;
        bad.metric_bps = VCS_ZCODE_SCIENCE_RECEIPT_PQ_MAX_METRIC_BPS;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);
        bad.metric_bps = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);
        bad.metric_bps = VCS_ZCODE_SCIENCE_RECEIPT_PQ_MAX_METRIC_BPS + 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_LIMIT);

        bad = receipt;
        bad.outcome_code = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_OUTCOME);
        bad.outcome_code = VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_COUNT;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_OUTCOME);
        bad.outcome_code = 255;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_OUTCOME);
        for (uint8_t outcome =
                 VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_SUPPORTS_HYPOTHESIS;
             outcome < VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_COUNT; outcome++) {
            bad = receipt;
            bad.outcome_code = outcome;
            ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                      VCS_ZCODE_SCIENCE_OK);
        }

        bad = receipt;
        bad.receipt_flags = 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_FLAGS);
        bad.receipt_flags = 0x8000;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_FLAGS);
        bad.receipt_flags = 0xffff;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_FLAGS);

        /* Slug: non-empty, [a-z0-9._-], content then NUL then zeros. */
        static const char *const bad_slugs[] = {
            "", "A", "Retrieval", "pair measure", "pair/measure",
            "pair_measure\n", "\x7f", "\x80", "\xff", "pair+measure",
        };
        for (size_t i = 0; i < sizeof bad_slugs / sizeof bad_slugs[0]; i++) {
            bad = receipt;
            zs_receipt_pq_slug(&bad, bad_slugs[i]);
            ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                      VCS_ZCODE_SCIENCE_ERR_RECEIPT_SLUG);
        }
        static const char *const good_slugs[] = {
            "a", "0", ".", "_", "-", "a0._-z9", "x63",
        };
        for (size_t i = 0; i < sizeof good_slugs / sizeof good_slugs[0]; i++) {
            bad = receipt;
            zs_receipt_pq_slug(&bad, good_slugs[i]);
            ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                      VCS_ZCODE_SCIENCE_OK);
        }
        bad = receipt;
        memset(bad.experiment_slug, 'a', sizeof bad.experiment_slug);
        bad.experiment_slug[63] = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_OK);
        bad.experiment_slug[63] = 'a';
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_SLUG);
        bad = receipt;
        zs_receipt_pq_slug(&bad, "ab");
        bad.experiment_slug[63] = 'c';
        ASSERT_EQ(vcs_zcode_science_receipt_pq_validate(&bad),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_SLUG);

        /* Wire values, the algorithm tag and the error vocabulary. */
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_SUPPORTS_HYPOTHESIS, 1);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_REFUTES_HYPOTHESIS, 2);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_INCONCLUSIVE, 3);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_EXECUTION_FAILED, 4);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_COUNT, 5);
        ASSERT_STR_EQ(VCS_ZCODE_SCIENCE_RECEIPT_PQ_DOMAIN,
                      "z23.zcode.science_receipt.pq.v1");
        ASSERT(zcl_slhdsa_envelope_domain_valid(
            VCS_ZCODE_SCIENCE_RECEIPT_PQ_DOMAIN));
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_PQ_ALG,
                  ZCL_SLHDSA_ENV_SHAKE_192S);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_PQ_VERSION, 1u);
        ASSERT_EQ(VCS_ZCODE_SCIENCE_RECEIPT_PQ_KNOWN_FLAGS, 0u);
        ASSERT_EQ(ZS_PQ_PK, 48u);
        ASSERT_EQ(ZS_PQ_SK, 96u);
        ASSERT_EQ(ZS_PQ_SIG, 16224u);
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RECEIPT_ALG),
                      "receipt-algorithm-invalid");
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RECEIPT_OUTCOME),
                      "receipt-outcome-invalid");
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RECEIPT_SLUG),
                      "receipt-slug-invalid");
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RECEIPT_FLAGS),
                      "receipt-flags-invalid");
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RECEIPT_KEY),
                      "receipt-key-mismatch");
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RECEIPT_PIN),
                      "receipt-researcher-mismatch");
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RECEIPT_OVERLAP),
                      "receipt-buffers-alias");
        ASSERT_STR_EQ(vcs_zcode_science_error_string(
                          VCS_ZCODE_SCIENCE_ERR_RELATION_MISMATCH),
                      "science-relation-root-mismatch");
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_receipt_pq_sign_gate(void)
{
    int failures = 0;
    TEST("zcode_science: pq.v1 signing refuses bad keys, dirty slots and short buffers untouched") {
        uint8_t pk[ZS_PQ_PK], sk[ZS_PQ_SK], out[ZS_PQ_WIRE];
        ZS_PQ_RECEIPT receipt, bad;
        size_t out_len = 0x5a;
        ASSERT(zs_pq_secret_key(sk));
        memcpy(pk, sk + ZS_PQ_SK - ZS_PQ_PK, ZS_PQ_PK);
        zs_receipt_pq(&receipt, pk);
        memset(out, 0xa5, sizeof out);

        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      NULL, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &receipt, NULL, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &receipt, pk, NULL, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &receipt, pk, sk, NULL, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &receipt, pk, sk, out, ZS_PQ_WIRE, NULL),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &receipt, pk, sk, out, ZS_PQ_WIRE - 1, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &receipt, pk, sk, out, 0, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);

        /* Every field rule is a refusal before any signing work. */
        bad = receipt;
        bad.sample_count = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_LIMIT);
        bad = receipt;
        bad.metric_bps = 10001;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_LIMIT);
        bad = receipt;
        bad.outcome_code = VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_COUNT;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_OUTCOME);
        bad = receipt;
        zs_receipt_pq_slug(&bad, "Pair-Measure");
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_SLUG);
        bad = receipt;
        bad.receipt_flags = 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_FLAGS);
        bad = receipt;
        bad.recorded_at_unix = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_TIME_ORDER);
        bad = receipt;
        memset(bad.dataset_root, 0, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO);
        bad = receipt;
        memcpy(bad.result_root, bad.hypothesis_root, 32);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_ROOT_REUSED);

        /* Signing never edits a receipt, so a filled signature slot is
         * refused rather than overwritten. */
        bad = receipt;
        bad.signature[ZS_PQ_SIG - 1] = 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_SIGNATURE);

        /* The receipt, the public key and the secret key must name one key. */
        bad = receipt;
        bad.researcher_pk[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_KEY);
        bad = receipt;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &bad, zs_pq.researcher_b, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_KEY);
        sk[ZS_PQ_SK - 1] ^= 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &receipt, pk, sk, out, ZS_PQ_WIRE, &out_len),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_KEY);
        sk[ZS_PQ_SK - 1] ^= 1;
        memory_cleanse(sk, sizeof sk);

        /* No refusal above wrote anything anywhere. */
        ASSERT_EQ(out_len, 0x5a);
        ASSERT(zs_pq_all(out, sizeof out, 0xa5));
        PASS();
    } _test_next:;
    return failures;
}

/* A wire followed by a receipt inside one declared object: every interior
 * pointer in the alias test stays in bounds, and the capacity of a buffer can
 * be made to reach the receipt or stop short of it. */
struct zs_pq_ahead {
    uint8_t head[ZS_PQ_WIRE + 64];
    ZS_PQ_RECEIPT receipt;
};

union zs_pq_room {
    ZS_PQ_RECEIPT receipt;
    struct zs_pq_ahead ahead;
    uint8_t bytes[sizeof(struct zs_pq_ahead)];
};

static int test_zs_receipt_pq_sign_alias(void)
{
    int failures = 0;
    TEST("zcode_science: pq.v1 signing judges spans by their full declared length") {
        static union zs_pq_room plain, ahead;
        static ZS_PQ_RECEIPT snapshot;
        uint8_t pk[ZS_PQ_PK], keys_keep[ZS_PQ_PK + ZS_PQ_SK];
        alignas(size_t) uint8_t sk[ZS_PQ_SK];
        size_t out_len = 0x5a;
        const enum vcs_zcode_science_error alias =
            VCS_ZCODE_SCIENCE_ERR_RECEIPT_OVERLAP;
        ASSERT(zs_pq_secret_key(sk));
        memcpy(pk, sk + ZS_PQ_SK - ZS_PQ_PK, ZS_PQ_PK);
        memcpy(keys_keep, pk, ZS_PQ_PK);
        memcpy(keys_keep + ZS_PQ_PK, sk, ZS_PQ_SK);
        memset(&plain, 0, sizeof plain);
        memset(&ahead, 0, sizeof ahead);
        zs_receipt_pq(&plain.receipt, pk);
        zs_receipt_pq(&ahead.ahead.receipt, pk);
        memcpy(&snapshot, &ahead.ahead.receipt, sizeof snapshot);

        /* out is the receipt, starts inside it, or is a key. */
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &plain.receipt, pk, sk, plain.bytes, ZS_PQ_WIRE,
                      &out_len),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &plain.receipt, pk, sk, plain.bytes + 8, ZS_PQ_WIRE,
                      &out_len),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &ahead.ahead.receipt, pk, sk, sk, ZS_PQ_WIRE, &out_len),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &ahead.ahead.receipt, pk, sk, pk, ZS_PQ_WIRE, &out_len),
                  alias);
        /* The written wire stops short of the receipt; only the declared
         * capacity reaches it, or runs off the address space. */
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &ahead.ahead.receipt, pk, sk, ahead.ahead.head,
                      offsetof(struct zs_pq_ahead, receipt) + 1, &out_len),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &ahead.ahead.receipt, pk, sk, ahead.ahead.head, SIZE_MAX,
                      &out_len),
                  alias);
        /* out_len inside the receipt or the secret key. */
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &ahead.ahead.receipt, pk, sk, ahead.ahead.head,
                      offsetof(struct zs_pq_ahead, receipt),
                      (size_t *)(void *)ahead.ahead.receipt.hypothesis_root),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &ahead.ahead.receipt, pk, sk, ahead.ahead.head,
                      offsetof(struct zs_pq_ahead, receipt),
                      (size_t *)(void *)sk),
                  alias);
        /* A span that would run past the top of the address space is refused
         * before anything reads or writes it. */
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &plain.receipt, pk, sk,
                      (uint8_t *)(uintptr_t)(UINTPTR_MAX - 64), ZS_PQ_WIRE,
                      &out_len),
                  alias);
        /* No refusal above wrote anything anywhere. */
        ASSERT(memcmp(&plain.receipt, &snapshot, sizeof snapshot) == 0);
        ASSERT(memcmp(&ahead.ahead.receipt, &snapshot, sizeof snapshot) == 0);
        ASSERT(zs_pq_all(ahead.ahead.head, sizeof ahead.ahead.head, 0));
        ASSERT(memcmp(pk, keys_keep, ZS_PQ_PK) == 0);
        ASSERT(memcmp(sk, keys_keep + ZS_PQ_PK, ZS_PQ_SK) == 0);
        ASSERT_EQ(out_len, 0x5a);

        /* The one real signature in this test: the same out with a capacity
         * that stops short of the receipt is accepted. Padding never reaches
         * the wire, so a receipt whose padding is all 0xff signs to the
         * canonical bytes, and nothing lands past the reported length. */
        memset(&ahead.ahead.receipt, 0xff, sizeof ahead.ahead.receipt);
        zs_receipt_pq_fields(&ahead.ahead.receipt, pk);
        memset(ahead.ahead.receipt.signature, 0, ZS_PQ_SIG);
        memcpy(&snapshot, &ahead.ahead.receipt, sizeof snapshot);
        memset(ahead.ahead.head, 0xa5, sizeof ahead.ahead.head);
        out_len = 0x5a;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_sign(
                      &ahead.ahead.receipt, pk, sk, ahead.ahead.head,
                      offsetof(struct zs_pq_ahead, receipt), &out_len),
                  VCS_ZCODE_SCIENCE_OK);
        memory_cleanse(sk, sizeof sk);
        ASSERT_EQ(out_len, ZS_PQ_WIRE);
        ASSERT(zs_pq_fixtures());
        ASSERT(memcmp(ahead.ahead.head, zs_pq.wire, ZS_PQ_WIRE) == 0);
        ASSERT(zs_pq_all(ahead.ahead.head + ZS_PQ_WIRE,
                         sizeof ahead.ahead.head - ZS_PQ_WIRE, 0xa5));
        /* Signing never edits the receipt, padding included. */
        ASSERT(memcmp(&ahead.ahead.receipt, &snapshot, sizeof snapshot) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_receipt_pq_verify_refuses(void)
{
    int failures = 0;
    TEST("zcode_science: pq.v1 verification refuses each altered byte class before trusting it") {
        static union zs_pq_room ahead;
        static const struct {
            size_t at;
            uint8_t value;
            size_t len;
            enum vcs_zcode_science_error error;
        } fields[] = {
            {ZS_PQ_AT_COUNT, 0x00, 8, VCS_ZCODE_SCIENCE_ERR_LIMIT},
            {ZS_PQ_AT_METRIC + 1, 0x27, 1, VCS_ZCODE_SCIENCE_ERR_LIMIT},
            {ZS_PQ_AT_FLAGS, 0x01, 1, VCS_ZCODE_SCIENCE_ERR_RECEIPT_FLAGS},
            {ZS_PQ_AT_OUTCOME, 0x09, 1, VCS_ZCODE_SCIENCE_ERR_RECEIPT_OUTCOME},
            {ZS_PQ_AT_RECORDED + 7, 0xff, 1, VCS_ZCODE_SCIENCE_ERR_TIME_ORDER},
            {ZS_PQ_AT_SLUG, 'A', 1, VCS_ZCODE_SCIENCE_ERR_RECEIPT_SLUG},
            {ZS_PQ_AT_SLUG + 63, 'x', 1, VCS_ZCODE_SCIENCE_ERR_RECEIPT_SLUG},
            {ZS_PQ_AT_DATASET, 0x00, 32, VCS_ZCODE_SCIENCE_ERR_ROOT_ZERO},
            {ZS_PQ_AT_RESULT, 0x11, 32, VCS_ZCODE_SCIENCE_ERR_ROOT_REUSED},
            {ZS_PQ_AT_RESEARCHER, 0x00, 48, VCS_ZCODE_SCIENCE_ERR_PUBKEY_ZERO},
        };
        uint8_t *wire = ahead.ahead.head;
        ZS_PQ_RECEIPT *parsed = &ahead.ahead.receipt;
        const uint8_t *parsed_bytes = (const uint8_t *)parsed;
        uint8_t pk[ZS_PQ_PK], zero_pin[ZS_PQ_PK];
        const enum vcs_zcode_science_error alias =
            VCS_ZCODE_SCIENCE_ERR_RECEIPT_OVERLAP;
        ASSERT(zs_pq_public_key(pk));
        ASSERT(zs_pq_fixtures());
        memset(&ahead, 0xa5, sizeof ahead);
        memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
        memset(zero_pin, 0, sizeof zero_pin);

        /* NULL arguments change nothing. */
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      NULL, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, NULL),
                  VCS_ZCODE_SCIENCE_ERR_NULL);
        ASSERT(zs_pq_all(parsed_bytes, sizeof *parsed, 0xa5));
        /* Alias: wire, pin and out are pairwise disjoint, and a wrapping span
         * is refused unread. */
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      ahead.bytes, offsetof(struct zs_pq_ahead, receipt) + 1,
                      NULL, parsed),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, wire + ZS_PQ_AT_RESEARCHER, parsed),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, (const uint8_t *)parsed, parsed),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, (ZS_PQ_RECEIPT *)(void *)wire),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, SIZE_MAX, NULL, parsed),
                  alias);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      (const uint8_t *)(uintptr_t)1, SIZE_MAX, NULL, parsed),
                  alias);
        ASSERT(zs_pq_all(parsed_bytes, sizeof *parsed, 0xa5));
        /* Length is exact, and every later refusal leaves *out all zero. */
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE - 1, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE + 1, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, 0, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_SIZE);
        ASSERT(zs_pq_all(parsed_bytes, sizeof *parsed, 0));

        /* Header: magic, version, algorithm tag. */
        wire[0] ^= 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_WIRE_MAGIC);
        wire[0] ^= 1;
        wire[8] = 2;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_VERSION);
        wire[8] = 1;
        wire[9] = 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_VERSION);
        wire[9] = 0;
        wire[10] = ZCL_SLHDSA_ENV_SHAKE_256S;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_ALG);
        wire[10] = 0;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_ALG);
        wire[10] = ZCL_SLHDSA_ENV_SHAKE_192S;
        ASSERT(zs_pq_all(parsed_bytes, sizeof *parsed, 0));

        /* Fields are judged from the wire and refuse before the signature
         * is looked at, each with its own rule. */
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
            memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
            memset(wire + fields[i].at, fields[i].value, fields[i].len);
            ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                          wire, ZS_PQ_WIRE, NULL, parsed),
                      fields[i].error);
            ASSERT(zs_pq_all(parsed_bytes, sizeof *parsed, 0));
        }

        /* The researcher pin is compared first, so a wrong pin is reported
         * even when the signature is also wrong. */
        memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
        memset(wire + ZS_PQ_BODY, 0x5c, ZS_PQ_SIG);
        wire[ZS_PQ_AT_RESEARCHER] ^= 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, pk, parsed),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_PIN);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      zs_pq.wire, ZS_PQ_WIRE, zero_pin, parsed),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_PIN);
        pk[47] ^= 1;
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      zs_pq.wire, ZS_PQ_WIRE, pk, parsed),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_PIN);
        pk[47] ^= 1;
        ASSERT(zs_pq_all(parsed_bytes, sizeof *parsed, 0));

        /* A cleared or altered signature never passes. */
        memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
        memset(wire + ZS_PQ_BODY, 0, ZS_PQ_SIG);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_SIGNATURE);
        static const size_t signature_spots[] = {0, 1, 631, 8063, 16222, 16223};
        for (size_t i = 0;
             i < sizeof signature_spots / sizeof signature_spots[0]; i++) {
            memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
            wire[ZS_PQ_BODY + signature_spots[i]] ^= 0x80;
            ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                          wire, ZS_PQ_WIRE, NULL, parsed),
                      VCS_ZCODE_SCIENCE_ERR_SIGNATURE);
        }

        /* One researcher's signature never vouches for another's key. */
        memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
        memcpy(wire + ZS_PQ_AT_RESEARCHER, zs_pq.researcher_b, ZS_PQ_PK);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, parsed),
                  VCS_ZCODE_SCIENCE_ERR_SIGNATURE);

        /* Every byte of the body is bound: flipping any one of them, header
         * included, is refused and leaves *out all zero. */
        memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
        for (size_t at = 0; at < ZS_PQ_BODY; at++) {
            wire[at] ^= 1;
            bool refused = vcs_zcode_science_receipt_pq_verify(
                               wire, ZS_PQ_WIRE, NULL, parsed) !=
                           VCS_ZCODE_SCIENCE_OK;
            wire[at] ^= 1;
            ASSERT(refused);
            ASSERT(zs_pq_all(parsed_bytes, sizeof *parsed, 0));
        }
        ASSERT(memcmp(wire, zs_pq.wire, ZS_PQ_WIRE) == 0);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, pk, parsed),
                  VCS_ZCODE_SCIENCE_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zs_receipt_pq_researchers(void)
{
    int failures = 0;
    TEST("zcode_science: pq.v1 receipts of two researchers name one experiment by its roots") {
        uint8_t wire[ZS_PQ_WIRE], wrong[32], digest[32];
        char hash_hex[65], key_hex[2 * ZS_PQ_PK + 1];
        ZS_PQ_RECEIPT receipt, other, changed;
        ASSERT(zs_pq_fixtures());

        /* The second key comes from the public FIPS 205 keygen, and the wire
         * it signs is pinned the same way as the first. */
        zcl_hex_encode(zs_pq.researcher_b, ZS_PQ_PK, key_hex);
        ASSERT_STR_EQ(key_hex,
            "6b68696e6f6c6d62636061666764651a1b18191e1f1c1d12621c26d8dbd6ecaf"
            "070e7e20fffe6159082b9679ad410f16");
        zs_sha3(zs_pq.wire_b, ZS_PQ_WIRE, digest);
        zcl_hex_encode(digest, 32, hash_hex);
        ASSERT_STR_EQ(hash_hex,
            "d8318e1dbdf543e1be8ed3e677c06d3b4b494cd7e5069c39f51f2458faef78bf");

        memcpy(wire, zs_pq.wire, ZS_PQ_WIRE);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, zs_pq.researcher_b, &other),
                  VCS_ZCODE_SCIENCE_ERR_RECEIPT_PIN);
        memcpy(wire, zs_pq.wire_b, ZS_PQ_WIRE);
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      wire, ZS_PQ_WIRE, NULL, &other),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(memcmp(other.researcher_pk, zs_pq.researcher_b, ZS_PQ_PK) == 0);
        ASSERT(memcmp(other.signature, wire + ZS_PQ_BODY, ZS_PQ_SIG) == 0);

        /* matches_experiment compares the two roots that name an experiment. */
        ASSERT(vcs_zcode_science_receipt_pq_matches_experiment(
            &other, other.hypothesis_root, other.dataset_root));
        memcpy(wrong, other.hypothesis_root, 32);
        wrong[31] ^= 1;
        ASSERT(!vcs_zcode_science_receipt_pq_matches_experiment(
            &other, wrong, other.dataset_root));
        memcpy(wrong, other.dataset_root, 32);
        wrong[0] ^= 1;
        ASSERT(!vcs_zcode_science_receipt_pq_matches_experiment(
            &other, other.hypothesis_root, wrong));
        zs_root(wrong, 0);
        ASSERT(!vcs_zcode_science_receipt_pq_matches_experiment(
            &other, wrong, other.dataset_root));
        ASSERT(!vcs_zcode_science_receipt_pq_matches_experiment(
            &other, other.hypothesis_root, wrong));
        ASSERT(!vcs_zcode_science_receipt_pq_matches_experiment(
            NULL, other.hypothesis_root, other.dataset_root));
        ASSERT(!vcs_zcode_science_receipt_pq_matches_experiment(
            &other, NULL, other.dataset_root));
        ASSERT(!vcs_zcode_science_receipt_pq_matches_experiment(
            &other, other.hypothesis_root, NULL));

        /* The outcome, the slug and the researcher are not its name. */
        changed = other;
        changed.result_root[0] ^= 1;
        changed.outcome_code =
            VCS_ZCODE_SCIENCE_RECEIPT_OUTCOME_REFUTES_HYPOTHESIS;
        changed.experiment_slug[0] = 'x';
        ASSERT(vcs_zcode_science_receipt_pq_matches_experiment(
            &changed, other.hypothesis_root, other.dataset_root));
        ASSERT_EQ(vcs_zcode_science_receipt_pq_verify(
                      zs_pq.wire, ZS_PQ_WIRE, NULL, &receipt),
                  VCS_ZCODE_SCIENCE_OK);
        ASSERT(vcs_zcode_science_receipt_pq_matches_experiment(
            &receipt, other.hypothesis_root, other.dataset_root));
        PASS();
    } _test_next:;
    return failures;
}

int test_zcode_science(void)
{
    int failures = 0;
    failures += test_zs_study_codec();
    failures += test_zs_result_and_reproduction();
    failures += test_zs_findings();
    failures += test_zs_submission_window();
    failures += test_zs_curation_vote();
    failures += test_zs_fixed_actions();
    failures += test_zs_source_manifest_id_is_sha3();
    failures += test_zs_hardware_profile();
    failures += test_zs_benchmark_method();
    failures += test_zs_result_v2();
    failures += test_zs_wire_enum_values();
    failures += test_zs_relation_set_codec();
    failures += test_zs_statement_codec();
    failures += test_zs_vector_navigation_preregistration();
    failures += test_zs_receipt_pq_kat();
    failures += test_zs_receipt_pq_validate();
    failures += test_zs_receipt_pq_sign_gate();
    failures += test_zs_receipt_pq_sign_alias();
    failures += test_zs_receipt_pq_verify_refuses();
    failures += test_zs_receipt_pq_researchers();
    printf("=== zcode_science: %d failures ===\n", failures);
    return failures;
}
