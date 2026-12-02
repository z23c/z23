/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Tests for READY_FOR_ACCEPTANCE -> idempotent non-author review
 *          request bridge: duplicate delivery, restart retry, partial crash,
 *          stale source, runtime non-author claim exclusion, and retained
 *          human publication policy. */

#include "test/test_core.h"

#include "base/hex.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "config/boot_zcode_async_proof.h"
#include "config/c23_commons_build_profile.h"
#include "models/build_fabric.h"
#include "models/build_proof_event.h"
#include "models/database.h"
#include "platform/directory_compat.h"
#include "services/build_fabric_async.h"
#include "services/build_fabric_service.h"
#include "services/zcode_lane_service.h"
#include "vcs/build_action.h"
#include "vcs/build_artifact_manifest.h"
#include "vcs/package_build.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_dev.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void bfr_fill32(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0; i < 32u; i++)
        out[i] = (uint8_t)(tag ^ (uint8_t)(i * 13u + 7u));
}

static int bfr_sql_count(struct node_db *ndb, const char *sql)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(ndb->db, sql, -1, &st, NULL) != SQLITE_OK)
        return -1;
    int val = sqlite3_step(st) == SQLITE_ROW /* raw-sql-ok:test-readonly-count */
        ? sqlite3_column_int(st, 0) : -1;
    sqlite3_finalize(st);
    return val;
}

struct bfr_fixture {
    char dir[512];
    char db_path[640];
    struct node_db ndb;
    struct vcs_zcode_proof_policy_v1 policy;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    uint8_t policy_root[32];
    uint8_t task_root[32];
    uint8_t cand_root[32];
    char task_source_hex[65];
    char cand_source_hex[65];
    char author_hex[65];
    struct db_build_job job;
    struct db_build_action action;
    int64_t now;
};

static bool bfr_store_cas_bytes(const char *workspace, const uint8_t *wire,
                                size_t len, const uint8_t want_root[32])
{
    return vcs_object_put_addressed(workspace, want_root, wire, len);
}

static bool bfr_seed_cas_objects(struct bfr_fixture *fx, bool test_review_only)
{
    fx->policy.schema_version = VCS_ZCODE_DEV_VERSION;
    fx->policy.required_proofs = VCS_ZCODE_PROOF_COMPILE | VCS_ZCODE_PROOF_TEST |
                                 VCS_ZCODE_PROOF_REVIEW;
    fx->policy.minimum_compile_receipts = 1u;
    fx->policy.minimum_test_receipts = 1u;
    fx->policy.minimum_reviews = 1u;
    fx->policy.minimum_matching_receipts = 1u;
    fx->policy.flags = VCS_ZCODE_POLICY_INDEPENDENT_SIGNERS;
    fx->policy.maximum_proof_age_seconds = 3600u;

    if (test_review_only) {
        fx->policy.required_proofs = VCS_ZCODE_PROOF_TEST | VCS_ZCODE_PROOF_REVIEW;
        fx->policy.minimum_compile_receipts = 0;
    }

    uint8_t pol_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
    if (vcs_zcode_proof_policy_serialize(&fx->policy, pol_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_proof_policy_root(&fx->policy, fx->policy_root) != VCS_ZCODE_DEV_OK ||
        !bfr_store_cas_bytes(fx->dir, pol_wire, sizeof(pol_wire), fx->policy_root))
        return false;

    fx->task.schema_version = VCS_ZCODE_DEV_VERSION;
    bfr_fill32(fx->task.source_root, 0x11u);
    bfr_fill32(fx->task.dependency_lock_root, 0x12u);
    bfr_fill32(fx->task.toolchain_capsule_root, 0x13u);
    bfr_fill32(fx->task.write_scope_root, 0x14u);
    bfr_fill32(fx->task.acceptance_tests_root, 0x15u);
    memcpy(fx->task.proof_policy_root, fx->policy_root, 32u);
    bfr_fill32(fx->task.model_policy_root, 0x16u);
    bfr_fill32(fx->task.goal_root, 0x17u);
    fx->task.capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    fx->task.max_changed_files = 16u;
    fx->task.max_patch_bytes = 65536u;
    fx->task.max_context_bytes = 131072u;
    fx->task.max_cpu_seconds = 120u;
    fx->task.max_memory_bytes = UINT64_C(256) * 1024u * 1024u;
    fx->task.max_output_bytes = UINT64_C(16) * 1024u * 1024u;
    fx->task.expires_unix = fx->now + 3600;

    uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
    if (vcs_zcode_task_serialize(&fx->task, task_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_root(&fx->task, fx->task_root) != VCS_ZCODE_DEV_OK ||
        !bfr_store_cas_bytes(fx->dir, task_wire, sizeof(task_wire), fx->task_root))
        return false;

    fx->candidate.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(fx->candidate.task_root, fx->task_root, 32u);
    memcpy(fx->candidate.base_source_root, fx->task.source_root, 32u);
    bfr_fill32(fx->candidate.patch_root, 0x21u);
    bfr_fill32(fx->candidate.candidate_source_root, 0x22u);
    bfr_fill32(fx->candidate.adapter_policy_root, 0x23u);
    bfr_fill32(fx->candidate.author_pubkey, 0x24u);
    fx->candidate.sequence = 1u;
    fx->candidate.created_unix = fx->now - 10;

    uint8_t cand_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    if (vcs_zcode_candidate_serialize(&fx->candidate, cand_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_root(&fx->candidate, fx->cand_root) != VCS_ZCODE_DEV_OK ||
        !bfr_store_cas_bytes(fx->dir, cand_wire, sizeof(cand_wire), fx->cand_root))
        return false;

    zcl_hex_encode(fx->task.source_root, 32u, fx->task_source_hex);
    zcl_hex_encode(fx->candidate.candidate_source_root, 32u, fx->cand_source_hex);
    zcl_hex_encode(fx->candidate.author_pubkey, 32u, fx->author_hex);
    return true;
}

static bool bfr_seed_base_action(struct bfr_fixture *fx, uint64_t *rid_out)
{
    uint8_t flags[32], env[32], src_sha[32];
    bfr_fill32(src_sha, 0x30u);
    zcl_hex_encode(src_sha, 32u, fx->job.source_sha256);
    (void)snprintf(fx->job.source_cas_sha3, sizeof(fx->job.source_cas_sha3),
                   "%s", fx->cand_source_hex);
    zcl_hex_encode(fx->task.toolchain_capsule_root, 32u, fx->job.toolchain_sha3);
    (void)snprintf(fx->job.profile, sizeof(fx->job.profile), "dev");
    (void)snprintf(fx->job.state, sizeof(fx->job.state), "PLANNED");
    fx->job.created_at = fx->job.updated_at = fx->now;

    fx->action.sequence = 0;
    (void)snprintf(fx->action.kind, sizeof(fx->action.kind), "%s",
                   VCS_BUILD_ACTION_KIND_V1);
    (void)snprintf(fx->action.state, sizeof(fx->action.state), "SNAPSHOTTED");
    (void)snprintf(fx->action.input_root_sha3, sizeof(fx->action.input_root_sha3),
                   "%s", fx->cand_source_hex);
    zcl_hex_encode(fx->task_root, 32u, fx->action.task_root_sha3);
    zcl_hex_encode(fx->cand_root, 32u, fx->action.candidate_root_sha3);
    zcl_hex_encode(fx->policy_root, 32u, fx->action.proof_policy_root_sha3);
    (void)snprintf(fx->action.target, sizeof(fx->action.target), "%s",
                   VCS_BUILD_TARGET_V1);
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(fx->action.kind, flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(fx->action.kind, env))
        return false;
    zcl_hex_encode(flags, 32u, fx->action.flags_sha3);
    zcl_hex_encode(env, 32u, fx->action.environment_sha3);
    (void)snprintf(fx->action.virtual_workdir, sizeof(fx->action.virtual_workdir),
                   "%s", VCS_BUILD_VIRTUAL_ROOT_V1);
    (void)snprintf(fx->action.declared_outputs, sizeof(fx->action.declared_outputs),
                   "%s", VCS_BUILD_OUTPUT_V1);
    (void)snprintf(fx->action.resource_policy, sizeof(fx->action.resource_policy),
                   "%s", VCS_BUILD_RESOURCE_POLICY_V1);
    fx->action.created_at = fx->action.updated_at = fx->now;
    if (!build_fabric_action_id(&fx->job, &fx->action, fx->action.action_id).ok ||
        !build_fabric_job_id(&fx->job, fx->action.action_id, fx->job.job_id).ok)
        return false;
    (void)snprintf(fx->action.job_id, sizeof(fx->action.job_id), "%s",
                   fx->job.job_id);
    if (!build_fabric_plan(&fx->ndb, &fx->job, &fx->action).ok)
        return false;

    struct db_build_proof_event ev;
    bool created = false;
    if (!build_fabric_proof_request(&fx->ndb, fx->action.action_id, fx->dir, 0u,
                                    10, fx->now, &ev, &created).ok || !created)
        return false;
    *rid_out = ev.request_id;
    return true;
}

static bool bfr_seed_signed_test_receipt(struct bfr_fixture *fx, uint8_t tag)
{
    struct db_build_job job = fx->job;
    struct db_build_action action = fx->action;
    action.sequence = 8;
    (void)snprintf(action.kind, sizeof(action.kind), "%s", VCS_BUILD_ACTION_KIND_TEST_V1);
    const char *workdir, *output, *resource;
    if (!vcs_build_action_v1_descriptors(action.kind, &workdir, &output, &resource)) return false;
    (void)snprintf(action.virtual_workdir, sizeof(action.virtual_workdir), "%s", workdir);
    (void)snprintf(action.declared_outputs, sizeof(action.declared_outputs), "%s", output);
    (void)snprintf(action.resource_policy, sizeof(action.resource_policy), "%s", resource);
    uint8_t flags[32], env[32];
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(action.kind, flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(action.kind, env)) return false;
    zcl_hex_encode(flags, 32, action.flags_sha3);
    zcl_hex_encode(env, 32, action.environment_sha3);
    if (!build_fabric_action_id(&job, &action, action.action_id).ok ||
        !build_fabric_job_id(&job, action.action_id, job.job_id).ok) return false;
    (void)snprintf(action.job_id, sizeof(action.job_id), "%s", job.job_id);
    if (!db_build_job_save(&fx->ndb, &job) || !db_build_action_save(&fx->ndb, &action)) return false;
    uint8_t seed[32], pub[32], secret[64];
    bfr_fill32(seed, tag);
    ed25519_keypair(pub, secret, seed);
    struct db_build_worker worker = {0};
    zcl_hex_encode(pub, 32, worker.worker_id);
    zcl_hex_encode(pub, 32, worker.signer_pubkey);
    (void)snprintf(worker.capabilities, sizeof(worker.capabilities), "%s", action.kind);
    worker.approved = 1; worker.approved_at = fx->now - 20;
    worker.last_seen_at = fx->now - 10;
    if (!db_build_worker_save(&fx->ndb, &worker)) return false;
    struct vcs_zcode_work_receipt_v1 receipt = {0};
    receipt.schema_version = VCS_ZCODE_DEV_VERSION;
    receipt.work_kind = VCS_ZCODE_WORK_TEST;
    receipt.status = VCS_ZCODE_WORK_PASS;
    receipt.started_unix = fx->now - 10;
    receipt.finished_unix = fx->now - 5;
    memcpy(receipt.task_root, fx->task_root, 32);
    memcpy(receipt.candidate_root, fx->cand_root, 32);
    memcpy(receipt.proof_policy_root, fx->policy_root, 32);
    memcpy(receipt.toolchain_capsule_root, fx->task.toolchain_capsule_root, 32);
    if (!zcl_hex_decode_lower(action.action_id, receipt.action_root, 32) ||
        !zcl_hex_decode_lower(action.input_root_sha3, receipt.input_root, 32)) return false;
    bfr_fill32(receipt.output_root, 0x91); bfr_fill32(receipt.lease_id, tag);
    bfr_fill32(receipt.evidence_root, 0x93);
    bfr_fill32(receipt.confinement_root, 0x92);
    uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES], root[32];
    if (vcs_zcode_work_receipt_seal(&receipt, secret, pub) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_serialize(&receipt, wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_id(&receipt, root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(fx->dir, root, wire, sizeof(wire))) return false;
    struct db_build_receipt row = {0};
    zcl_hex_encode(root, 32, row.receipt_id);
    (void)snprintf(row.work_receipt_sha3, sizeof(row.work_receipt_sha3), "%s", row.receipt_id);
    (void)snprintf(row.action_id, sizeof(row.action_id), "%s", action.action_id);
    (void)snprintf(row.action_sha3, sizeof(row.action_sha3), "%s", action.action_id);
    (void)snprintf(row.job_id, sizeof(row.job_id), "%s", job.job_id);
    (void)snprintf(row.worker_id, sizeof(row.worker_id), "%s", worker.worker_id);
    zcl_hex_encode(receipt.lease_id, 32, row.lease_id);
    zcl_hex_encode(receipt.output_root, 32, row.output_sha3);
    zcl_hex_encode(receipt.signature, 64, row.signature);
    (void)snprintf(row.confinement, sizeof(row.confinement), "signed-test-fixture");
    (void)snprintf(row.trust_state, sizeof(row.trust_state), "REMOTE_OBSERVED");
    row.created_at = receipt.finished_unix;
    return db_build_receipt_save(&fx->ndb, &row);
}

static bool bfr_package_evidence(struct bfr_fixture *fx,
    const struct db_build_action *action, uint8_t manifest_root[32])
{
    struct vcs_package_build_receipt package;
    vcs_package_build_receipt_init(&package);
    memcpy(package.package_root, fx->candidate.candidate_source_root, 32);
    memcpy(package.recipe_root, fx->task.acceptance_tests_root, 32);
    memcpy(package.lock_root, fx->task.dependency_lock_root, 32);
    (void)snprintf(package.compiler_id, sizeof(package.compiler_id), "gcc");
    (void)snprintf(package.compiler_version, sizeof(package.compiler_version), "fixture");
    (void)snprintf(package.flags, sizeof(package.flags), "%s", ZCL_C23_COMMONS_BUILD_FLAGS_QUICK_V2);
    package.result_class = VCS_PACKAGE_BUILD_RESULT_TEST_PASS;
    package.isolation = VCS_PACKAGE_BUILD_ISOLATION_FULL; package.test_ran = true;
    uint8_t result_root[32]; bfr_fill32(result_root, 0xc1);
    if (vcs_package_build_add_output(&package, "bin/test", result_root, 1) != VCS_PACKAGE_BUILD_OK) return false;
    uint8_t *package_wire = NULL; size_t package_len = 0;
    if (vcs_package_build_serialize(&package, &package_wire, &package_len) != VCS_PACKAGE_BUILD_OK) return false;
    struct vcs_build_artifact_manifest_v1 manifest = {
        .total_bytes = package_len, .chunk_bytes = VCS_BUILD_ARTIFACT_CHUNK_BYTES, .chunk_count = 1,
    };
    if (!zcl_hex_decode_lower(action->action_id, manifest.action_sha3, 32)) { free(package_wire); return false; }
    sha3_256(package_wire, package_len, manifest.chunk_sha3[0]);
    bool stored = vcs_object_put_addressed(fx->dir, manifest.chunk_sha3[0], package_wire, package_len);
    free(package_wire);
    uint8_t manifest_wire[VCS_BUILD_ARTIFACT_WIRE_MAX]; size_t manifest_len = 0;
    if (!stored || !vcs_build_artifact_manifest_v1_root(&manifest, manifest_root) ||
        !vcs_build_artifact_manifest_v1_serialize(&manifest, manifest_wire, sizeof(manifest_wire), &manifest_len) ||
        !vcs_object_put_addressed(fx->dir, manifest_root, manifest_wire, manifest_len)) return false;
    return true;
}

static bool bfr_seed_approved_package(struct bfr_fixture *fx)
{
    struct db_build_job job = fx->job;
    struct db_build_action action = fx->action;
    action.sequence = 9;
    (void)snprintf(action.kind, sizeof(action.kind), "%s", VCS_BUILD_ACTION_KIND_PACKAGE_V1);
    const char *workdir, *output, *resource;
    if (!vcs_build_action_v1_descriptors(action.kind, &workdir, &output, &resource)) return false;
    (void)snprintf(action.virtual_workdir, sizeof(action.virtual_workdir), "%s", workdir);
    (void)snprintf(action.declared_outputs, sizeof(action.declared_outputs), "%s", output);
    (void)snprintf(action.resource_policy, sizeof(action.resource_policy), "%s", resource);
    uint8_t flags[32], env[32];
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(action.kind, flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(action.kind, env)) return false;
    zcl_hex_encode(flags, 32, action.flags_sha3);
    zcl_hex_encode(env, 32, action.environment_sha3);
    if (!build_fabric_action_id(&job, &action, action.action_id).ok ||
        !build_fabric_job_id(&job, action.action_id, job.job_id).ok) return false;
    (void)snprintf(action.job_id, sizeof(action.job_id), "%s", job.job_id);
    if (!db_build_job_save(&fx->ndb, &job) || !db_build_action_save(&fx->ndb, &action)) return false;
    uint8_t manifest_root[32];
    if (!bfr_package_evidence(fx, &action, manifest_root)) return false;
    uint8_t seed[32], pub[32], secret[64]; bfr_fill32(seed, 0x73); ed25519_keypair(pub, secret, seed);
    struct vcs_zcode_work_receipt_v1 work = {0};
    work.schema_version = VCS_ZCODE_DEV_VERSION; work.work_kind = VCS_ZCODE_WORK_BUILD;
    work.status = VCS_ZCODE_WORK_PASS; work.started_unix = fx->now - 10; work.finished_unix = fx->now - 5;
    memcpy(work.task_root, fx->task_root, 32); memcpy(work.candidate_root, fx->cand_root, 32);
    memcpy(work.proof_policy_root, fx->policy_root, 32);
    memcpy(work.toolchain_capsule_root, fx->task.toolchain_capsule_root, 32);
    if (!zcl_hex_decode_lower(action.action_id, work.action_root, 32)) return false;
    memcpy(work.output_root, manifest_root, 32);
    memcpy(work.evidence_root, manifest_root, 32); bfr_fill32(work.lease_id, 0xc2); bfr_fill32(work.confinement_root, 0xc3);
    if (!zcl_hex_decode_lower(action.input_root_sha3, work.input_root, 32)) return false;
    uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES], root[32];
    if (vcs_zcode_work_receipt_seal(&work, secret, pub) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_serialize(&work, wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_id(&work, root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(fx->dir, root, wire, sizeof(wire))) return false;
    struct db_build_receipt row = {0};
    zcl_hex_encode(root, 32, row.receipt_id); zcl_hex_encode(root, 32, row.work_receipt_sha3);
    (void)snprintf(row.action_id, sizeof(row.action_id), "%s", action.action_id);
    (void)snprintf(row.action_sha3, sizeof(row.action_sha3), "%s", action.action_id);
    (void)snprintf(row.job_id, sizeof(row.job_id), "%s", job.job_id);
    zcl_hex_encode(pub, 32, row.worker_id); zcl_hex_encode(work.lease_id, 32, row.lease_id);
    zcl_hex_encode(work.output_root, 32, row.output_sha3); zcl_hex_encode(work.signature, 64, row.signature);
    (void)snprintf(row.confinement, sizeof(row.confinement), "package-build-fixture");
    (void)snprintf(row.trust_state, sizeof(row.trust_state), "REMOTE_OBSERVED");
    row.created_at = work.finished_unix;
    return db_build_receipt_save(&fx->ndb, &row);
}

static bool bfr_advance_to_stage(struct bfr_fixture *fx, uint64_t rid,
                                 size_t stage_count)
{
    static const char *const k_states[] = {
        "PEER_DISCOVERED", "CONTEXT_READY", "RUNNING",
        "REMOTE_GREEN", "RECEIPT_VERIFIED", "REPRODUCED",
        "READY_FOR_ACCEPTANCE",
    };
    char ctx_hex[65], rec_hex[65];
    uint8_t ctx_root[32], rec_root[32];
    bfr_fill32(ctx_root, 0x41u);
    bfr_fill32(rec_root, 0x42u);
    zcl_hex_encode(ctx_root, 32u, ctx_hex);
    zcl_hex_encode(rec_root, 32u, rec_hex);
    if (stage_count > sizeof(k_states) / sizeof(k_states[0])) return false;
    for (size_t i = 0; i < stage_count; i++) {
        struct db_build_proof_event ev;
        const char *rec = i >= 3u ? rec_hex : NULL;
        if (!build_fabric_proof_transition(
                &fx->ndb, fx->action.action_id, k_states[i], 7u, rid,
                ctx_hex, rec, fx->now + 300, 10, fx->now + (int64_t)(i + 1u),
                &ev).ok)
            return false;
    }
    return true;
}

static bool bfr_fixture_setup_mode(struct bfr_fixture *fx, const char *tag,
                                   bool advance_to_ready, bool test_review_only)
{
    memset(fx, 0, sizeof(*fx));
    fx->now = 1700000500;
    test_make_tmpdir(fx->dir, sizeof(fx->dir), "bfr", tag);
    if (!fx->dir[0] || !vcs_object_store_init(fx->dir))
        return false;
    (void)snprintf(fx->db_path, sizeof(fx->db_path), "%s/node.db", fx->dir);
    uint64_t rid = 0u;
    if (!node_db_open(&fx->ndb, fx->db_path) ||
        !bfr_seed_cas_objects(fx, test_review_only) ||
        !bfr_seed_base_action(fx, &rid) ||
        !bfr_seed_signed_test_receipt(fx, 0x73) ||
        (!test_review_only && !bfr_seed_approved_package(fx)))
        return false;
    return !advance_to_ready || bfr_advance_to_stage(fx, rid, 7);
}

static bool bfr_fixture_setup(struct bfr_fixture *fx, const char *tag,
                              bool advance_to_ready)
{
    return bfr_fixture_setup_mode(fx, tag, advance_to_ready, false);
}

static void bfr_fixture_cleanup(struct bfr_fixture *fx)
{
    if (fx->ndb.open)
        node_db_close(&fx->ndb);
    if (fx->dir[0])
        test_rm_rf(fx->dir);
}

static void bfr_approve_reviewer(struct node_db *ndb, const char *worker_id,
                                 const char *signer_hex, int64_t now)
{
    struct db_build_worker w = {0};
    (void)snprintf(w.worker_id, sizeof(w.worker_id), "%s", worker_id);
    (void)snprintf(w.signer_pubkey, sizeof(w.signer_pubkey), "%s", signer_hex);
    (void)snprintf(w.capabilities, sizeof(w.capabilities), "%s",
                   VCS_BUILD_ACTION_KIND_REVIEW_V1);
    w.approved = 1;
    w.approved_at = now;
    w.expires_at = now + 7200;
    w.last_seen_at = now;
    (void)build_fabric_worker_approve(ndb, &w, now);
}

static int bfr_case_idempotent_duplicate_restart_and_policy(void)
{
    int failures = 0;
    TEST("review_bridge: READY_FOR_ACCEPTANCE idempotent across duplicate delivery and restart, retains human publication") {
        struct bfr_fixture fx;
        ASSERT(bfr_fixture_setup(&fx, "bfr_idemp", true));

        /* Simulate crash right after READY_FOR_ACCEPTANCE before bridging:
         * close/reopen DB and verify tick recovery emits the review request! */
        node_db_close(&fx.ndb);
        ASSERT(node_db_open(&fx.ndb, fx.db_path));

        char stale_src[65];
        uint8_t stale_bytes[32];
        bfr_fill32(stale_bytes, 0x88u);
        zcl_hex_encode(stale_bytes, 32u, stale_src);
        ASSERT_EQ(boot_zcode_async_proof_bridge_ready(
                      &fx.ndb, stale_src, fx.now + 9), 0u);
        ASSERT_EQ(boot_zcode_async_proof_bridge_ready(
                      &fx.ndb, fx.task_source_hex, fx.now + 10), 1u);
        /* Subsequent tick sees zero unbridged READY_FOR_ACCEPTANCE actions. */
        ASSERT_EQ(boot_zcode_async_proof_bridge_ready(
                      &fx.ndb, fx.task_source_hex, fx.now + 11), 0u);

        struct build_fabric_review_request r1, r2, r3;
        ASSERT(build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, fx.task_source_hex,
                   fx.now + 12, &r1).ok);
        ASSERT(!r1.created); /* already created by restart recovery tick */
        ASSERT(r1.human_publication_retained);
        ASSERT_STR_EQ(r1.base_action_id, fx.action.action_id);
        ASSERT_STR_EQ(r1.excluded_author_pubkey, fx.author_hex);
        ASSERT(strcmp(r1.review_action_id, fx.action.action_id) != 0);
        ASSERT(r1.review_request_id != 0u);

        struct db_build_action rev_action;
        ASSERT(db_build_action_find(&fx.ndb, r1.review_action_id, &rev_action));
        ASSERT_STR_EQ(rev_action.kind, VCS_BUILD_ACTION_KIND_REVIEW_V1);
        ASSERT_STR_EQ(rev_action.state, "QUEUED");

        /* A newly requested review must enter the bounded dispatch queue. */
        struct db_build_proof_event pending[8];
        ASSERT_EQ(db_build_proof_events_pending(&fx.ndb, pending, 8u), 1);
        ASSERT_STR_EQ(pending[0].action_id, r1.review_action_id);
        ASSERT_STR_EQ(pending[0].state, "REQUESTED");

        /* Retained human publication policy: zero lane receipts, zero review
         * receipts, no accepted-work created by the bridge. */
        ASSERT_EQ(bfr_sql_count(&fx.ndb, "SELECT count(*) FROM zcode_lane_receipts"), 0);
        ASSERT_EQ(bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_receipts"), 2);
        ASSERT_EQ(bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_receipts r JOIN build_actions a ON r.action_id=a.action_id WHERE a.kind='c23.review.v1'"), 0);
        struct zcode_accepted_work_status accepted;
        ASSERT(!zcode_accepted_work_find(
                   &fx.ndb, fx.dir, fx.cand_source_hex, fx.now + 12, false,
                   &accepted).ok);

        int jobs_after_1 = bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_jobs");
        int acts_after_1 = bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_actions");
        int evs_after_1 = bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_proof_events");

        /* Duplicate delivery: idempotent, created=false, zero duplicate rows. */
        ASSERT(build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, fx.task_source_hex,
                   fx.now + 15, &r2).ok);
        ASSERT(!r2.created);
        ASSERT_STR_EQ(r2.review_action_id, r1.review_action_id);
        ASSERT_STR_EQ(r2.review_job_id, r1.review_job_id);
        ASSERT_STR_EQ(r2.review_event_root, r1.review_event_root);
        ASSERT_EQ(bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_jobs"), jobs_after_1);
        ASSERT_EQ(bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_actions"), acts_after_1);
        ASSERT_EQ(bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_proof_events"), evs_after_1);

        /* Runtime non-author enforcement in build_fabric_claim:
         * candidate author CANNOT claim the review action; non-author CAN! */
        char author_wid[65], reviewer_wid[65], reviewer_pk[65];
        char lease_a[65], lease_b[65];
        uint8_t tmp[32];
        bfr_fill32(tmp, 0xA1u); zcl_hex_encode(tmp, 32u, author_wid);
        bfr_fill32(tmp, 0xA2u); zcl_hex_encode(tmp, 32u, reviewer_wid);
        bfr_fill32(tmp, 0xA3u); zcl_hex_encode(tmp, 32u, reviewer_pk);
        bfr_fill32(tmp, 0xA4u); zcl_hex_encode(tmp, 32u, lease_a);
        bfr_fill32(tmp, 0xA5u); zcl_hex_encode(tmp, 32u, lease_b);
        bfr_approve_reviewer(&fx.ndb, author_wid, fx.author_hex, fx.now + 16);
        bfr_approve_reviewer(&fx.ndb, reviewer_wid, reviewer_pk, fx.now + 16);

        struct db_build_action claimed_act = {0};
        bool claimed = false;
        ASSERT(build_fabric_claim(&fx.ndb, author_wid, lease_a, fx.now + 17,
                                  120, &claimed_act, &claimed).ok);
        ASSERT(!claimed); /* Author is physically blocked from self-review! */

        ASSERT(build_fabric_claim(&fx.ndb, reviewer_wid, lease_b, fx.now + 18,
                                  120, &claimed_act, &claimed).ok);
        ASSERT(claimed);
        ASSERT_STR_EQ(claimed_act.action_id, r1.review_action_id);

        /* Simulated partial-crash replay: delete the review REQUESTED event
         * while the review job is ALREADY in CLAIMED state, reopen DB, and
         * verify replay repairs REQUESTED without rewinding CLAIMED! */
        char del_sql[256];
        (void)snprintf(del_sql, sizeof(del_sql),
                       "DELETE FROM build_proof_events WHERE action_id='%s'",
                       r1.review_action_id);
        ASSERT(node_db_exec(&fx.ndb, del_sql));
        node_db_close(&fx.ndb);
        ASSERT(node_db_open(&fx.ndb, fx.db_path));

        ASSERT(build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, fx.task_source_hex,
                   fx.now + 20, &r3).ok);
        ASSERT(r3.created);
        ASSERT_STR_EQ(r3.review_action_id, r1.review_action_id);
        struct db_build_job after_replay;
        ASSERT(db_build_job_find(&fx.ndb, r1.review_job_id, &after_replay));
        ASSERT_STR_EQ(after_replay.state, "CLAIMED");

        struct db_build_proof_event requested;
        ASSERT(db_build_proof_event_requested(&fx.ndb, r1.review_action_id,
            r1.review_request_id, &requested));
        ASSERT(strlen(requested.context_root_sha3) == 64);
        uint8_t binding_root[32], base_root[32], *binding_wire = NULL;
        size_t binding_len = 0;
        ASSERT(zcl_hex_decode_lower(requested.context_root_sha3, binding_root, 32));
        ASSERT(zcl_hex_decode_lower(fx.action.action_id, base_root, 32));
        ASSERT_EQ(vcs_object_load_raw(fx.dir, binding_root, &binding_wire, &binding_len), 0);
        ASSERT_EQ(binding_len, 72);
        ASSERT(memcmp(binding_wire, "ZCRBND1\n", 8) == 0);
        ASSERT(memcmp(binding_wire + 8, base_root, 32) == 0);
        free(binding_wire);
        ASSERT(bfr_seed_signed_test_receipt(&fx, 0x74));
        ASSERT(!build_fabric_review_request_from_ready(&fx.ndb,
            fx.action.action_id, fx.task_source_hex, fx.now + 21, &r2).ok);
        struct db_build_proof_event unchanged;
        ASSERT(db_build_proof_event_requested(&fx.ndb, r1.review_action_id,
            r1.review_request_id, &unchanged));
        ASSERT_STR_EQ(unchanged.context_root_sha3, requested.context_root_sha3);

        const char *dispatch_states[] = { "PEER_DISCOVERED", "CONTEXT_READY", "RUNNING" };
        struct db_build_proof_event transitioned;
        for (size_t i = 0; i < sizeof(dispatch_states) / sizeof(dispatch_states[0]); i++) {
            ASSERT(build_fabric_proof_transition(&fx.ndb, r1.review_action_id,
                dispatch_states[i], 1, r1.review_request_id, NULL, NULL, 0, 0,
                fx.now + 22 + (int64_t)i, &transitioned).ok);
            ASSERT_EQ(db_build_proof_events_pending(&fx.ndb, pending, 8u), 1);
            ASSERT_STR_EQ(pending[0].state, dispatch_states[i]);
        }
        ASSERT(build_fabric_proof_transition(&fx.ndb, r1.review_action_id,
            "REMOTE_GREEN", 1, r1.review_request_id, NULL, fx.task_source_hex,
            0, 0, fx.now + 25, &transitioned).ok);
        ASSERT_EQ(db_build_proof_events_pending(&fx.ndb, pending, 8u), 0);
        ASSERT(build_fabric_proof_transition(&fx.ndb, r1.review_action_id,
            "RECEIPT_VERIFIED", 1, r1.review_request_id, NULL, NULL,
            0, 0, fx.now + 26, &transitioned).ok);
        ASSERT_EQ(db_build_proof_events_pending(&fx.ndb, pending, 8u), 0);

        bfr_fixture_cleanup(&fx);
        PASS();
    } _test_next:;
    return failures;
}

static int bfr_case_stale_source_nonready_and_superseded(void)
{
    int failures = 0;
    TEST("review_bridge: refuses non-ready, stale source, expired task, and superseded candidate") {
        struct bfr_fixture fx_not_ready;
        ASSERT(bfr_fixture_setup(&fx_not_ready, "bfr_notready", false));
        struct build_fabric_review_request out;
        memset(&out, 0xA5, sizeof(out));
        ASSERT(!build_fabric_review_request_from_ready(
                   &fx_not_ready.ndb, fx_not_ready.action.action_id,
                   fx_not_ready.task_source_hex, fx_not_ready.now + 10, &out).ok);
        ASSERT_EQ(out.review_action_id[0], '\0');
        ASSERT(!out.human_publication_retained);
        bfr_fixture_cleanup(&fx_not_ready);

        struct bfr_fixture fx;
        ASSERT(bfr_fixture_setup(&fx, "bfr_stale", true));

        /* Stale expected_base_source_root_sha3 fails closed with zero writes. */
        char stale_src[65];
        uint8_t stale_bytes[32];
        bfr_fill32(stale_bytes, 0x99u);
        zcl_hex_encode(stale_bytes, 32u, stale_src);
        int acts_before = bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_actions");
        ASSERT(!build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, stale_src, fx.now + 10, &out).ok);
        ASSERT_EQ(out.review_action_id[0], '\0');
        ASSERT_EQ(bfr_sql_count(&fx.ndb, "SELECT count(*) FROM build_actions"),
                  acts_before);

        /* Empty non-NULL expected_base_source_root_sha3 fails closed. */
        ASSERT(!build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, "", fx.now + 10, &out).ok);

        /* Expired task fails closed. */
        ASSERT(!build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, fx.task_source_hex,
                   fx.task.expires_unix + 1, &out).ok);

        /* Superseded base action fails closed. */
        struct db_build_proof_event latest, sup;
        ASSERT(db_build_proof_event_latest(&fx.ndb, fx.action.action_id, &latest));
        ASSERT(build_fabric_proof_transition(
                   &fx.ndb, fx.action.action_id, "SUPERSEDED", latest.peer_id,
                   latest.request_id, NULL, NULL, latest.deadline_at, 0,
                   fx.now + 12, &sup).ok);
        ASSERT(!build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, fx.task_source_hex,
                   fx.now + 15, &out).ok);
        ASSERT_EQ(out.review_action_id[0], '\0');

        bfr_fixture_cleanup(&fx);
        PASS();
    } _test_next:;
    return failures;
}

/* Create newer, unresolvable candidates without altering the valid fixture. */
static bool bfr_seed_unresolvable_ready(struct bfr_fixture *fx,
                                        const struct db_build_proof_event *base,
                                        unsigned index)
{
    struct db_build_action action = fx->action;
    struct db_build_proof_event event = *base;
    action.sequence = index + 100u;
    (void)snprintf(action.action_id, sizeof(action.action_id), "%064x", index + 1u);
    (void)snprintf(action.candidate_root_sha3, sizeof(action.candidate_root_sha3),
                   "%064x", index + 101u);
    (void)snprintf(action.task_root_sha3, sizeof(action.task_root_sha3),
                   "%064x", index + 201u);
    action.created_at = action.updated_at = fx->now + 100 + index;
    if (!db_build_action_save(&fx->ndb, &action)) return false;
    event.prior_event_root[0] = '\0';
    (void)snprintf(event.action_id, sizeof(event.action_id), "%s", action.action_id);
    (void)snprintf(event.task_root_sha3, sizeof(event.task_root_sha3),
                   "%s", action.task_root_sha3);
    (void)snprintf(event.candidate_root_sha3, sizeof(event.candidate_root_sha3),
                   "%s", action.candidate_root_sha3);
    event.request_id = 1000u + index;
    event.created_at = fx->now + 100 + index;
    return db_build_proof_event_root(&event, event.event_root) &&
           db_build_proof_event_save(&fx->ndb, &event);
}

static int bfr_case_fair_restart(void)
{
    int failures = 0;
    TEST("review_bridge: sixteen newer failures cannot starve an older ready job across restart") {
        struct bfr_fixture fx;
        ASSERT(bfr_fixture_setup(&fx, "bfr_fair_restart", true));
        struct db_build_proof_event valid;
        ASSERT(db_build_proof_event_latest(&fx.ndb, fx.action.action_id, &valid));
        for (unsigned i = 0; i < 16u; i++)
            ASSERT(bfr_seed_unresolvable_ready(&fx, &valid, i));
        ASSERT_EQ(bfr_sql_count(&fx.ndb,
            "SELECT count(*) FROM build_proof_events WHERE state='READY_FOR_ACCEPTANCE'"), 17);
        /* The valid job predates every failed one: descending LIMIT 16 misses it. */
        ASSERT_EQ(bfr_sql_count(&fx.ndb,
            "SELECT count(*) FROM (SELECT created_at FROM build_proof_events "
            "WHERE state='READY_FOR_ACCEPTANCE' ORDER BY created_at DESC LIMIT 16) "
            "WHERE created_at>1700000507"), 16);
        struct db_build_proof_event page[16];
        int count = db_build_proof_events_ready_needing_review(
            &fx.ndb, page, 16, valid.event_root);
        if (count == 0)
            count = db_build_proof_events_ready_needing_review(&fx.ndb, page, 16, "");
        ASSERT(count > 0);
        char expected_cursor[65];
        (void)snprintf(expected_cursor, sizeof(expected_cursor), "%s", page[count - 1].event_root);
        ASSERT(strcmp(expected_cursor, valid.event_root) != 0);
        ASSERT(node_db_state_set(&fx.ndb, "zcode_review_bridge_cursor_v1",
                                 valid.event_root, 64));
        ASSERT_EQ(boot_zcode_async_proof_bridge_ready(&fx.ndb, NULL, fx.now + 200), 0u);
        node_db_close(&fx.ndb);
        ASSERT(node_db_open(&fx.ndb, fx.db_path));
        char saved_cursor[65] = {0}; size_t saved_len = 0; bool present = false;
        ASSERT(node_db_state_read(&fx.ndb, "zcode_review_bridge_cursor_v1",
                                  saved_cursor, 64, &saved_len, &present));
        ASSERT(present && saved_len == 64);
        ASSERT_STR_EQ(saved_cursor, expected_cursor);
        size_t made = 0;
        for (int i = 0; i < 3; i++)
            made += boot_zcode_async_proof_bridge_ready(&fx.ndb, NULL, fx.now + 201 + i);
        ASSERT_EQ(made, 1u);
        ASSERT_EQ(bfr_sql_count(&fx.ndb,
            "SELECT count(*) FROM build_proof_events e JOIN build_actions a "
            "ON a.action_id=e.action_id WHERE a.kind='c23.review.v1' "
            "AND e.state='REQUESTED'"), 1);
        struct build_fabric_review_request review;
        ASSERT(build_fabric_review_request_from_ready(
                   &fx.ndb, fx.action.action_id, fx.task_source_hex,
                   fx.now + 210, &review).ok);
        ASSERT(!review.created);
        ASSERT_STR_EQ(review.excluded_author_pubkey, fx.author_hex);
        ASSERT(node_db_state_set(&fx.ndb, "zcode_review_bridge_cursor_v1", "bad", 3));
        ASSERT_EQ(boot_zcode_async_proof_bridge_ready(&fx.ndb, NULL, fx.now + 211), 0u);
        memset(saved_cursor, 0, sizeof(saved_cursor)); saved_len = 0; present = false;
        ASSERT(node_db_state_read(&fx.ndb, "zcode_review_bridge_cursor_v1",
                                  saved_cursor, 64, &saved_len, &present));
        ASSERT(present && saved_len == 64);
        ASSERT_EQ(bfr_sql_count(&fx.ndb,
            "SELECT count(*) FROM build_proof_events e JOIN build_actions a "
            "ON a.action_id=e.action_id WHERE a.kind='c23.review.v1' "
            "AND e.state='REQUESTED'"), 1);
        bfr_fixture_cleanup(&fx);
        PASS();
    } _test_next:;
    return failures;
}

static int bfr_case_no_verified_proof(void)
{
    int failures = 0;
    TEST("review_bridge: missing verified proof refuses issuance") {
        struct bfr_fixture fx;
        ASSERT(bfr_fixture_setup(&fx, "bfr_no_proof", true));
        uint8_t seed[32], pub[32], secret[64];
        char worker_id[65];
        bfr_fill32(seed, 0x73);
        ed25519_keypair(pub, secret, seed);
        zcl_hex_encode(pub, 32, worker_id);
        ASSERT(build_fabric_worker_revoke(&fx.ndb, worker_id, fx.now + 8).ok);
        struct build_fabric_review_request result;
        ASSERT(!build_fabric_review_request_from_ready(&fx.ndb,
            fx.action.action_id, fx.task_source_hex, fx.now + 9, &result).ok);
        ASSERT_EQ(bfr_sql_count(&fx.ndb,
            "SELECT count(*) FROM build_actions WHERE kind='c23.review.v1'"), 0);
        bfr_fixture_cleanup(&fx);
        struct bfr_fixture corrupt;
        ASSERT(bfr_fixture_setup(&corrupt, "bfr_bad_proof", true));
        struct db_build_receipt rows[2];
        ASSERT_EQ(db_build_candidate_receipts(&corrupt.ndb,
            corrupt.action.task_root_sha3, corrupt.action.candidate_root_sha3,
            corrupt.action.proof_policy_root_sha3, rows, 2), 2);
        uint8_t missing[32];
        bfr_fill32(missing, 0xfd);
        zcl_hex_encode(missing, 32, rows[0].work_receipt_sha3);
        ASSERT(db_build_receipt_save(&corrupt.ndb, &rows[0]));
        ASSERT(!build_fabric_review_request_from_ready(&corrupt.ndb,
            corrupt.action.action_id, corrupt.task_source_hex,
            corrupt.now + 9, &result).ok);
        ASSERT_EQ(bfr_sql_count(&corrupt.ndb,
            "SELECT count(*) FROM build_actions WHERE kind='c23.review.v1'"), 0);
        bfr_fixture_cleanup(&corrupt);
        PASS();
    } _test_next:;
    return failures;
}

static bool bfr_seed_approved_review(struct bfr_fixture *fx,
    const struct db_build_action *action, const char *proof_set)
{
    uint8_t seed[32], pub[32], secret[64];
    bfr_fill32(seed, 0x73); ed25519_keypair(pub, secret, seed);
    struct vcs_zcode_review_v1 review = {0};
    review.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(review.task_root, fx->task_root, 32);
    memcpy(review.candidate_root, fx->cand_root, 32);
    memcpy(review.proof_policy_root, fx->policy_root, 32);
    if (!zcl_hex_decode_lower(proof_set, review.proof_set_root, 32)) return false;
    bfr_fill32(review.findings_root, 0xb1);
    memcpy(review.reviewer_pubkey, pub, 32);
    review.verdict = VCS_ZCODE_REVIEW_APPROVE;
    review.sequence = 1; review.created_unix = fx->now - 3;
    uint8_t review_wire[VCS_ZCODE_REVIEW_WIRE_BYTES], review_root[32];
    if (vcs_zcode_review_serialize(&review, review_wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_review_root(&review, review_root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(fx->dir, review_root, review_wire, sizeof(review_wire)))
        return false;
    struct vcs_zcode_work_receipt_v1 work = {0};
    work.schema_version = VCS_ZCODE_DEV_VERSION;
    work.work_kind = VCS_ZCODE_WORK_REVIEW; work.status = VCS_ZCODE_WORK_PASS;
    work.started_unix = fx->now - 5; work.finished_unix = fx->now - 2;
    memcpy(work.task_root, fx->task_root, 32);
    memcpy(work.candidate_root, fx->cand_root, 32);
    memcpy(work.proof_policy_root, fx->policy_root, 32);
    memcpy(work.toolchain_capsule_root, fx->task.toolchain_capsule_root, 32);
    memcpy(work.output_root, review_root, 32);
    bfr_fill32(work.lease_id, 0xb2); bfr_fill32(work.evidence_root, 0xb3);
    bfr_fill32(work.confinement_root, 0xb4);
    if (!zcl_hex_decode_lower(action->action_id, work.action_root, 32) ||
        !zcl_hex_decode_lower(action->input_root_sha3, work.input_root, 32)) return false;
    uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES], root[32];
    if (vcs_zcode_work_receipt_seal(&work, secret, pub) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_serialize(&work, wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_id(&work, root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(fx->dir, root, wire, sizeof(wire))) return false;
    struct db_build_receipt row = {0};
    zcl_hex_encode(root, 32, row.receipt_id);
    zcl_hex_encode(root, 32, row.work_receipt_sha3);
    (void)snprintf(row.action_id, sizeof(row.action_id), "%s", action->action_id);
    (void)snprintf(row.action_sha3, sizeof(row.action_sha3), "%s", action->action_id);
    (void)snprintf(row.job_id, sizeof(row.job_id), "%s", action->job_id);
    zcl_hex_encode(pub, 32, row.worker_id);
    zcl_hex_encode(work.lease_id, 32, row.lease_id);
    zcl_hex_encode(work.output_root, 32, row.output_sha3);
    zcl_hex_encode(work.signature, 64, row.signature);
    (void)snprintf(row.confinement, sizeof(row.confinement), "signed-review-fixture");
    (void)snprintf(row.trust_state, sizeof(row.trust_state), "REMOTE_OBSERVED");
    row.created_at = work.finished_unix;
    return db_build_receipt_save(&fx->ndb, &row);
}

static int bfr_case_review_only_gap(void)
{
    int failures = 0;
    TEST("review_bridge: review request opens only after non-review proof passes") {
        struct bfr_fixture fx;
        ASSERT(bfr_fixture_setup_mode(&fx, "bfr_review_gap", false, true));
        uint64_t rid = build_fabric_proof_request_id(fx.action.action_id);
        ASSERT(bfr_advance_to_stage(&fx, rid, 5));
        struct build_fabric_proof_evaluation before = {0};
        ASSERT(build_fabric_proof_materialize(&fx.ndb, fx.dir, fx.action.action_id,
            fx.now + 9, &before).ok);
        ASSERT(before.non_review_satisfied);
        ASSERT(!before.review_satisfied);
        ASSERT(!before.policy_satisfied);
        struct build_fabric_review_request request, replay;
        ASSERT(build_fabric_review_request_from_ready(&fx.ndb, fx.action.action_id,
            fx.task_source_hex, fx.now + 9, &request).ok);
        ASSERT(request.created);
        ASSERT(build_fabric_review_request_from_ready(&fx.ndb, fx.action.action_id,
            fx.task_source_hex, fx.now + 10, &replay).ok);
        ASSERT(!replay.created);
        ASSERT_STR_EQ(request.review_event_root, replay.review_event_root);
        struct db_build_action review_action;
        ASSERT(db_build_action_find(&fx.ndb, request.review_action_id, &review_action));
        ASSERT(bfr_seed_approved_review(&fx, &review_action, before.proof_set_root_sha3));
        struct build_fabric_proof_evaluation after = {0};
        ASSERT(build_fabric_proof_evaluate_readonly(&fx.ndb, fx.dir, fx.action.action_id,
            fx.now + 11, &after).ok);
        ASSERT(after.non_review_satisfied);
        ASSERT(after.review_satisfied);
        ASSERT(after.policy_satisfied);
        bfr_fixture_cleanup(&fx);
        PASS();
    } _test_next:;
    return failures;
}

static int bfr_case_ready_revoked_proof(void)
{
    int failures = 0;
    TEST("review_bridge: READY refuses revoked non-review proof") {
        struct bfr_fixture fx;
        ASSERT(bfr_fixture_setup(&fx, "bfr_ready_revoked", true));
        uint8_t seed[32], pub[32], secret[64]; char worker_id[65];
        bfr_fill32(seed, 0x73); ed25519_keypair(pub, secret, seed);
        zcl_hex_encode(pub, 32, worker_id);
        ASSERT(build_fabric_worker_revoke(&fx.ndb, worker_id, fx.now + 8).ok);
        struct build_fabric_review_request request;
        ASSERT(!build_fabric_review_request_from_ready(&fx.ndb, fx.action.action_id,
            fx.task_source_hex, fx.now + 9, &request).ok);
        ASSERT_EQ(bfr_sql_count(&fx.ndb,
            "SELECT count(*) FROM build_actions WHERE kind='c23.review.v1'"), 0);
        bfr_fixture_cleanup(&fx);
        PASS();
    } _test_next:;
    return failures;
}

static int bfr_case_missing_non_review_proof(void)
{
    int failures = 0;
    TEST("review_bridge: missing non-review proof refuses early request") {
        struct bfr_fixture fx;
        ASSERT(bfr_fixture_setup_mode(&fx, "bfr_missing_nonreview", false, true));
        uint64_t rid = build_fabric_proof_request_id(fx.action.action_id);
        ASSERT(bfr_advance_to_stage(&fx, rid, 5));
        uint8_t seed[32], pub[32], secret[64]; char worker_id[65];
        bfr_fill32(seed, 0x73); ed25519_keypair(pub, secret, seed);
        zcl_hex_encode(pub, 32, worker_id);
        ASSERT(build_fabric_worker_revoke(&fx.ndb, worker_id, fx.now + 8).ok);
        struct build_fabric_review_request request;
        ASSERT(!build_fabric_review_request_from_ready(&fx.ndb, fx.action.action_id,
            fx.task_source_hex, fx.now + 9, &request).ok);
        ASSERT_EQ(bfr_sql_count(&fx.ndb,
            "SELECT count(*) FROM build_actions WHERE kind='c23.review.v1'"), 0);
        bfr_fixture_cleanup(&fx);
        PASS();
    } _test_next:;
    return failures;
}

int test_build_fabric_review_bridge_cases(void)
{
    int failures = 0;
    failures += bfr_case_ready_revoked_proof();
    failures += bfr_case_review_only_gap();
    failures += bfr_case_missing_non_review_proof();
    failures += bfr_case_no_verified_proof();
    failures += bfr_case_idempotent_duplicate_restart_and_policy();
    failures += bfr_case_fair_restart();
    failures += bfr_case_stale_source_nonready_and_superseded();
    return failures;
}
