/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Canonical package-proof closure for remote human review. */

#include "services/build_fabric_service.h"
#include "build_fabric_evidence_internal.h"
#include "base/hex.h"
#include "codec/cursor.h"
#include "crypto/sha3.h"
#include "util/safe_alloc.h"
#include "vcs/build_action.h"
#include "vcs/package_build.h"
#include "vcs/package_store.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_action_input.h"
#include "vcs/zcode_task_context.h"
#include "vcs/zcode_work_context.h"
#include "vcs/zcode_work_output.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* REVIEW context records use canonical roots and fixed descriptors, never
 * native database row bytes or sender approval flags. */
struct bf_review_record {
    struct db_build_job job;
    struct db_build_action action;
    struct db_build_receipt row;
    struct vcs_zcode_work_receipt_v1 receipt;
    uint8_t receipt_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
    uint8_t input_wire[VCS_ZCODE_PACKAGE_ACTION_INPUT_WIRE_BYTES];
    uint8_t *output;
    size_t output_len;
};

static bool bf_review_write_root(struct zcl_codec_writer *writer,
                                 const char *hex)
{
    uint8_t root[32];
    return zcl_hex_decode_lower(hex, root, sizeof(root)) &&
        zcl_codec_write_bytes(writer, root, sizeof(root));
}

static bool bf_review_write_record_roots(struct zcl_codec_writer *writer,
    const struct bf_review_record *r)
{
    return bf_review_write_root(writer, r->job.source_sha256) &&
        bf_review_write_root(writer, r->job.source_cas_sha3) &&
        bf_review_write_root(writer, r->job.toolchain_sha3) &&
        bf_review_write_root(writer, r->action.input_root_sha3) &&
        bf_review_write_root(writer, r->action.flags_sha3) &&
        bf_review_write_root(writer, r->action.environment_sha3);
}

static bool bf_review_write_record_body(struct zcl_codec_writer *writer,
    const struct bf_review_record *r, size_t profile_len)
{
    return zcl_codec_write_bytes(writer, r->input_wire, sizeof(r->input_wire)) &&
        zcl_codec_write_u8(writer, (uint8_t)profile_len) &&
        zcl_codec_write_bytes(writer, r->job.profile, profile_len) &&
        zcl_codec_write_bytes(writer, r->receipt_wire, sizeof(r->receipt_wire)) &&
        zcl_codec_write_u32le(writer, (uint32_t)r->output_len) &&
        zcl_codec_write_bytes(writer, r->output, r->output_len);
}

static bool bf_review_write_record(struct zcl_codec_writer *writer,
                                   const struct bf_review_record *r)
{
    size_t profile_len = strnlen(r->job.profile, sizeof(r->job.profile));
    size_t record_len = 8u + 6u * 32u + sizeof(r->input_wire) + 1u +
        profile_len + sizeof(r->receipt_wire) + 4u + r->output_len;
    return profile_len > 0 && profile_len <= UINT8_MAX &&
        r->action.sequence >= 0 && r->output_len > 0 &&
        r->output_len <= VCS_PACKAGE_BUILD_MAX_WIRE_BYTES &&
        record_len <= UINT32_MAX && zcl_codec_write_u8(writer, 1u) &&
        zcl_codec_write_u32le(writer, (uint32_t)record_len) &&
        zcl_codec_write_u64le(writer, (uint64_t)r->action.sequence) &&
        bf_review_write_record_roots(writer, r) &&
        bf_review_write_record_body(writer, r, profile_len);
}

static struct zcl_result bf_review_load_input(const char *workspace,
    struct bf_review_record *record)
{
    struct vcs_zcode_package_action_input_v1 input;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_zcode_proof_policy_v1 policy;
    uint8_t input_root[32], *input_wire = NULL;
    size_t input_len = 0;
    if (!build_fabric_evidence_load_proof_inputs(workspace, &record->action,
                              &task, &candidate, &policy).ok ||
        !zcl_hex_decode_lower(record->action.input_root_sha3, input_root, 32) ||
        vcs_zcode_package_action_input_load_cas(workspace, input_root,
            &task, &candidate, &input) != VCS_ZCODE_ACTION_INPUT_OK ||
        vcs_object_load_raw_readonly_bounded(workspace, input_root,
            sizeof(record->input_wire), &input_wire, &input_len) != 0 ||
        input_len != sizeof(record->input_wire)) {
        free(input_wire);
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_MISSING, "Review could not be prepared because its build inputs could not be read or verified. Fetch the build inputs again, then retry.");
    }
    memcpy(record->input_wire, input_wire, input_len);
    free(input_wire);
    return ZCL_OK;
}

static struct zcl_result bf_review_load_output(struct bf_review_record *record)
{
    struct vcs_package_store *store = vcs_package_store_global();
    struct vcs_package_store_status status;
    if (!store || !vcs_package_store_package_status(
            store, record->receipt.output_root, &status) || !status.complete ||
        status.total_bytes > VCS_PACKAGE_BUILD_MAX_WIRE_BYTES + 32u ||
        vcs_zcode_work_output_get(store, record->receipt.output_root,
            record->receipt.action_root, &record->output,
            &record->output_len) != VCS_ZCODE_WORK_OUTPUT_OK ||
        record->output_len > VCS_PACKAGE_BUILD_MAX_WIRE_BYTES) {
        free(record->output);
        record->output = NULL;
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_UNSUPPORTED, "Review could not be prepared because the build output is unavailable, incomplete, or unsupported. Fetch the output again and check that its format and size are supported.");
    }
    return ZCL_OK;
}

static struct zcl_result bf_review_load_record(struct node_db *ndb,
    const char *workspace, const struct db_build_receipt *row, int64_t now,
    struct bf_review_record *record)
{
    memset(record, 0, sizeof(*record));
    record->row = *row;
    if (!db_build_action_find(ndb, row->action_id, &record->action) ||
        !db_build_job_find(ndb, row->job_id, &record->job) ||
        strcmp(record->action.kind, VCS_BUILD_ACTION_KIND_PACKAGE_V1) != 0)
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_UNSUPPORTED, "review closure contains unsupported action");
    uint8_t root[32], *wire = NULL;
    size_t wire_len = 0;
    if (!zcl_hex_decode_lower(row->work_receipt_sha3, root, 32) ||
        vcs_object_load_raw_readonly_bounded(workspace, root,
            sizeof(record->receipt_wire), &wire, &wire_len) != 0 ||
        wire_len != sizeof(record->receipt_wire)) {
        free(wire);
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_MISSING, "review closure receipt is unavailable");
    }
    memcpy(record->receipt_wire, wire, wire_len);
    free(wire);
    struct build_fabric_receipt_facts facts;
    struct zcl_result result = build_fabric_receipt_facts(workspace,
        &record->action, &record->job, row, record->receipt_wire,
        sizeof(record->receipt_wire), now, &facts);
    if (!result.ok || !facts.eligible ||
        facts.receipt.work_kind == VCS_ZCODE_WORK_REVIEW ||
        facts.receipt.status != VCS_ZCODE_WORK_PASS)
        return ZCL_ERR(-1, "review closure receipt facts refused");
    record->receipt = facts.receipt;
    struct zcl_result input = bf_review_load_input(workspace, record);
    if (!input.ok) return input;
    return bf_review_load_output(record);
}

static const struct db_build_receipt *bf_review_find_row(
    const struct db_build_receipt *rows, size_t count, const uint8_t root[32])
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    const struct db_build_receipt *found = NULL;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(rows[i].work_receipt_sha3, hex) != 0) continue;
        if (found) return NULL;
        found = &rows[i];
    }
    return found;
}

static struct zcl_result bf_review_load_roots(const char *workspace,
    const struct db_build_action *base, const char *proof_set_root,
    uint8_t proof_root[32], uint8_t base_root[32],
    uint8_t roots[64][32], size_t *count)
{
    uint8_t checked[32];
    uint8_t *proof_wire = NULL;
    size_t proof_len = 0;
    bool valid = zcl_hex_decode_lower(proof_set_root, proof_root, 32) &&
        zcl_hex_decode_lower(base->action_id, base_root, 32) &&
        vcs_object_load_raw_readonly_bounded(workspace, proof_root,
            VCS_ZCODE_PROOF_SET_WIRE_MAX, &proof_wire, &proof_len) == 0 &&
        vcs_zcode_proof_set_parse(proof_wire, proof_len, roots, 64, count) ==
            VCS_ZCODE_DEV_OK && *count > 0 &&
        vcs_zcode_proof_set_root((const uint8_t (*)[32])roots, *count, checked) ==
            VCS_ZCODE_DEV_OK && memcmp(checked, proof_root, 32) == 0;
    free(proof_wire);
    if (!valid) return ZCL_ERR(-1, "review closure proof set unavailable");
    return ZCL_OK;
}

static struct zcl_result bf_review_load_goal(const char *workspace,
    const struct vcs_zcode_task_v1 *task, uint8_t **goal, size_t *goal_len)
{
    uint8_t goal_hash[32];
    *goal = NULL; *goal_len = 0;
    if (vcs_object_load_raw_readonly_bounded(workspace, task->goal_root,
            VCS_ZCODE_TASK_CONTEXT_GOAL_MAX, goal, goal_len) != 0 ||
        *goal_len == 0 || *goal_len > VCS_ZCODE_TASK_CONTEXT_GOAL_MAX ||
        memchr(*goal, 0, *goal_len) != NULL) {
        free(*goal); *goal = NULL;
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_MISSING,
                       "review goal is unavailable");
    }
    sha3_256(*goal, *goal_len, goal_hash);
    if (memcmp(goal_hash, task->goal_root, 32) != 0) {
        free(*goal); *goal = NULL;
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_INVALID,
                       "review goal root mismatch");
    }
    return ZCL_OK;
}

static bool bf_review_write_header(struct zcl_codec_writer *writer,
    uint64_t review_sequence, const uint8_t base_root[32],
    const uint8_t proof_root[32], const uint8_t *goal, size_t goal_len, size_t count)
{
    return zcl_codec_write_bytes(writer, VCS_ZCODE_WORK_REVIEW_MAGIC, 8) &&
        zcl_codec_write_u64le(writer, review_sequence) &&
        zcl_codec_write_bytes(writer, base_root, 32) &&
        zcl_codec_write_bytes(writer, proof_root, 32) &&
        zcl_codec_write_u16le(writer, (uint16_t)goal_len) &&
        zcl_codec_write_bytes(writer, goal, goal_len) &&
        zcl_codec_write_u32le(writer, (uint32_t)count);
}

static struct zcl_result bf_review_encode_closure(
    struct node_db *ndb, const char *workspace, const struct db_build_action *base,
    uint64_t review_sequence, int64_t now, size_t max_bytes,
    const uint8_t proof_root[32], const uint8_t base_root[32],
    const uint8_t roots[64][32], size_t count, uint8_t *goal, size_t goal_len,
    uint8_t **out, size_t *out_len)
{
    struct db_build_receipt rows[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS + 1u];
    int row_count = 0;
    struct zcl_result loaded = build_fabric_evidence_candidate_receipts_read(ndb, base, rows,
                                                           &row_count);
    if (!loaded.ok) { free(goal); return loaded; }
    uint8_t *wire = zcl_malloc(max_bytes, "build_fabric.review_closure");
    if (!wire) { free(goal); return ZCL_ERR(-1, "review closure allocation failed"); }
    struct zcl_codec_writer writer;
    zcl_codec_writer_init(&writer, wire, max_bytes);
    bool ok = bf_review_write_header(&writer, review_sequence, base_root,
                                     proof_root, goal, goal_len, count);
    free(goal);
    for (size_t i = 0; ok && i < count; i++) {
        const struct db_build_receipt *row = bf_review_find_row(
            rows, (size_t)row_count, roots[i]);
        struct bf_review_record record;
        if (!row) {
            free(wire);
            return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_MISSING,
                           "review closure receipt row unavailable");
        }
        struct zcl_result one = bf_review_load_record(
            ndb, workspace, row, now, &record);
        if (!one.ok) { free(wire); return one; }
        ok = bf_review_write_record(&writer, &record);
        free(record.output);
    }
    size_t written = 0;
    if (!ok || !zcl_codec_writer_finish(&writer, &written)) {
        free(wire);
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_LIMIT, "review closure unsupported or exceeds limit");
    }
    *out = wire;
    *out_len = written;
    return ZCL_OK;
}

static bool bf_review_export_args_valid(struct node_db *ndb, const char *workspace,
    const struct db_build_action *base, const char *proof_set_root,
    uint64_t review_sequence, size_t max_bytes, uint8_t **out, size_t *out_len)
{
    return ndb && workspace && base && proof_set_root && out && out_len &&
        base->sequence >= 0 && base->sequence != INT64_MAX &&
        review_sequence == (uint64_t)base->sequence + 1 &&
        max_bytes >= VCS_ZCODE_WORK_REVIEW_HEADER_BYTES + 4u &&
        max_bytes <= VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES;
}

struct zcl_result build_fabric_review_closure_export(
    struct node_db *ndb, const char *workspace,
    const struct db_build_action *base, const char *proof_set_root,
    uint64_t review_sequence, int64_t now, size_t max_bytes,
    uint8_t **out, size_t *out_len)
{
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!bf_review_export_args_valid(ndb, workspace, base, proof_set_root,
                                     review_sequence, max_bytes, out, out_len))
        return ZCL_ERR(-1, "review closure requires bounded exact inputs");
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_zcode_proof_policy_v1 policy;
    if (!build_fabric_evidence_load_proof_inputs(workspace, base, &task, &candidate, &policy).ok ||
        max_bytes > task.max_context_bytes)
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_LIMIT,
                       "review closure exceeds task context limit");
    struct build_fabric_proof_evaluation evaluation;
    struct zcl_result evaluated = build_fabric_proof_evaluate_readonly(
        ndb, workspace, base->action_id, now, &evaluation);
    if (!evaluated.ok || evaluation.review_receipts != 0 ||
        !evaluation.valid_receipts ||
        strcmp(evaluation.proof_set_root_sha3, proof_set_root) != 0)
        return ZCL_ERR(-1, "review closure proof evaluation mismatch");
    uint8_t proof_root[32], base_root[32], roots[64][32];
    size_t count = 0;
    struct zcl_result roots_result = bf_review_load_roots(
        workspace, base, proof_set_root, proof_root, base_root, roots, &count);
    if (!roots_result.ok) return roots_result;
    uint8_t *goal = NULL; size_t goal_len = 0;
    struct zcl_result goal_result = bf_review_load_goal(workspace, &task, &goal, &goal_len);
    if (!goal_result.ok) return goal_result;
    return bf_review_encode_closure(ndb, workspace, base, review_sequence, now,
        max_bytes, proof_root, base_root, (const uint8_t (*)[32])roots, count,
        goal, goal_len, out, out_len);
}

static bool bf_review_read_root(struct zcl_codec_reader *reader, char hex[65])
{
    uint8_t root[32];
    if (!zcl_codec_read_bytes(reader, root, sizeof(root))) return false;
    zcl_hex_encode(root, sizeof(root), hex);
    return true;
}

static bool bf_review_record_wire(struct zcl_codec_reader *reader,
    struct bf_review_record *record, uint64_t *sequence)
{
    uint8_t profile_len = 0;
    return zcl_codec_read_u64le(reader, sequence) && *sequence <= INT64_MAX &&
        bf_review_read_root(reader, record->job.source_sha256) &&
        bf_review_read_root(reader, record->job.source_cas_sha3) &&
        bf_review_read_root(reader, record->job.toolchain_sha3) &&
        bf_review_read_root(reader, record->action.input_root_sha3) &&
        bf_review_read_root(reader, record->action.flags_sha3) &&
        bf_review_read_root(reader, record->action.environment_sha3) &&
        zcl_codec_read_bytes(reader, record->input_wire, sizeof(record->input_wire)) &&
        zcl_codec_read_u8(reader, &profile_len) && profile_len > 0 &&
        profile_len <= BUILD_FABRIC_PROFILE_MAX &&
        zcl_codec_read_bytes(reader, record->job.profile, profile_len) &&
        memchr(record->job.profile, '\0', profile_len) == NULL &&
        zcl_codec_read_bytes(reader, record->receipt_wire, sizeof(record->receipt_wire));
}

static bool bf_review_record_fields(struct zcl_codec_reader *reader,
    const struct vcs_zcode_work_context_v1 *context,
    struct bf_review_record *record)
{
    memset(record, 0, sizeof(*record));
    uint64_t sequence = 0;
    uint8_t task_root[32], candidate_root[32];
    if (!bf_review_record_wire(reader, record, &sequence) ||
        vcs_zcode_task_root(&context->task, task_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_root(&context->candidate, candidate_root) != VCS_ZCODE_DEV_OK)
        return false;
    char source_hex[65], toolchain_hex[65], manifest_hex[65];
    zcl_hex_encode(context->candidate.candidate_source_root, 32, source_hex);
    zcl_hex_encode(context->task.toolchain_capsule_root, 32, toolchain_hex);
    zcl_hex_encode(context->source_sha256, 32, manifest_hex);
    if (strcmp(record->job.source_cas_sha3, source_hex) != 0 ||
        strcmp(record->job.toolchain_sha3, toolchain_hex) != 0 ||
        strcmp(record->job.source_sha256, manifest_hex) != 0)
        return false;
    record->action.sequence = (int64_t)sequence;
    (void)snprintf(record->action.kind, sizeof(record->action.kind), "%s",
                   VCS_BUILD_ACTION_KIND_PACKAGE_V1);
    (void)snprintf(record->action.target, sizeof(record->action.target), "%s",
                   VCS_BUILD_TARGET_V1);
    const char *workdir = NULL, *output = NULL, *resource = NULL;
    if (!vcs_build_action_v1_descriptors(record->action.kind, &workdir,
                                         &output, &resource))
        return false;
    (void)snprintf(record->action.virtual_workdir,
                   sizeof(record->action.virtual_workdir), "%s", workdir);
    (void)snprintf(record->action.declared_outputs,
                   sizeof(record->action.declared_outputs), "%s", output);
    (void)snprintf(record->action.resource_policy,
                   sizeof(record->action.resource_policy), "%s", resource);
    zcl_hex_encode(task_root, 32, record->action.task_root_sha3);
    zcl_hex_encode(candidate_root, 32, record->action.candidate_root_sha3);
    zcl_hex_encode(context->task.proof_policy_root, 32,
                   record->action.proof_policy_root_sha3);
    return true;
}

static bool bf_review_record_input(const char *workspace,
    const struct vcs_zcode_work_context_v1 *context,
    const struct bf_review_record *record)
{
    struct vcs_zcode_package_action_input_v1 input;
    uint8_t expected[32], actual[32], task_root[32], candidate_root[32];
    return zcl_hex_decode_lower(record->action.input_root_sha3, expected, 32) &&
        vcs_zcode_package_action_input_parse(record->input_wire,
            sizeof(record->input_wire), &input) == VCS_ZCODE_ACTION_INPUT_OK &&
        vcs_zcode_package_action_input_root(&input, actual) ==
            VCS_ZCODE_ACTION_INPUT_OK && memcmp(expected, actual, 32) == 0 &&
        vcs_zcode_task_root(&context->task, task_root) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(&context->candidate, candidate_root) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_package_action_input_validate_for_candidate(workspace,
            &context->task, &context->candidate, &input, task_root,
            candidate_root) == VCS_ZCODE_ACTION_INPUT_OK;
}

static bool bf_review_record_identity(struct bf_review_record *record)
{
    if (vcs_zcode_work_receipt_parse(record->receipt_wire,
            sizeof(record->receipt_wire), &record->receipt) != VCS_ZCODE_DEV_OK ||
        !build_fabric_action_id(&record->job, &record->action,
                                record->action.action_id).ok ||
        !build_fabric_job_id(&record->job, record->action.action_id,
                             record->job.job_id).ok)
        return false;
    uint8_t action_root[32], receipt_root[32];
    if (!zcl_hex_decode_lower(record->action.action_id, action_root, 32) ||
        memcmp(action_root, record->receipt.action_root, 32) != 0 ||
        vcs_zcode_work_receipt_id(&record->receipt, receipt_root) !=
            VCS_ZCODE_DEV_OK)
        return false;
    (void)snprintf(record->action.job_id, sizeof(record->action.job_id),
                   "%s", record->job.job_id);
    (void)snprintf(record->row.job_id, sizeof(record->row.job_id), "%s",
                   record->job.job_id);
    (void)snprintf(record->row.action_id, sizeof(record->row.action_id), "%s",
                   record->action.action_id);
    (void)snprintf(record->row.action_sha3, sizeof(record->row.action_sha3),
                   "%s", record->action.action_id);
    zcl_hex_encode(receipt_root, 32, record->row.work_receipt_sha3);
    zcl_hex_encode(record->receipt.lease_id, 32, record->row.lease_id);
    zcl_hex_encode(record->receipt.output_root, 32, record->row.output_sha3);
    zcl_hex_encode(record->receipt.signature, 64, record->row.signature);
    record->row.exit_status = record->receipt.exit_status;
    return true;
}

static bool bf_review_header_prefix(struct zcl_codec_reader *reader,
    const uint8_t expected_base[32], const uint8_t expected_proof[32],
    uint64_t expected_sequence, uint8_t proof[32])
{
    uint8_t magic[8], base[32]; uint64_t sequence = 0;
    return zcl_codec_read_bytes(reader, magic, sizeof(magic)) &&
        memcmp(magic, VCS_ZCODE_WORK_REVIEW_MAGIC, 8) == 0 &&
        zcl_codec_read_u64le(reader, &sequence) && sequence == expected_sequence &&
        zcl_codec_read_bytes(reader, base, 32) && memcmp(base, expected_base, 32) == 0 &&
        zcl_codec_read_bytes(reader, proof, 32) && memcmp(proof, expected_proof, 32) == 0;
}

static struct zcl_result bf_review_read_header(struct zcl_codec_reader *reader,
    const struct vcs_zcode_work_context_v1 *context,
    const uint8_t expected_base[32], const uint8_t expected_proof[32],
    uint64_t expected_sequence, struct build_fabric_review_summary *summary,
    uint8_t proof[32], uint32_t *count)
{
    uint16_t goal_len = 0;
    if (!bf_review_header_prefix(reader, expected_base, expected_proof,
                                 expected_sequence, proof))
        return ZCL_ERR(-1, "review closure header mismatch");
    if (!zcl_codec_read_u16le(reader, &goal_len) || goal_len == 0 ||
        goal_len > VCS_ZCODE_TASK_CONTEXT_GOAL_MAX ||
        !zcl_codec_read_bytes(reader, summary->goal, goal_len) ||
        memchr(summary->goal, 0, goal_len) != NULL ||
        !zcl_codec_read_u32le(reader, count) || *count == 0 ||
        *count > VCS_ZCODE_PROOF_SET_MAX_RECEIPTS)
        return ZCL_ERR(-1, "review closure header mismatch");
    uint8_t goal_hash[32];
    sha3_256((const uint8_t *)summary->goal, goal_len, goal_hash);
    if (memcmp(goal_hash, context->task.goal_root, 32) != 0)
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_INVALID, "review goal root mismatch");
    summary->goal_len = goal_len; summary->count = *count;
    return ZCL_OK;
}

static struct zcl_result bf_review_verify_payload(
    struct zcl_codec_reader *item, const char *workspace,
    const struct bf_review_record *record, int64_t now,
    struct build_fabric_receipt_facts *facts)
{
    uint32_t length = 0;
    if (!zcl_codec_read_u32le(item, &length) || length == 0 ||
        length > VCS_PACKAGE_BUILD_MAX_WIRE_BYTES)
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_LIMIT,
                       "review closure output length invalid");
    const uint8_t *payload = zcl_codec_take(item, length);
    if (!payload || !zcl_codec_reader_finish(item) ||
        !build_fabric_evidence_supplied_output_root(&record->receipt, payload, length).ok ||
        !build_fabric_evidence_receipt_facts(workspace, &record->action, &record->job,
            &record->row, record->receipt_wire, sizeof(record->receipt_wire),
            now, payload, length, facts).ok || !facts->eligible ||
        facts->receipt.work_kind == VCS_ZCODE_WORK_REVIEW ||
        facts->receipt.status != VCS_ZCODE_WORK_PASS)
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_INVALID,
                       "review closure receipt facts invalid");
    return ZCL_OK;
}

static struct zcl_result bf_review_read_one(struct zcl_codec_reader *reader,
    const char *workspace, const struct vcs_zcode_work_context_v1 *context,
    int64_t now, uint8_t root[32], struct build_fabric_review_fact *fact)
{
    uint8_t kind = 0;
    uint32_t record_len = 0;
    if (!zcl_codec_read_u8(reader, &kind) || kind != 1u ||
        !zcl_codec_read_u32le(reader, &record_len) || record_len == 0)
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_UNSUPPORTED,
                       "review closure record kind unsupported");
    const uint8_t *bytes = zcl_codec_take(reader, record_len);
    if (!bytes)
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_INVALID,
                       "review closure record truncated");
    struct zcl_codec_reader item;
    zcl_codec_reader_init(&item, bytes, record_len);
    struct bf_review_record record;
    if (!bf_review_record_fields(&item, context, &record) ||
        !bf_review_record_input(workspace, context, &record) ||
        !bf_review_record_identity(&record))
        return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_INVALID,
                       "review closure action binding invalid");
    struct build_fabric_receipt_facts facts;
    struct zcl_result checked = bf_review_verify_payload(&item, workspace, &record, now, &facts);
    if (!checked.ok) return checked;
    memcpy(root, facts.receipt_root, 32);
    memcpy(fact->receipt_root, facts.receipt_root, 32);
    memcpy(fact->signer_pubkey, facts.receipt.signer_pubkey, 32);
    memcpy(fact->output_root, facts.receipt.output_root, 32);
    fact->package_test_passed = facts.package_test_passed;
    fact->work_kind = facts.receipt.work_kind;
    fact->status = facts.receipt.status;
    return ZCL_OK;
}

static bool bf_review_inspect_args_valid(const char *workspace,
    const struct vcs_zcode_work_context_v1 *context, const uint8_t *expected_base,
    const uint8_t *expected_proof, int64_t now)
{
    return workspace && context && context->review_context && expected_base &&
        expected_proof && now > 0 &&
        context->review_context_len <= context->task.max_context_bytes;
}

static struct zcl_result bf_review_closure_inspect(
    const char *workspace, const struct vcs_zcode_work_context_v1 *context,
    const uint8_t expected_base[32], const uint8_t expected_proof[32],
    uint64_t expected_sequence, int64_t now,
    struct build_fabric_review_summary *out)
{
    if (!bf_review_inspect_args_valid(workspace, context, expected_base, expected_proof, now))
        return ZCL_ERR(-1, "review closure requires bounded exact inputs");
    struct build_fabric_review_summary summary = {0};
    if (out) memset(out, 0, sizeof(*out));
    struct zcl_codec_reader reader;
    zcl_codec_reader_init(&reader, context->review_context,
                          context->review_context_len);
    uint8_t proof[32], checked[32];
    uint8_t roots[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS][32];
    uint32_t count = 0;
    struct zcl_result header = bf_review_read_header(&reader, context, expected_base,
        expected_proof, expected_sequence, &summary, proof, &count);
    if (!header.ok) return header;
    for (uint32_t i = 0; i < count; i++) {
        struct zcl_result one = bf_review_read_one(&reader, workspace, context, now,
                                                    roots[i], &summary.facts[i]);
        if (!one.ok) return one;
        if (i > 0 && memcmp(roots[i - 1], roots[i], 32) >= 0)
            return ZCL_ERR(BUILD_FABRIC_REVIEW_CLOSURE_INVALID,
                           "review closure receipts not canonical");
    }
    if (!zcl_codec_reader_finish(&reader) ||
        vcs_zcode_proof_set_root((const uint8_t (*)[32])roots, count, checked) !=
            VCS_ZCODE_DEV_OK || memcmp(checked, proof, 32) != 0)
        return ZCL_ERR(-1, "review closure proof set mismatch");
    if (out) *out = summary;
    return ZCL_OK;
}

struct zcl_result build_fabric_review_closure_verify(
    const char *workspace, const struct vcs_zcode_work_context_v1 *context,
    const uint8_t expected_base[32], const uint8_t expected_proof[32],
    uint64_t expected_sequence, int64_t now)
{
    return bf_review_closure_inspect(workspace, context, expected_base,
                                    expected_proof, expected_sequence, now, NULL);
}

struct zcl_result build_fabric_review_closure_inspect(
    const char *workspace, const struct vcs_zcode_work_context_v1 *context,
    const uint8_t expected_base[32], const uint8_t expected_proof[32],
    uint64_t expected_sequence, int64_t now,
    struct build_fabric_review_summary *out)
{
    if (!out) return ZCL_ERR(-1, "review summary output is required");
    return bf_review_closure_inspect(workspace, context, expected_base,
                                    expected_proof, expected_sequence, now, out);
}
