/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded CAS-backed heuristic lifecycle state-machine projection. */
#include "vcs/zcode_heuristic_lifecycle.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_science.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct hl_node {
    struct vcs_zcode_science_statement_v1 statement;
    uint8_t predecessor_root[32];
    size_t predecessor;
    size_t child;
    uint8_t child_count;
    uint8_t relation_type;
    uint16_t relation_count;
};

static bool hl_bytes_nonzero(const uint8_t *bytes, size_t size)
{
    uint8_t any = 0;
    for (size_t i = 0; i < size; i++) any |= bytes[i];
    return any != 0;
}

static bool hl_root_nonzero(const uint8_t root[32])
{
    return hl_bytes_nonzero(root, 32u);
}

static bool hl_memory_overlaps(const void *left, size_t left_size,
                               const void *right, size_t right_size)
{
    uintptr_t l = (uintptr_t)left;
    uintptr_t r = (uintptr_t)right;
    if (l > UINTPTR_MAX - left_size || r > UINTPTR_MAX - right_size)
        return true;
    return l < r + right_size && r < l + left_size;
}

static enum vcs_zcode_attention_error hl_snapshot_check_statement_roots(
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    bool *anchor_found)
{
    for (size_t i = 0;
         i < VCS_ZCODE_HEURISTIC_LIFECYCLE_MAX_STATEMENTS; i++) {
        bool active = i < snapshot->statement_count;
        bool nonzero = hl_root_nonzero(snapshot->statement_roots[i]);
        if (active != nonzero) return VCS_ZCODE_ATTENTION_ROOT;
        if (!active) continue;
        if (i != 0 && memcmp(snapshot->statement_roots[i - 1u],
                             snapshot->statement_roots[i], 32) >= 0)
            return VCS_ZCODE_ATTENTION_ORDER;
        if (memcmp(snapshot->statement_roots[i],
                   snapshot->anchor_statement_root, 32) == 0)
            *anchor_found = true;
    }
    return VCS_ZCODE_ATTENTION_OK;
}

static enum vcs_zcode_attention_error hl_snapshot_validate(
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot)
{
    if (!snapshot) return VCS_ZCODE_ATTENTION_NULL;
    if (snapshot->schema_version !=
        VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_VERSION)
        return VCS_ZCODE_ATTENTION_VERSION;
    if (snapshot->statement_count >
        VCS_ZCODE_HEURISTIC_LIFECYCLE_MAX_STATEMENTS)
        return VCS_ZCODE_ATTENTION_COUNT;
    if (!hl_root_nonzero(snapshot->local_policy_root) ||
        !hl_root_nonzero(snapshot->expected_signer) ||
        !hl_root_nonzero(snapshot->heuristic_root))
        return VCS_ZCODE_ATTENTION_ROOT;

    bool anchor_found = false;
    enum vcs_zcode_attention_error error =
        hl_snapshot_check_statement_roots(snapshot, &anchor_found);
    if (error != VCS_ZCODE_ATTENTION_OK) return error;
    if (snapshot->statement_count == 0)
        return hl_root_nonzero(snapshot->anchor_statement_root)
            ? VCS_ZCODE_ATTENTION_BINDING : VCS_ZCODE_ATTENTION_OK;
    if (!hl_root_nonzero(snapshot->anchor_statement_root) || !anchor_found)
        return VCS_ZCODE_ATTENTION_BINDING;
    return VCS_ZCODE_ATTENTION_OK;
}

static void hl_snapshot_root(
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    uint8_t out[32])
{
    static const char domain[] =
        VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_DOMAIN;
    uint8_t count_le[2];
    zcl_write_u16_le(count_le, snapshot->statement_count);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, snapshot->local_policy_root, 32);
    sha3_256_write(&sha, snapshot->expected_signer, 32);
    sha3_256_write(&sha, snapshot->heuristic_root, 32);
    sha3_256_write(&sha, snapshot->anchor_statement_root, 32);
    sha3_256_write(&sha, count_le, sizeof(count_le));
    for (size_t i = 0; i < snapshot->statement_count; i++)
        sha3_256_write(&sha, snapshot->statement_roots[i], 32);
    sha3_256_finalize(&sha, out);
}

static bool hl_statement_load(
    const char *workspace, const uint8_t expected_root[32],
    const uint8_t expected_signer[32], const uint8_t heuristic_root[32],
    struct vcs_zcode_science_statement_v1 *out)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t checked_root[32];
    bool ok = vcs_object_load_raw_readonly_bounded(
            workspace, expected_root,
            VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES,
            &wire, &wire_len) == 0 &&
        wire_len == VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES &&
        vcs_zcode_science_statement_parse(wire, wire_len, out) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_root(out, checked_root) ==
            VCS_ZCODE_SCIENCE_OK &&
        memcmp(checked_root, expected_root, 32) == 0 &&
        vcs_zcode_science_statement_verify(out, expected_signer) ==
            VCS_ZCODE_SCIENCE_OK &&
        memcmp(out->subject_root, heuristic_root, 32) == 0;
    free(wire);
    if (!ok) memset(out, 0, sizeof(*out));
    return ok;
}

static bool hl_relations_load(
    const char *workspace,
    const struct vcs_zcode_science_statement_v1 *statement,
    struct vcs_zcode_science_relation_set_v1 *out)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t checked_root[32];
    bool ok = vcs_object_load_raw_readonly_bounded(
            workspace, statement->relations_root,
            VCS_ZCODE_SCIENCE_RELATION_SET_MAX_WIRE_BYTES,
            &wire, &wire_len) == 0 &&
        vcs_zcode_science_relation_set_parse(wire, wire_len, out) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_relation_set_root(out, checked_root) ==
            VCS_ZCODE_SCIENCE_OK &&
        memcmp(checked_root, statement->relations_root, 32) == 0 &&
        vcs_zcode_science_statement_validate_relations(statement, out) ==
            VCS_ZCODE_SCIENCE_OK;
    free(wire);
    if (!ok) memset(out, 0, sizeof(*out));
    return ok;
}

static size_t hl_find_root(
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    const uint8_t root[32])
{
    size_t low = 0, high = snapshot->statement_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2u;
        int cmp = memcmp(snapshot->statement_roots[middle], root, 32);
        if (cmp < 0) low = middle + 1u;
        else high = middle;
    }
    return low < snapshot->statement_count &&
           memcmp(snapshot->statement_roots[low], root, 32) == 0
        ? low : SIZE_MAX;
}

static uint8_t hl_relation_for_profile(uint8_t profile)
{
    switch (profile) {
    case VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION:
        return VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION;
    case VCS_ZCODE_SCIENCE_PROFILE_RETRACTION:
        return VCS_ZCODE_SCIENCE_RELATION_RETRACTION;
    default:
        return 0;
    }
}

static enum vcs_zcode_attention_error hl_fold_check_inputs(
    const char *workspace,
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report)
{
    if (!workspace || !snapshot || !report)
        return VCS_ZCODE_ATTENTION_NULL;
    size_t workspace_bytes = strlen(workspace) + 1u;
    if (hl_memory_overlaps(report, sizeof(*report), workspace,
                           workspace_bytes) ||
        hl_memory_overlaps(report, sizeof(*report), snapshot,
                           sizeof(*snapshot)))
        return VCS_ZCODE_ATTENTION_ALIAS;
    return hl_snapshot_validate(snapshot);
}

static bool hl_fold_load_nodes(
    const char *workspace,
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct hl_node *nodes)
{
    bool valid = true;
    for (size_t i = 0; valid && i < snapshot->statement_count; i++) {
        valid = hl_statement_load(
            workspace, snapshot->statement_roots[i],
            snapshot->expected_signer, snapshot->heuristic_root,
            &nodes[i].statement);
        if (!valid) break;
        struct vcs_zcode_science_relation_set_v1 relations;
        valid = hl_relations_load(workspace, &nodes[i].statement, &relations);
        if (!valid) break;
        nodes[i].predecessor = SIZE_MAX;
        nodes[i].child = SIZE_MAX;
        nodes[i].relation_count = relations.row_count;
        if (relations.row_count != 0) {
            nodes[i].relation_type = relations.rows[0].type;
            memcpy(nodes[i].predecessor_root,
                   relations.rows[0].statement_root, 32);
        }
    }
    return valid;
}

static bool hl_fold_link_predecessors(
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct hl_node *nodes, size_t anchor)
{
    bool valid = true;
    for (size_t i = 0; valid && i < snapshot->statement_count; i++) {
        if (i == anchor) continue;
        uint8_t expected_relation =
            hl_relation_for_profile(nodes[i].statement.profile);
        valid = expected_relation != 0 && nodes[i].relation_count == 1 &&
            nodes[i].relation_type == expected_relation &&
            memcmp(nodes[i].statement.predicate_body_root,
                   nodes[anchor].statement.predicate_body_root, 32) == 0 &&
            memcmp(nodes[i].statement.input_root,
                   nodes[anchor].statement.input_root, 32) == 0 &&
            memcmp(nodes[i].statement.activity_root,
                   nodes[anchor].statement.activity_root, 32) == 0;
        if (!valid) break;
        nodes[i].predecessor = hl_find_root(
            snapshot, nodes[i].predecessor_root);
        valid = nodes[i].predecessor != SIZE_MAX;
    }
    return valid;
}

static bool hl_fold_chain_is_ambiguous(
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct hl_node *nodes, size_t anchor)
{
    bool ambiguous = false;
    for (size_t i = 0; i < snapshot->statement_count; i++) {
        if (i == anchor) continue;
        size_t predecessor = nodes[i].predecessor;
        nodes[predecessor].child_count++;
        if (nodes[predecessor].child_count == 1u)
            nodes[predecessor].child = i;
        else
            ambiguous = true;
    }
    bool visited[VCS_ZCODE_HEURISTIC_LIFECYCLE_MAX_STATEMENTS] = {false};
    size_t current = anchor, visited_count = 0;
    while (!ambiguous && current != SIZE_MAX && !visited[current]) {
        visited[current] = true;
        visited_count++;
        current = nodes[current].child;
    }
    if (current != SIZE_MAX || visited_count != snapshot->statement_count)
        ambiguous = true;
    return ambiguous;
}

static void hl_fold_set_head_status(
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    const struct hl_node *nodes, size_t anchor,
    struct vcs_zcode_heuristic_lifecycle_report *result)
{
    size_t head = anchor;
    while (nodes[head].child != SIZE_MAX) head = nodes[head].child;
    memcpy(result->head_statement_root,
           snapshot->statement_roots[head], 32);
    switch (nodes[head].statement.profile) {
    case VCS_ZCODE_SCIENCE_PROFILE_RESULT:
    case VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION:
        result->status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED;
        break;
    case VCS_ZCODE_SCIENCE_PROFILE_RETRACTION:
        result->status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETIRED;
        break;
    default:
        break;
    }
}

enum vcs_zcode_attention_error vcs_zcode_heuristic_lifecycle_fold(
    const char *workspace,
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report)
{
    enum vcs_zcode_attention_error error =
        hl_fold_check_inputs(workspace, snapshot, report);
    if (error != VCS_ZCODE_ATTENTION_OK) return error;

    struct vcs_zcode_heuristic_lifecycle_report result = {0};
    result.status = VCS_ZCODE_HEURISTIC_LIFECYCLE_UNDETERMINED;
    hl_snapshot_root(snapshot, result.snapshot_root);
    if (snapshot->statement_count == 0) {
        result.complete = true;
        result.reason = VCS_ZCODE_HEURISTIC_LIFECYCLE_REASON_EMPTY;
        *report = result;
        return VCS_ZCODE_ATTENTION_OK;
    }

    struct hl_node *nodes = zcl_calloc(
        snapshot->statement_count, sizeof(*nodes), "heuristic_lifecycle");
    if (!nodes) return VCS_ZCODE_ATTENTION_CAS;
    size_t anchor = hl_find_root(snapshot, snapshot->anchor_statement_root);
    bool valid = anchor != SIZE_MAX;
    valid = valid && hl_fold_load_nodes(workspace, snapshot, nodes);
    if (!valid) {
        free(nodes);
        return VCS_ZCODE_ATTENTION_EVIDENCE;
    }

    valid = nodes[anchor].statement.profile ==
            VCS_ZCODE_SCIENCE_PROFILE_RESULT &&
        nodes[anchor].relation_count == 0;
    valid = valid && hl_fold_link_predecessors(snapshot, nodes, anchor);
    if (!valid) {
        free(nodes);
        return VCS_ZCODE_ATTENTION_EVIDENCE;
    }

    bool ambiguous = hl_fold_chain_is_ambiguous(snapshot, nodes, anchor);

    result.validated_count = snapshot->statement_count;
    result.complete = true;
    if (ambiguous) {
        result.reason = VCS_ZCODE_HEURISTIC_LIFECYCLE_REASON_AMBIGUOUS;
    } else {
        hl_fold_set_head_status(snapshot, nodes, anchor, &result);
    }
    free(nodes);
    *report = result;
    return VCS_ZCODE_ATTENTION_OK;
}

/* ── Signed lifecycle proof, pq.v1 ───────────────────────────────────── */

enum {
    HL_PQ_ROOT = ZCODE_HEURISTIC_LIFECYCLE_PQ_ROOT_BYTES,
    HL_PQ_PK = ZCODE_HEURISTIC_LIFECYCLE_PQ_PK_BYTES,
    HL_PQ_SK = ZCODE_HEURISTIC_LIFECYCLE_PQ_SK_BYTES,
    HL_PQ_SIG = ZCODE_HEURISTIC_LIFECYCLE_PQ_SIG_BYTES,
    HL_PQ_SLUG = ZCODE_HEURISTIC_LIFECYCLE_PQ_SLUG_BYTES,
    HL_PQ_BODY = ZCODE_HEURISTIC_LIFECYCLE_PQ_BODY_BYTES,
    HL_PQ_WIRE = ZCODE_HEURISTIC_LIFECYCLE_PQ_WIRE_BYTES,
    HL_PQ_AT_VERSION = ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC_BYTES,
    HL_PQ_AT_ALG = HL_PQ_AT_VERSION + 1u,
    HL_PQ_AT_HEURISTIC_ROOT = HL_PQ_AT_ALG + 1u,
    HL_PQ_AT_EVIDENCE_ROOT = HL_PQ_AT_HEURISTIC_ROOT + HL_PQ_ROOT,
    HL_PQ_AT_PARENT_ROOT = HL_PQ_AT_EVIDENCE_ROOT + HL_PQ_ROOT,
    HL_PQ_AT_STEWARD_PK = HL_PQ_AT_PARENT_ROOT + HL_PQ_ROOT,
    HL_PQ_AT_TRANSITIONED_AT = HL_PQ_AT_STEWARD_PK + HL_PQ_PK,
    HL_PQ_AT_FROM_STAGE = HL_PQ_AT_TRANSITIONED_AT + 8u,
    HL_PQ_AT_TO_STAGE = HL_PQ_AT_FROM_STAGE + 1u,
    HL_PQ_AT_TRIAL_COUNT = HL_PQ_AT_TO_STAGE + 1u,
    HL_PQ_AT_LIFECYCLE_FLAGS = HL_PQ_AT_TRIAL_COUNT + 4u,
    HL_PQ_AT_HEURISTIC_SLUG = HL_PQ_AT_LIFECYCLE_FLAGS + 4u,
    HL_PQ_AT_SIGNATURE = HL_PQ_AT_HEURISTIC_SLUG + HL_PQ_SLUG,
};

_Static_assert(HL_PQ_BODY == 235u, "heuristic lifecycle pq.v1 body offsets");
_Static_assert(HL_PQ_WIRE == 16459u, "heuristic lifecycle pq.v1 wire offsets");
_Static_assert(HL_PQ_AT_SIGNATURE == HL_PQ_BODY,
               "heuristic lifecycle pq.v1 body has no spare byte");

struct hl_pq_span {
    const void *base;
    size_t bytes;
};

/* A span of zero bytes shares nothing with any other. */
static bool hl_pq_spans_alias(const struct hl_pq_span *spans, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if ((uintptr_t)spans[i].base > UINTPTR_MAX - spans[i].bytes)
            return true;
        for (size_t j = i + 1u; j < count; j++)
            if (spans[i].bytes != 0 && spans[j].bytes != 0 &&
                hl_memory_overlaps(spans[i].base, spans[i].bytes,
                                   spans[j].base, spans[j].bytes))
                return true;
    }
    return false;
}

static bool hl_pq_slug_byte(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-';
}

static bool hl_pq_slug_valid(const uint8_t slug[HL_PQ_SLUG])
{
    size_t end = 0;
    while (end < HL_PQ_SLUG && slug[end] != 0 && hl_pq_slug_byte(slug[end]))
        end++;
    if (end == 0 || end == HL_PQ_SLUG) return false;
    for (size_t i = end; i < HL_PQ_SLUG; i++)
        if (slug[i] != 0) return false;
    return true;
}

static bool hl_pq_stage_known(uint8_t stage)
{
    return stage >= ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_PROPOSED &&
           stage < ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_COUNT;
}

static bool hl_pq_transition_known(uint8_t from_stage, uint8_t to_stage)
{
    return from_stage != to_stage && hl_pq_stage_known(from_stage) &&
           hl_pq_stage_known(to_stage);
}

/* One rule set for both directions, so sign can never emit what verify
 * refuses, nor the reverse. */
static enum zcode_heuristic_lifecycle_pq_error hl_pq_fields_check(
    const struct zcode_heuristic_lifecycle_pq *proof)
{
    if (!hl_root_nonzero(proof->heuristic_root) ||
        !hl_root_nonzero(proof->evidence_root) ||
        !hl_bytes_nonzero(proof->steward_pk, HL_PQ_PK) ||
        proof->transitioned_at_unix == 0)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_FIELD_ERROR;
    if (!hl_pq_transition_known(proof->from_stage, proof->to_stage))
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_ERROR;
    if (proof->trial_count == 0)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_TRIAL_ERROR;
    if (proof->lifecycle_flags &
        ~(uint32_t)ZCODE_HEURISTIC_LIFECYCLE_PQ_KNOWN_FLAGS)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_ERROR;
    return hl_pq_slug_valid((const uint8_t *)proof->heuristic_slug)
        ? ZCODE_HEURISTIC_LIFECYCLE_PQ_OK
        : ZCODE_HEURISTIC_LIFECYCLE_PQ_SLUG_ERROR;
}

static void hl_pq_body_encode(uint8_t body[HL_PQ_BODY],
                              const struct zcode_heuristic_lifecycle_pq *proof)
{
    /* Signed bytes: every one of them is written below, and the layout
     * asserts leave no spare byte that could stay unset. */
    memcpy(body, ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC,
           ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC_BYTES);
    body[HL_PQ_AT_VERSION] = ZCODE_HEURISTIC_LIFECYCLE_PQ_VERSION;
    body[HL_PQ_AT_ALG] = ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG;
    memcpy(body + HL_PQ_AT_HEURISTIC_ROOT, proof->heuristic_root, HL_PQ_ROOT);
    memcpy(body + HL_PQ_AT_EVIDENCE_ROOT, proof->evidence_root, HL_PQ_ROOT);
    memcpy(body + HL_PQ_AT_PARENT_ROOT, proof->parent_root, HL_PQ_ROOT);
    memcpy(body + HL_PQ_AT_STEWARD_PK, proof->steward_pk, HL_PQ_PK);
    zcl_write_u64_le(body + HL_PQ_AT_TRANSITIONED_AT,
                     proof->transitioned_at_unix);
    body[HL_PQ_AT_FROM_STAGE] = proof->from_stage;
    body[HL_PQ_AT_TO_STAGE] = proof->to_stage;
    zcl_write_u32_le(body + HL_PQ_AT_TRIAL_COUNT, proof->trial_count);
    zcl_write_u32_le(body + HL_PQ_AT_LIFECYCLE_FLAGS, proof->lifecycle_flags);
    memcpy(body + HL_PQ_AT_HEURISTIC_SLUG, proof->heuristic_slug, HL_PQ_SLUG);
}

/* The caller zeroed proof; the signature field is left to the verifier. */
static void hl_pq_body_decode(struct zcode_heuristic_lifecycle_pq *proof,
                              const uint8_t *body)
{
    memcpy(proof->heuristic_root, body + HL_PQ_AT_HEURISTIC_ROOT, HL_PQ_ROOT);
    memcpy(proof->evidence_root, body + HL_PQ_AT_EVIDENCE_ROOT, HL_PQ_ROOT);
    memcpy(proof->parent_root, body + HL_PQ_AT_PARENT_ROOT, HL_PQ_ROOT);
    memcpy(proof->steward_pk, body + HL_PQ_AT_STEWARD_PK, HL_PQ_PK);
    proof->transitioned_at_unix =
        zcl_read_u64_le(body + HL_PQ_AT_TRANSITIONED_AT);
    proof->from_stage = body[HL_PQ_AT_FROM_STAGE];
    proof->to_stage = body[HL_PQ_AT_TO_STAGE];
    proof->trial_count = zcl_read_u32_le(body + HL_PQ_AT_TRIAL_COUNT);
    proof->lifecycle_flags = zcl_read_u32_le(body + HL_PQ_AT_LIFECYCLE_FLAGS);
    memcpy(proof->heuristic_slug, body + HL_PQ_AT_HEURISTIC_SLUG, HL_PQ_SLUG);
}

/* Everything that must hold before any sign input is read. */
static enum zcode_heuristic_lifecycle_pq_error hl_pq_sign_inputs_check(
    const struct zcode_heuristic_lifecycle_pq *proof,
    const uint8_t steward_pk[HL_PQ_PK], const uint8_t steward_sk[HL_PQ_SK],
    const uint8_t *out, size_t out_cap, const size_t *out_len)
{
    if (!proof || !steward_pk || !steward_sk || !out || !out_len)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_ARGUMENT_ERROR;
    const struct hl_pq_span spans[] = {
        {proof, sizeof *proof},
        {steward_pk, HL_PQ_PK},
        {steward_sk, HL_PQ_SK},
        {out, out_cap},
        {out_len, sizeof *out_len},
    };
    if (hl_pq_spans_alias(spans, sizeof spans / sizeof spans[0]))
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_OVERLAP_ERROR;
    return out_cap < HL_PQ_WIRE ? ZCODE_HEURISTIC_LIFECYCLE_PQ_CAPACITY_ERROR
                                : ZCODE_HEURISTIC_LIFECYCLE_PQ_OK;
}

static enum zcode_heuristic_lifecycle_pq_error hl_pq_header_check(
    const uint8_t *wire, size_t wire_len)
{
    if (wire_len != HL_PQ_WIRE ||
        memcmp(wire, ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC,
               ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC_BYTES) != 0)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_WIRE_ERROR;
    if (wire[HL_PQ_AT_VERSION] != ZCODE_HEURISTIC_LIFECYCLE_PQ_VERSION)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_VERSION_ERROR;
    return wire[HL_PQ_AT_ALG] == ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG
        ? ZCODE_HEURISTIC_LIFECYCLE_PQ_OK
        : ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG_ERROR;
}

static bool hl_pq_verify_spans_alias(const uint8_t *wire, size_t wire_len,
    const uint8_t expected_steward_pk_opt[HL_PQ_PK],
    const struct zcode_heuristic_lifecycle_pq *out)
{
    const struct hl_pq_span spans[] = {
        {wire, wire_len},
        {expected_steward_pk_opt, expected_steward_pk_opt ? HL_PQ_PK : 0u},
        {out, out ? sizeof *out : 0u},
    };
    return hl_pq_spans_alias(spans, sizeof spans / sizeof spans[0]);
}

enum zcode_heuristic_lifecycle_pq_error zcode_heuristic_lifecycle_pq_sign(
    const struct zcode_heuristic_lifecycle_pq *proof,
    const uint8_t steward_pk[HL_PQ_PK], const uint8_t steward_sk[HL_PQ_SK],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    enum zcode_heuristic_lifecycle_pq_error error = hl_pq_sign_inputs_check(
        proof, steward_pk, steward_sk, out, out_cap, out_len);
    if (error != ZCODE_HEURISTIC_LIFECYCLE_PQ_OK) return error;
    error = hl_pq_fields_check(proof);
    if (error != ZCODE_HEURISTIC_LIFECYCLE_PQ_OK) return error;
    if (memcmp(steward_sk + HL_PQ_SK - HL_PQ_PK, steward_pk, HL_PQ_PK) != 0 ||
        memcmp(proof->steward_pk, steward_pk, HL_PQ_PK) != 0)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_KEY_ERROR;

    uint8_t wire[HL_PQ_WIRE];
    size_t signature_len = 0;
    hl_pq_body_encode(wire, proof);
    bool complete = zcl_slhdsa_envelope_sign(
                        ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG,
                        ZCODE_HEURISTIC_LIFECYCLE_PQ_DOMAIN, wire, HL_PQ_BODY,
                        steward_sk, HL_PQ_SK, wire + HL_PQ_BODY, HL_PQ_SIG,
                        &signature_len) &&
                    signature_len == HL_PQ_SIG &&
                    zcl_slhdsa_envelope_verify(
                        ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG,
                        ZCODE_HEURISTIC_LIFECYCLE_PQ_DOMAIN, wire, HL_PQ_BODY,
                        steward_pk, HL_PQ_PK, wire + HL_PQ_BODY, HL_PQ_SIG);
    if (!complete) return ZCODE_HEURISTIC_LIFECYCLE_PQ_SIGNATURE_ERROR;
    memcpy(out, wire, HL_PQ_WIRE);
    *out_len = HL_PQ_WIRE;
    return ZCODE_HEURISTIC_LIFECYCLE_PQ_OK;
}

enum zcode_heuristic_lifecycle_pq_error zcode_heuristic_lifecycle_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_steward_pk_opt[HL_PQ_PK],
    struct zcode_heuristic_lifecycle_pq *out)
{
    if (!wire) return ZCODE_HEURISTIC_LIFECYCLE_PQ_ARGUMENT_ERROR;
    if (hl_pq_verify_spans_alias(wire, wire_len, expected_steward_pk_opt, out))
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_OVERLAP_ERROR;
    enum zcode_heuristic_lifecycle_pq_error error =
        hl_pq_header_check(wire, wire_len);
    if (error != ZCODE_HEURISTIC_LIFECYCLE_PQ_OK) return error;

    struct zcode_heuristic_lifecycle_pq proof = {0};
    hl_pq_body_decode(&proof, wire);
    error = hl_pq_fields_check(&proof);
    if (error != ZCODE_HEURISTIC_LIFECYCLE_PQ_OK) return error;
    if (expected_steward_pk_opt &&
        memcmp(expected_steward_pk_opt, proof.steward_pk, HL_PQ_PK) != 0)
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_PIN_ERROR;
    if (!zcl_slhdsa_envelope_verify(
            ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG,
            ZCODE_HEURISTIC_LIFECYCLE_PQ_DOMAIN, wire, HL_PQ_BODY,
            wire + HL_PQ_AT_STEWARD_PK, HL_PQ_PK, wire + HL_PQ_BODY, HL_PQ_SIG))
        return ZCODE_HEURISTIC_LIFECYCLE_PQ_SIGNATURE_ERROR;
    memcpy(proof.signature, wire + HL_PQ_BODY, HL_PQ_SIG);
    if (out) *out = proof;
    return ZCODE_HEURISTIC_LIFECYCLE_PQ_OK;
}

bool zcode_heuristic_lifecycle_pq_is_promoted(
    const struct zcode_heuristic_lifecycle_pq *proof,
    const uint8_t expected_heuristic_root[HL_PQ_ROOT])
{
    return proof && expected_heuristic_root &&
           proof->to_stage == ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_PROMOTED &&
           memcmp(proof->heuristic_root, expected_heuristic_root,
                  HL_PQ_ROOT) == 0;
}
