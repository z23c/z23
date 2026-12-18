/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Structured machine-readable review findings and commutative
 *          cryptographic non-author review quorum admission over ZCODE
 *          dev objects. */

#include "vcs/zcode_review_quorum.h"

#include "zcode_factory_internal.h"

#include "crypto/common.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_envelope.h"
#include "crypto/sha3.h"
#include "vcs/blob_store.h"
#include "vcs/package_store.h"

#include <string.h>

#define ZCRQ_MAGIC "ZCRF"
#define ZCRQ_HEADER_BYTES 16u
#define ZCRQ_FINDING_FIXED_BYTES 46u /* 1+1+4+4+32+2+2 */

const char *vcs_zcode_review_quorum_result_string(
    enum vcs_zcode_review_quorum_result result)
{
    static const char *const k_names[] = {
        [VCS_ZCODE_REVIEW_QUORUM_OK] = "ok",
        [VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT] = "bad-input",
        [VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE] = "bad-wire",
        [VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS] = "bad-findings",
        [VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY] = "bad-policy",
        [VCS_ZCODE_REVIEW_QUORUM_SELF_REVIEW] = "self-review",
        [VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT] = "bad-receipt",
        [VCS_ZCODE_REVIEW_QUORUM_STALE] = "stale-review",
        [VCS_ZCODE_REVIEW_QUORUM_FINDINGS_MISMATCH] = "findings-mismatch",
        [VCS_ZCODE_REVIEW_QUORUM_VERDICT_CONFLICT] = "verdict-conflict",
        [VCS_ZCODE_REVIEW_QUORUM_UNAUTHORIZED] = "unauthorized-reviewer",
        [VCS_ZCODE_REVIEW_QUORUM_EQUIVOCATION] = "reviewer-equivocation",
        [VCS_ZCODE_REVIEW_QUORUM_BLOCKED] = "review-blocked",
        [VCS_ZCODE_REVIEW_QUORUM_INSUFFICIENT_REVIEWERS] =
            "insufficient-reviewers",
        [VCS_ZCODE_REVIEW_QUORUM_MISSING_CHECKS] = "missing-required-checks",
        [VCS_ZCODE_REVIEW_QUORUM_STORE_ERROR] = "store-error",
    };
    return (unsigned)result < sizeof(k_names) / sizeof(k_names[0])
        ? k_names[result] : "unknown";
}

static bool zcrq_valid_segment(const char *seg, size_t seg_len)
{
    if (seg_len == 0)
        return false;
    if (seg_len == 1u && seg[0] == '.')
        return false;
    return !(seg_len == 2u && seg[0] == '.' && seg[1] == '.');
}

static bool zcrq_valid_relpath(const char *path, size_t max_buf, size_t *len_out)
{
    size_t len = strnlen(path, max_buf);
    if (len >= max_buf)
        return false;
    *len_out = len;
    if (len == 0)
        return true;
    if (path[0] == '/' || path[len - 1u] == '/')
        return false;
    size_t seg_start = 0;
    for (size_t i = 0; i <= len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (i < len && (c < 0x20u || c == 0x7fu || c == '\\'))
            return false;
        if (i == len || c == '/') {
            if (!zcrq_valid_segment(path + seg_start, i - seg_start))
                return false;
            seg_start = i + 1u;
        }
    }
    return true;
}

static bool zcrq_valid_summary(const char *s, size_t max_buf, size_t *len_out)
{
    size_t len = strnlen(s, max_buf);
    if (len == 0 || len >= max_buf)
        return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7fu)
            return false;
    }
    *len_out = len;
    return true;
}

static bool zcrq_finding_valid(const struct vcs_zcode_review_finding_v1 *f)
{
    if (f->severity < VCS_ZCODE_FINDING_INFO ||
        f->severity > VCS_ZCODE_FINDING_BLOCKING)
        return false;
    if (f->failure_class < VCS_ZCODE_FAILURE_NONE ||
        f->failure_class > VCS_ZCODE_FAILURE_LOGIC)
        return false;
    if (f->severity == VCS_ZCODE_FINDING_BLOCKING &&
        f->failure_class == VCS_ZCODE_FAILURE_NONE)
        return false;
    size_t path_len = 0, sum_len = 0;
    return zcrq_valid_relpath(f->file_path, sizeof(f->file_path), &path_len) &&
           zcrq_valid_summary(f->summary, sizeof(f->summary), &sum_len);
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_validate(
    const struct vcs_zcode_review_findings_v1 *findings)
{
    if (!findings)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    if (findings->schema_version != VCS_ZCODE_REVIEW_FINDINGS_VERSION ||
        (findings->verified_checks & ~VCS_ZCODE_REVIEW_CHECK_V1_MASK) != 0 ||
        findings->finding_count > VCS_ZCODE_REVIEW_FINDINGS_MAX)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS;
    for (uint32_t i = 0; i < findings->finding_count; i++) {
        if (!zcrq_finding_valid(&findings->findings[i]))
            return VCS_ZCODE_REVIEW_QUORUM_BAD_FINDINGS;
    }
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_serialize(
    const struct vcs_zcode_review_findings_v1 *findings,
    uint8_t *out, size_t cap, size_t *out_len)
{
    if (out_len)
        *out_len = 0u;
    if (!findings || !out || !out_len)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    enum vcs_zcode_review_quorum_result vr =
        vcs_zcode_review_findings_validate(findings);
    if (vr != VCS_ZCODE_REVIEW_QUORUM_OK)
        return vr;
    size_t need = ZCRQ_HEADER_BYTES;
    for (uint32_t i = 0; i < findings->finding_count; i++) {
        need += ZCRQ_FINDING_FIXED_BYTES +
                strlen(findings->findings[i].file_path) +
                strlen(findings->findings[i].summary);
    }
    if (need > cap || need > VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE;
    memcpy(out, ZCRQ_MAGIC, 4);
    WriteLE16(out + 4, findings->schema_version);
    WriteLE16(out + 6, 0u);
    WriteLE32(out + 8, findings->verified_checks);
    WriteLE32(out + 12, findings->finding_count);
    size_t pos = ZCRQ_HEADER_BYTES;
    for (uint32_t i = 0; i < findings->finding_count; i++) {
        const struct vcs_zcode_review_finding_v1 *f = &findings->findings[i];
        uint16_t plen = (uint16_t)strlen(f->file_path);
        uint16_t slen = (uint16_t)strlen(f->summary);
        out[pos++] = f->severity;
        out[pos++] = f->failure_class;
        WriteLE32(out + pos, f->line); pos += 4u;
        WriteLE32(out + pos, f->column); pos += 4u;
        memcpy(out + pos, f->evidence_blob_root, 32u); pos += 32u;
        WriteLE16(out + pos, plen); pos += 2u;
        WriteLE16(out + pos, slen); pos += 2u;
        if (plen) { memcpy(out + pos, f->file_path, plen); pos += plen; }
        memcpy(out + pos, f->summary, slen); pos += slen;
    }
    *out_len = pos;
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

static bool zcrq_parse_one_finding(const uint8_t *wire, size_t wire_len,
                                   size_t *pos,
                                   struct vcs_zcode_review_finding_v1 *f)
{
    if (*pos + ZCRQ_FINDING_FIXED_BYTES > wire_len)
        return false;
    f->severity = wire[(*pos)++];
    f->failure_class = wire[(*pos)++];
    f->line = ReadLE32(wire + *pos); *pos += 4u;
    f->column = ReadLE32(wire + *pos); *pos += 4u;
    memcpy(f->evidence_blob_root, wire + *pos, 32u); *pos += 32u;
    uint16_t plen = ReadLE16(wire + *pos); *pos += 2u;
    uint16_t slen = ReadLE16(wire + *pos); *pos += 2u;
    if (plen >= sizeof(f->file_path) || slen == 0 ||
        slen >= sizeof(f->summary) || *pos + plen + slen > wire_len)
        return false;
    if (plen) {
        if (memchr(wire + *pos, '\0', plen) != NULL)
            return false;
        memcpy(f->file_path, wire + *pos, plen);
        *pos += plen;
    }
    f->file_path[plen] = '\0';
    if (memchr(wire + *pos, '\0', slen) != NULL)
        return false;
    memcpy(f->summary, wire + *pos, slen);
    *pos += slen;
    f->summary[slen] = '\0';
    return zcrq_finding_valid(f);
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_review_findings_v1 *out)
{
    if (!wire || !out)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    memset(out, 0, sizeof(*out));
    if (wire_len < ZCRQ_HEADER_BYTES ||
        wire_len > VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX ||
        memcmp(wire, ZCRQ_MAGIC, 4) != 0)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE;
    uint16_t ver = ReadLE16(wire + 4);
    uint16_t reserved = ReadLE16(wire + 6);
    uint32_t checks = ReadLE32(wire + 8);
    uint32_t count = ReadLE32(wire + 12);
    if (ver != VCS_ZCODE_REVIEW_FINDINGS_VERSION || reserved != 0 ||
        (checks & ~VCS_ZCODE_REVIEW_CHECK_V1_MASK) != 0 ||
        count > VCS_ZCODE_REVIEW_FINDINGS_MAX)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE;
    struct vcs_zcode_review_findings_v1 parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.schema_version = ver;
    parsed.verified_checks = checks;
    parsed.finding_count = count;
    size_t pos = ZCRQ_HEADER_BYTES;
    for (uint32_t i = 0; i < count; i++) {
        if (!zcrq_parse_one_finding(wire, wire_len, &pos, &parsed.findings[i]))
            return VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE;
    }
    if (pos != wire_len)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_WIRE;
    *out = parsed;
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

static void zcrq_hash_findings_wire(const uint8_t *wire, size_t wire_len,
                                    uint8_t out_root[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)VCS_ZCODE_REVIEW_FINDINGS_DOMAIN,
                   strlen(VCS_ZCODE_REVIEW_FINDINGS_DOMAIN));
    sha3_256_write(&ctx, wire, wire_len);
    sha3_256_finalize(&ctx, out_root);
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_root(
    const struct vcs_zcode_review_findings_v1 *findings,
    uint8_t out_root[32])
{
    if (!findings || !out_root)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    uint8_t wire[VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX];
    size_t wire_len = 0;
    enum vcs_zcode_review_quorum_result sr =
        vcs_zcode_review_findings_serialize(findings, wire, sizeof(wire),
                                            &wire_len);
    if (sr != VCS_ZCODE_REVIEW_QUORUM_OK)
        return sr;
    zcrq_hash_findings_wire(wire, wire_len, out_root);
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_put(
    struct vcs_package_store *store,
    const struct vcs_zcode_review_findings_v1 *findings,
    uint8_t blob_root_out[32],
    uint8_t findings_root_out[32])
{
    if (!store || !findings || !blob_root_out)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    uint8_t wire[VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX];
    size_t wire_len = 0;
    enum vcs_zcode_review_quorum_result sr =
        vcs_zcode_review_findings_serialize(findings, wire, sizeof(wire),
                                            &wire_len);
    if (sr != VCS_ZCODE_REVIEW_QUORUM_OK)
        return sr;
    if (vcs_blob_put_to(store, wire, wire_len, blob_root_out) != VCS_BLOB_OK)
        return VCS_ZCODE_REVIEW_QUORUM_STORE_ERROR;
    if (findings_root_out)
        zcrq_hash_findings_wire(wire, wire_len, findings_root_out);
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_findings_get(
    struct vcs_package_store *store,
    const uint8_t blob_root[32],
    const uint8_t expected_findings_root[32],
    struct vcs_zcode_review_findings_v1 *out)
{
    if (!store || !blob_root || !out)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    memset(out, 0, sizeof(*out));
    uint8_t wire[VCS_ZCODE_REVIEW_FINDINGS_WIRE_MAX];
    size_t wire_len = 0;
    if (vcs_blob_get_from(store, blob_root, wire, sizeof(wire), &wire_len) !=
        VCS_BLOB_OK)
        return VCS_ZCODE_REVIEW_QUORUM_STORE_ERROR;
    struct vcs_zcode_review_findings_v1 parsed;
    enum vcs_zcode_review_quorum_result pr =
        vcs_zcode_review_findings_parse(wire, wire_len, &parsed);
    if (pr != VCS_ZCODE_REVIEW_QUORUM_OK)
        return pr;
    if (expected_findings_root) {
        uint8_t got_root[32];
        zcrq_hash_findings_wire(wire, wire_len, got_root);
        if (memcmp(got_root, expected_findings_root, 32u) != 0)
            return VCS_ZCODE_REVIEW_QUORUM_FINDINGS_MISMATCH;
    }
    *out = parsed;
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

static uint32_t zcrq_count_blocking(
    const struct vcs_zcode_review_findings_v1 *findings)
{
    uint32_t blocking = 0;
    for (uint32_t i = 0; i < findings->finding_count; i++) {
        if (findings->findings[i].severity == VCS_ZCODE_FINDING_BLOCKING)
            blocking++;
    }
    return blocking;
}

static enum vcs_zcode_review_quorum_result zcrq_verify_receipt_binding(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_review_envelope_v1 *env,
    const uint8_t review_root[32],
    int64_t now_unix)
{
    if (env->receipt.work_kind != VCS_ZCODE_WORK_REVIEW ||
        env->receipt.status != VCS_ZCODE_WORK_PASS ||
        memcmp(env->receipt.signer_pubkey, env->review.reviewer_pubkey, 32u) != 0 ||
        memcmp(env->receipt.output_root, review_root, 32u) != 0)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT;
    if (vcs_zcode_work_receipt_verify(&env->receipt,
                                      env->review.reviewer_pubkey) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_validate_for_candidate(
            task, candidate, &env->receipt, now_unix) != VCS_ZCODE_DEV_OK)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT;
    if (proof_policy->maximum_proof_age_seconds > 0 &&
        now_unix > env->receipt.finished_unix &&
        (uint64_t)(now_unix - env->receipt.finished_unix) >
            (uint64_t)proof_policy->maximum_proof_age_seconds)
        return VCS_ZCODE_REVIEW_QUORUM_STALE;
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

static enum vcs_zcode_review_quorum_result zcrq_verify_findings_verdict(
    const struct vcs_zcode_review_envelope_v1 *envelope,
    uint32_t *blocking_out)
{
    uint8_t findings_root[32];
    enum vcs_zcode_review_quorum_result fr =
        vcs_zcode_review_findings_root(&envelope->findings, findings_root);
    if (fr != VCS_ZCODE_REVIEW_QUORUM_OK)
        return fr;
    if (memcmp(findings_root, envelope->review.findings_root, 32u) != 0)
        return VCS_ZCODE_REVIEW_QUORUM_FINDINGS_MISMATCH;
    uint32_t blocking = zcrq_count_blocking(&envelope->findings);
    bool approve = envelope->review.verdict == VCS_ZCODE_REVIEW_APPROVE;
    if ((approve && blocking > 0) || (!approve && blocking == 0))
        return VCS_ZCODE_REVIEW_QUORUM_VERDICT_CONFLICT;
    *blocking_out = blocking;
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

static void zcrq_clear_envelope_outs(uint8_t review_root_out[32],
                                     uint32_t *blocking_count_out)
{
    if (review_root_out)
        memset(review_root_out, 0, 32u);
    if (blocking_count_out)
        *blocking_count_out = 0u;
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_envelope_verify(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_review_envelope_v1 *envelope,
    int64_t now_unix,
    uint8_t review_root_out[32],
    uint32_t *blocking_count_out)
{
    zcrq_clear_envelope_outs(review_root_out, blocking_count_out);
    if (!task || !proof_policy || !candidate || !envelope)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    uint8_t policy_root[32];
    if (vcs_zcode_proof_policy_root(proof_policy, policy_root) !=
            VCS_ZCODE_DEV_OK ||
        memcmp(policy_root, task->proof_policy_root, 32u) != 0)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY;
    if (vcs_zcode_review_validate_for_candidate(
            task, candidate, &envelope->review, now_unix) != VCS_ZCODE_DEV_OK)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT;
    if (memcmp(envelope->review.reviewer_pubkey, candidate->author_pubkey,
               32u) == 0)
        return VCS_ZCODE_REVIEW_QUORUM_SELF_REVIEW;
    uint32_t blocking = 0;
    enum vcs_zcode_review_quorum_result fv =
        zcrq_verify_findings_verdict(envelope, &blocking);
    if (fv != VCS_ZCODE_REVIEW_QUORUM_OK)
        return fv;
    uint8_t review_root[32];
    if (vcs_zcode_review_root(&envelope->review, review_root) !=
        VCS_ZCODE_DEV_OK)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_RECEIPT;
    enum vcs_zcode_review_quorum_result rr = zcrq_verify_receipt_binding(
        task, proof_policy, candidate, envelope, review_root, now_unix);
    if (rr != VCS_ZCODE_REVIEW_QUORUM_OK)
        return rr;
    if (review_root_out)
        memcpy(review_root_out, review_root, 32u);
    if (blocking_count_out)
        *blocking_count_out = blocking;
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

struct zcrq_seen_reviewer {
    uint8_t pubkey[32];
    uint8_t review_root[32];
    uint8_t verdict;
};

static int zcrq_find_seen(const struct zcrq_seen_reviewer *seen, size_t count,
                          const uint8_t pubkey[32])
{
    for (size_t i = 0; i < count; i++) {
        if (memcmp(seen[i].pubkey, pubkey, 32u) == 0)
            return (int)i;
    }
    return -1;
}

static void zcrq_sort_roots(uint8_t roots[][32], size_t count)
{
    for (size_t i = 1; i < count; i++) {
        uint8_t key[32];
        memcpy(key, roots[i], 32u);
        size_t j = i;
        while (j > 0 && memcmp(roots[j - 1u], key, 32u) > 0) {
            memcpy(roots[j], roots[j - 1u], 32u);
            j--;
        }
        memcpy(roots[j], key, 32u);
    }
}

static bool zcrq_compute_quorum_root(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    uint8_t approve_roots[][32], size_t approve_count,
    uint8_t out_root[32])
{
    uint8_t task_root[32], cand_root[32], count_le[4];
    if (vcs_zcode_task_root(task, task_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_root(candidate, cand_root) != VCS_ZCODE_DEV_OK)
        return false;
    zcrq_sort_roots(approve_roots, approve_count);
    WriteLE32(count_le, (uint32_t)approve_count);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)VCS_ZCODE_REVIEW_QUORUM_DOMAIN,
                   strlen(VCS_ZCODE_REVIEW_QUORUM_DOMAIN));
    sha3_256_write(&ctx, task_root, 32u);
    sha3_256_write(&ctx, cand_root, 32u);
    sha3_256_write(&ctx, task->proof_policy_root, 32u);
    sha3_256_write(&ctx, count_le, sizeof(count_le));
    for (size_t i = 0; i < approve_count; i++)
        sha3_256_write(&ctx, approve_roots[i], 32u);
    sha3_256_finalize(&ctx, out_root);
    return true;
}

static bool zcrq_policy_min_approvals(
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_review_quorum_policy_v1 *quorum_policy,
    uint16_t *min_approvals_out)
{
    uint16_t policy_floor = proof_policy->minimum_reviews
        ? proof_policy->minimum_reviews : 1u;
    if (quorum_policy->min_approvals != 0u &&
        quorum_policy->min_approvals < policy_floor)
        return false;
    *min_approvals_out = quorum_policy->min_approvals > policy_floor
        ? quorum_policy->min_approvals : policy_floor;
    return true;
}

static enum vcs_zcode_review_quorum_result zcrq_check_policy(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_review_quorum_policy_v1 *quorum_policy,
    int64_t now_unix, uint16_t *min_approvals_out)
{
    if (!task || !proof_policy || !candidate || !quorum_policy)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    if ((quorum_policy->required_checks_mask &
         ~VCS_ZCODE_REVIEW_CHECK_V1_MASK) != 0)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY;
    if (quorum_policy->require_allowlist &&
        (!quorum_policy->allowed_reviewers ||
         quorum_policy->allowed_reviewer_count == 0))
        return VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY;
    uint8_t policy_root[32];
    if (vcs_zcode_proof_policy_root(proof_policy, policy_root) !=
            VCS_ZCODE_DEV_OK ||
        memcmp(policy_root, task->proof_policy_root, 32u) != 0 ||
        vcs_zcode_candidate_validate_for_task(task, candidate, now_unix) !=
            VCS_ZCODE_DEV_OK)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY;
    return zcrq_policy_min_approvals(proof_policy, quorum_policy,
                                     min_approvals_out)
        ? VCS_ZCODE_REVIEW_QUORUM_OK : VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY;
}

struct zcrq_quorum_acc {
    struct zcrq_seen_reviewer seen[VCS_ZCODE_REVIEW_QUORUM_MAX_ENVELOPES];
    uint8_t approve_roots[VCS_ZCODE_REVIEW_QUORUM_MAX_ENVELOPES][32];
    size_t seen_count;
    size_t approve_count;
};

static enum vcs_zcode_review_quorum_result zcrq_apply_envelope(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_review_quorum_policy_v1 *quorum_policy,
    const struct vcs_zcode_review_envelope_v1 *env,
    int64_t now_unix,
    struct zcrq_quorum_acc *acc,
    struct vcs_zcode_review_quorum_verdict_v1 *verdict_out)
{
    uint8_t review_root[32];
    uint32_t blocking = 0;
    enum vcs_zcode_review_quorum_result er =
        vcs_zcode_review_envelope_verify(task, proof_policy, candidate,
                                         env, now_unix, review_root, &blocking);
    if (er != VCS_ZCODE_REVIEW_QUORUM_OK)
        return er;
    const uint8_t *pk = env->review.reviewer_pubkey;
    if (!zcode_factory_key_allowed(quorum_policy->require_allowlist,
            quorum_policy->allowed_reviewers, quorum_policy->allowed_reviewer_count, pk))
        return VCS_ZCODE_REVIEW_QUORUM_UNAUTHORIZED;
    int idx = zcrq_find_seen(acc->seen, acc->seen_count, pk);
    if (idx >= 0) {
        if (memcmp(acc->seen[idx].review_root, review_root, 32u) != 0) {
            memcpy(verdict_out->equivocator_pubkey, pk, 32u);
            return VCS_ZCODE_REVIEW_QUORUM_EQUIVOCATION;
        }
        return VCS_ZCODE_REVIEW_QUORUM_OK;
    }
    memcpy(acc->seen[acc->seen_count].pubkey, pk, 32u);
    memcpy(acc->seen[acc->seen_count].review_root, review_root, 32u);
    acc->seen[acc->seen_count].verdict = env->review.verdict;
    acc->seen_count++;
    if (env->review.verdict == VCS_ZCODE_REVIEW_APPROVE) {
        memcpy(acc->approve_roots[acc->approve_count++], review_root, 32u);
        verdict_out->distinct_approvers++;
        verdict_out->covered_checks_mask |= env->findings.verified_checks;
    } else {
        verdict_out->distinct_blockers++;
        verdict_out->blocking_findings_total += blocking;
    }
    return VCS_ZCODE_REVIEW_QUORUM_OK;
}

enum vcs_zcode_review_quorum_result vcs_zcode_review_quorum_evaluate(
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_proof_policy_v1 *proof_policy,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_review_quorum_policy_v1 *quorum_policy,
    const struct vcs_zcode_review_envelope_v1 *envelopes,
    size_t envelope_count,
    int64_t now_unix,
    struct vcs_zcode_review_quorum_verdict_v1 *verdict_out)
{
    if (verdict_out)
        memset(verdict_out, 0, sizeof(*verdict_out));
    if (!verdict_out || (envelope_count > 0 && !envelopes) ||
        envelope_count > VCS_ZCODE_REVIEW_QUORUM_MAX_ENVELOPES)
        return VCS_ZCODE_REVIEW_QUORUM_BAD_INPUT;
    uint16_t min_req = 0;
    enum vcs_zcode_review_quorum_result pr = zcrq_check_policy(
        task, proof_policy, candidate, quorum_policy, now_unix, &min_req);
    if (pr != VCS_ZCODE_REVIEW_QUORUM_OK)
        return pr;
    struct zcrq_quorum_acc acc;
    memset(&acc, 0, sizeof(acc));
    for (size_t i = 0; i < envelope_count; i++) {
        enum vcs_zcode_review_quorum_result er = zcrq_apply_envelope(
            task, proof_policy, candidate, quorum_policy, &envelopes[i],
            now_unix, &acc, verdict_out);
        if (er != VCS_ZCODE_REVIEW_QUORUM_OK)
            return er;
    }
    verdict_out->missing_checks_mask =
        quorum_policy->required_checks_mask & ~verdict_out->covered_checks_mask;
    if (verdict_out->distinct_blockers > 0)
        return VCS_ZCODE_REVIEW_QUORUM_BLOCKED;
    if (verdict_out->distinct_approvers < min_req)
        return VCS_ZCODE_REVIEW_QUORUM_INSUFFICIENT_REVIEWERS;
    if (verdict_out->missing_checks_mask != 0)
        return VCS_ZCODE_REVIEW_QUORUM_MISSING_CHECKS;
    return zcrq_compute_quorum_root(task, candidate, acc.approve_roots,
                                    acc.approve_count, verdict_out->quorum_root)
        ? VCS_ZCODE_REVIEW_QUORUM_OK
        : VCS_ZCODE_REVIEW_QUORUM_BAD_POLICY;
}

/* PQ attestations deliberately share no Ed25519 admission or receipt path. */
static bool zcrq_pq_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    if (an == 0 || bn == 0)
        return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (an > UINTPTR_MAX - x || bn > UINTPTR_MAX - y)
        return true;
    return x < y + bn && y < x + an;
}

static bool zcrq_pq_nonzero(const uint8_t *bytes, size_t len)
{
    uint8_t any = 0;
    for (size_t i = 0; i < len; ++i)
        any |= bytes[i];
    return any != 0;
}

static bool zcrq_pq_fields_valid(const struct zcode_review_pq_attestation *att)
{
    if (!zcrq_pq_nonzero(att->candidate_root, 32))
        return false;
    if (!zcrq_pq_nonzero(att->author_pk, 48))
        return false;
    if (!zcrq_pq_nonzero(att->reviewer_pk, 48))
        return false;
    if (att->verdict != ZCODE_REVIEW_PQ_APPROVE &&
        att->verdict != ZCODE_REVIEW_PQ_REJECT)
        return false;
    if (att->expires_at_unix < att->reviewed_at_unix)
        return false;
    return memcmp(att->author_pk, att->reviewer_pk, 48) != 0;
}

static void zcrq_pq_pack(const struct zcode_review_pq_attestation *att,
                         uint8_t payload[ZCODE_REVIEW_PQ_PAYLOAD_BYTES])
{
    memcpy(payload, att->candidate_root, 32);
    memcpy(payload + 32, att->author_pk, 48);
    memcpy(payload + 80, att->reviewer_pk, 48);
    payload[128] = att->verdict;
    WriteLE64(payload + 129, att->reviewed_at_unix);
    WriteLE64(payload + 137, att->expires_at_unix);
}

static void zcrq_pq_unpack(const uint8_t *payload,
                           struct zcode_review_pq_attestation *att)
{
    memset(att, 0, sizeof(*att));
    memcpy(att->candidate_root, payload, 32);
    memcpy(att->author_pk, payload + 32, 48);
    memcpy(att->reviewer_pk, payload + 80, 48);
    att->verdict = payload[128];
    att->reviewed_at_unix = ReadLE64(payload + 129);
    att->expires_at_unix = ReadLE64(payload + 137);
}

/* Every pair, including the two inputs, is disjoint before any write. */
static bool zcrq_pq_sign_buffers(const struct zcode_review_pq_attestation *att,
    const uint8_t *sk, uint8_t *out, size_t cap, size_t *len)
{
    const void *ptrs[4] = {att, sk, out, len};
    const size_t sizes[4] = {sizeof(*att), 96, cap, sizeof(*len)};
    for (size_t i = 0; i < 4; ++i) {
        for (size_t j = i; j < 4; ++j) {
            /* Self comparison checks unrepresentable address ranges. */
            if (sizes[i] > UINTPTR_MAX - (uintptr_t)ptrs[i])
                return false;
            if (j != i && zcrq_pq_overlap(ptrs[i], sizes[i], ptrs[j], sizes[j]))
                return false;
        }
    }
    return true;
}

bool zcode_review_pq_sign(const struct zcode_review_pq_attestation *att,
    const uint8_t sk[96], uint8_t *out, size_t cap, size_t *len)
{
    if (!att || !sk || !out || !len || cap < ZCODE_REVIEW_PQ_WIRE_BYTES)
        return false;
    if (!zcrq_pq_sign_buffers(att, sk, out, cap, len))
        return false;
    if (!zcrq_pq_fields_valid(att) || memcmp(att->reviewer_pk, sk + 48, 48) != 0)
        return false;
    uint8_t scratch[ZCODE_REVIEW_PQ_WIRE_BYTES];
    size_t sig_len = 0;
    zcrq_pq_pack(att, scratch);
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_REVIEW_PQ_DOMAIN, scratch, ZCODE_REVIEW_PQ_PAYLOAD_BYTES,
        sk, 96, scratch + ZCODE_REVIEW_PQ_PAYLOAD_BYTES,
        ZCODE_REVIEW_PQ_SIGNATURE_BYTES, &sig_len);
    if (ok)
        ok = sig_len == ZCODE_REVIEW_PQ_SIGNATURE_BYTES;
    if (ok)
        ok = zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            ZCODE_REVIEW_PQ_DOMAIN, scratch, ZCODE_REVIEW_PQ_PAYLOAD_BYTES,
            att->reviewer_pk, 48, scratch + ZCODE_REVIEW_PQ_PAYLOAD_BYTES, sig_len);
    if (ok) {
        memcpy(out, scratch, sizeof scratch);
        *len = sizeof scratch;
    }
    memory_cleanse(scratch, sizeof scratch);
    memory_cleanse(&sig_len, sizeof sig_len);
    return ok;
}

static bool zcrq_pq_pins(const struct zcode_review_pq_attestation *att,
    const uint8_t *candidate, const uint8_t *reviewer)
{
    if (candidate && memcmp(candidate, att->candidate_root, 32) != 0)
        return false;
    return !reviewer || memcmp(reviewer, att->reviewer_pk, 48) == 0;
}

static bool zcrq_pq_verify_alias(const uint8_t *wire, size_t wire_len,
    const uint8_t *candidate, const uint8_t *reviewer,
    const struct zcode_review_pq_attestation *out)
{
    if (!out)
        return false;
    if (zcrq_pq_overlap(out, sizeof(*out), wire, wire_len))
        return true;
    if (candidate && zcrq_pq_overlap(out, sizeof(*out), candidate, 32))
        return true;
    return reviewer && zcrq_pq_overlap(out, sizeof(*out), reviewer, 48);
}

bool zcode_review_pq_verify(const uint8_t *wire, size_t wire_len,
    uint64_t now, const uint8_t expected_candidate_root_opt[32],
    const uint8_t expected_reviewer_pk_opt[48],
    struct zcode_review_pq_attestation *out)
{
    if (!wire || wire_len != ZCODE_REVIEW_PQ_WIRE_BYTES)
        return false;
    if (zcrq_pq_verify_alias(wire, wire_len, expected_candidate_root_opt,
            expected_reviewer_pk_opt, out))
        return false;
    struct zcode_review_pq_attestation att;
    zcrq_pq_unpack(wire, &att);
    if (!zcrq_pq_fields_valid(&att))
        return false;
    if (now < att.reviewed_at_unix || now > att.expires_at_unix)
        return false;
    if (!zcrq_pq_pins(&att, expected_candidate_root_opt, expected_reviewer_pk_opt))
        return false;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCODE_REVIEW_PQ_DOMAIN, wire, ZCODE_REVIEW_PQ_PAYLOAD_BYTES,
        att.reviewer_pk, 48, wire + ZCODE_REVIEW_PQ_PAYLOAD_BYTES,
        ZCODE_REVIEW_PQ_SIGNATURE_BYTES))
        return false;
    if (out)
        *out = att;
    return true;
}

static bool zcrq_pq_authenticated(const struct zcode_review_pq_wire *wire,
    const uint8_t *candidate, const uint8_t *author, uint64_t now,
    struct zcode_review_pq_attestation *att)
{
    if (!zcode_review_pq_verify(wire->wire, wire->wire_len, now, candidate, NULL, att))
        return false;
    return memcmp(att->author_pk, author, 48) == 0;
}

/* All wires have been authenticated once before these bounded-memory scans.
 * Reauthentication prevents malformed duplicates from influencing the tally. */
static bool zcrq_pq_seen_before(const struct zcode_review_pq_wire *wires,
    size_t end, const uint8_t *candidate, const uint8_t *author, uint64_t now,
    const uint8_t *reviewer)
{
    for (size_t i = 0; i < end; ++i) {
        struct zcode_review_pq_attestation previous;
        if (!zcrq_pq_authenticated(&wires[i], candidate, author, now, &previous))
            continue;
        if (memcmp(previous.reviewer_pk, reviewer, 48) == 0)
            return true;
    }
    return false;
}

static uint8_t zcrq_pq_verdicts(const struct zcode_review_pq_wire *wires,
    size_t start, size_t count, const uint8_t *candidate, const uint8_t *author,
    uint64_t now, const struct zcode_review_pq_attestation *att)
{
    uint8_t verdicts = att->verdict;
    for (size_t i = start; i < count; ++i) {
        struct zcode_review_pq_attestation other;
        if (!zcrq_pq_authenticated(&wires[i], candidate, author, now, &other))
            continue;
        if (memcmp(other.reviewer_pk, att->reviewer_pk, 48) == 0)
            verdicts |= other.verdict;
    }
    return verdicts;
}

static bool zcrq_pq_evaluate_buffers(const struct zcode_review_pq_wire *wires,
    size_t count, const uint8_t *candidate, const uint8_t *author,
    struct zcode_review_pq_verdict *out)
{
    if (zcrq_pq_overlap(out, sizeof(*out), candidate, 32))
        return false;
    if (zcrq_pq_overlap(out, sizeof(*out), author, 48))
        return false;
    if (zcrq_pq_overlap(out, sizeof(*out), wires, count * sizeof(*wires)))
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (zcrq_pq_overlap(out, sizeof(*out), wires[i].wire, wires[i].wire_len))
            return false;
    }
    return zcrq_pq_nonzero(candidate, 32) && zcrq_pq_nonzero(author, 48);
}

static bool zcrq_pq_evaluate_policy(const struct zcode_review_pq_wire *wires,
    size_t count, const uint8_t *candidate, const uint8_t *author,
    size_t min_approvals, struct zcode_review_pq_verdict *out)
{
    if (!out || !candidate || !author || min_approvals == 0)
        return false;
    if ((!wires && count != 0) || count > SIZE_MAX / sizeof(*wires))
        return false;
    return zcrq_pq_evaluate_buffers(wires, count, candidate, author, out);
}

bool zcode_review_pq_evaluate(const struct zcode_review_pq_wire *wires,
    size_t count, const uint8_t candidate[32], const uint8_t author[48],
    size_t min_approvals, uint64_t now, struct zcode_review_pq_verdict *out)
{
    if (!zcrq_pq_evaluate_policy(wires, count, candidate, author, min_approvals, out))
        return false;
    struct zcode_review_pq_verdict result = {0};
    for (size_t i = 0; i < count; ++i) {
        struct zcode_review_pq_attestation att;
        if (!zcrq_pq_authenticated(&wires[i], candidate, author, now, &att)) {
            ++result.invalid;
            continue;
        }
        if (zcrq_pq_seen_before(wires, i, candidate, author, now, att.reviewer_pk))
            continue;
        uint8_t verdicts = zcrq_pq_verdicts(wires, i + 1, count,
            candidate, author, now, &att);
        if ((verdicts & ZCODE_REVIEW_PQ_REJECT) != 0)
            ++result.rejections;
        if (verdicts == (ZCODE_REVIEW_PQ_APPROVE | ZCODE_REVIEW_PQ_REJECT))
            ++result.equivocations;
        if (verdicts == ZCODE_REVIEW_PQ_APPROVE)
            ++result.distinct_approvals;
    }
    result.passed = result.distinct_approvals >= min_approvals;
    if (result.rejections != 0)
        result.passed = false;
    *out = result;
    return true;
}
