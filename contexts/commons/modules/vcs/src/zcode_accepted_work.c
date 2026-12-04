/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Fail-closed ZCODE acceptance reconstruction; FIPS 205 receipts. */

#include "vcs/zcode_accepted_work.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "codec/cursor.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/vcs_object.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static bool accepted_load_lane(
    const char *workspace, const uint8_t root[32],
    const uint8_t expected_signer[32],
    struct vcs_zcode_lane_receipt_v1 *out)
{
    uint8_t *wire = NULL, checked[32];
    size_t len = 0;
    bool ok = vcs_object_load_raw_bounded(
            workspace, root, VCS_ZCODE_LANE_WIRE_BYTES, &wire, &len) == 0 &&
        vcs_zcode_lane_receipt_parse(wire, len, out) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_id(out, checked) == VCS_ZCODE_DEV_OK &&
        memcmp(root, checked, 32) == 0 &&
        vcs_zcode_lane_receipt_verify(out, expected_signer) ==
            VCS_ZCODE_DEV_OK;
    free(wire);
    return ok;
}

static bool accepted_load_task(
    const char *workspace, const uint8_t root[32], int64_t now_unix,
    struct vcs_zcode_task_v1 *out)
{
    uint8_t *wire = NULL, checked[32];
    size_t len = 0;
    bool ok = vcs_object_load_raw_bounded(
            workspace, root, VCS_ZCODE_TASK_WIRE_BYTES, &wire, &len) == 0 &&
        vcs_zcode_task_parse(wire, len, out) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_task_validate_at(out, now_unix) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_task_root(out, checked) == VCS_ZCODE_DEV_OK &&
        memcmp(root, checked, 32) == 0;
    free(wire);
    return ok;
}

static bool accepted_load_candidate(
    const char *workspace, const uint8_t root[32],
    struct vcs_zcode_candidate_v1 *out)
{
    uint8_t *wire = NULL, checked[32];
    size_t len = 0;
    bool ok = vcs_object_load_raw_bounded(
            workspace, root, VCS_ZCODE_CANDIDATE_WIRE_BYTES, &wire, &len) == 0 &&
        vcs_zcode_candidate_parse(wire, len, out) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_validate(out) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(out, checked) == VCS_ZCODE_DEV_OK &&
        memcmp(root, checked, 32) == 0;
    free(wire);
    return ok;
}

static bool accepted_load_policy(
    const char *workspace, const uint8_t root[32],
    struct vcs_zcode_proof_policy_v1 *out)
{
    uint8_t *wire = NULL, checked[32];
    size_t len = 0;
    bool ok = vcs_object_load_raw_bounded(
            workspace, root, VCS_ZCODE_PROOF_POLICY_WIRE_BYTES,
            &wire, &len) == 0 &&
        vcs_zcode_proof_policy_parse(wire, len, out) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_proof_policy_validate(out) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_proof_policy_root(out, checked) == VCS_ZCODE_DEV_OK &&
        memcmp(root, checked, 32) == 0;
    free(wire);
    return ok;
}

static bool accepted_proof_set_valid(
    const char *workspace, const uint8_t root[32],
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate)
{
    uint8_t *wire = NULL, checked[32];
    uint8_t receipts[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS][32];
    size_t len = 0, count = 0;
    bool ok = vcs_object_load_raw_bounded(
            workspace, root, VCS_ZCODE_PROOF_SET_WIRE_MAX,
            &wire, &len) == 0 &&
        vcs_zcode_proof_set_parse(
            wire, len, receipts, VCS_ZCODE_PROOF_SET_MAX_RECEIPTS,
            &count) == VCS_ZCODE_DEV_OK && count > 0 &&
        vcs_zcode_proof_set_root(
            (const uint8_t (*)[32])receipts, count, checked) ==
            VCS_ZCODE_DEV_OK && memcmp(root, checked, 32) == 0;
    free(wire);
    for (size_t i = 0; ok && i < count; i++) {
        struct vcs_zcode_work_receipt_v1 receipt;
        uint8_t *receipt_wire = NULL, receipt_root[32];
        size_t receipt_len = 0;
        ok = vcs_object_load_raw_bounded(
                workspace, receipts[i], VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES,
                &receipt_wire, &receipt_len) == 0 &&
            vcs_zcode_work_receipt_parse(
                receipt_wire, receipt_len, &receipt) == VCS_ZCODE_DEV_OK &&
            vcs_zcode_work_receipt_id(&receipt, receipt_root) ==
                VCS_ZCODE_DEV_OK &&
            memcmp(receipts[i], receipt_root, 32) == 0 &&
            vcs_zcode_work_receipt_verify(
                &receipt, receipt.signer_pubkey) == VCS_ZCODE_DEV_OK &&
            vcs_zcode_work_receipt_validate_for_candidate(
                task, candidate, &receipt, receipt.finished_unix) ==
                VCS_ZCODE_DEV_OK;
        free(receipt_wire);
    }
    return ok;
}

static bool accepted_lane_context_equal(
    const struct vcs_zcode_lane_receipt_v1 *a,
    const struct vcs_zcode_lane_receipt_v1 *b)
{
    return memcmp(a->source_root, b->source_root, 32) == 0 &&
        memcmp(a->task_root, b->task_root, 32) == 0 &&
        memcmp(a->candidate_root, b->candidate_root, 32) == 0 &&
        memcmp(a->proof_policy_root, b->proof_policy_root, 32) == 0 &&
        memcmp(a->signer_pubkey, b->signer_pubkey, 32) == 0;
}

/* Parse the PROVEN wire once without verifying its signature; check it
 * hashes back to the accepted-work root and names the PROVEN lane. */
static bool accepted_proven_wire_matches_root(
    const char *workspace, const uint8_t accepted_work_root[32],
    struct vcs_zcode_accepted_work_v1 *work)
{
    uint8_t *wire = NULL, checked[32];
    size_t len = 0;
    bool ok = vcs_object_load_raw_bounded(
            workspace, accepted_work_root, VCS_ZCODE_LANE_WIRE_BYTES,
            &wire, &len) == 0 &&
        vcs_zcode_lane_receipt_parse(wire, len, &work->proven) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_id(&work->proven, checked) ==
            VCS_ZCODE_DEV_OK &&
        memcmp(accepted_work_root, checked, 32) == 0 &&
        work->proven.lane == VCS_ZCODE_LANE_PROVEN;
    free(wire);
    return ok;
}

/* Load the task, candidate and policy objects and cross-check the
 * candidate against the task. */
static bool accepted_context_objects_valid(
    const char *workspace, int64_t now_unix,
    struct vcs_zcode_accepted_work_v1 *work)
{
    bool ok = accepted_load_task(
            workspace, work->task_root, now_unix, &work->task) &&
        accepted_load_candidate(
            workspace, work->candidate_root, &work->candidate) &&
        accepted_load_policy(
            workspace, work->proof_policy_root, &work->policy) &&
        vcs_zcode_candidate_validate_for_task(
            &work->task, &work->candidate, now_unix) == VCS_ZCODE_DEV_OK;
    return ok;
}

/* Reload the PROVEN lane with the pinned signer and validate it against
 * the accepted context. */
static bool accepted_proven_lane_verified(
    const char *workspace, const uint8_t accepted_work_root[32],
    const uint8_t expected_signer[32],
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_proof_policy_v1 *policy,
    struct vcs_zcode_lane_receipt_v1 *proven)
{
    bool ok = accepted_load_lane(
            workspace, accepted_work_root, expected_signer, proven) &&
        vcs_zcode_lane_receipt_validate_for_candidate(
            proven, task, candidate, policy) == VCS_ZCODE_DEV_OK;
    return ok;
}

/* Load and verify the next lane receipt in the chain, checking its tag,
 * context and timestamp order against prev. */
static bool accepted_chain_lane_valid(
    const char *workspace, const uint8_t root[32],
    const uint8_t expected_signer[32], int expected_lane,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_proof_policy_v1 *policy,
    const struct vcs_zcode_lane_receipt_v1 *prev,
    struct vcs_zcode_lane_receipt_v1 *out)
{
    bool ok = accepted_load_lane(workspace, root, expected_signer, out) &&
        out->lane == expected_lane &&
        vcs_zcode_lane_receipt_validate_for_candidate(
            out, task, candidate, policy) == VCS_ZCODE_DEV_OK &&
        accepted_lane_context_equal(prev, out) &&
        out->created_unix <= prev->created_unix;
    return ok;
}

/* Validate the proof sets named by the candidate lane and the PROVEN lane. */
static bool accepted_lane_proof_sets_valid(
    const char *workspace,
    const struct vcs_zcode_lane_receipt_v1 *candidate_lane,
    const struct vcs_zcode_lane_receipt_v1 *proven,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate)
{
    bool ok = accepted_proof_set_valid(
            workspace, candidate_lane->proof_set_root, task, candidate) &&
        accepted_proof_set_valid(
            workspace, proven->proof_set_root, task, candidate);
    return ok;
}

bool vcs_zcode_accepted_work_resolve(
    const char *workspace, const uint8_t accepted_work_root[32],
    int64_t now_unix, struct vcs_zcode_accepted_work_v1 *out)
{
    if (!workspace || !accepted_work_root || now_unix <= 0 || !out)
        return false;
    struct vcs_zcode_accepted_work_v1 work;
    memset(&work, 0, sizeof(work));

    /* The PROVEN wire names the immutable context. Load it once without
     * trusting its signature so the expected signer can be derived from the
     * candidate object, then reload it through the pinned verification path. */
    if (!accepted_proven_wire_matches_root(
            workspace, accepted_work_root, &work))
        return false;

    memcpy(work.task_root, work.proven.task_root, 32);
    memcpy(work.candidate_root, work.proven.candidate_root, 32);
    memcpy(work.proof_policy_root, work.proven.proof_policy_root, 32);
    memcpy(work.proof_set_root, work.proven.proof_set_root, 32);
    memcpy(work.accepted_work_root, accepted_work_root, 32);
    if (!accepted_context_objects_valid(workspace, now_unix, &work))
        return false;
    memcpy(work.expected_signer, work.candidate.author_pubkey, 32);
    if (!accepted_proven_lane_verified(
            workspace, accepted_work_root, work.expected_signer,
            &work.task, &work.candidate, &work.policy, &work.proven))
        return false;

    memcpy(work.candidate_lane_root,
           work.proven.prior_receipt_root, 32);
    if (!accepted_chain_lane_valid(
            workspace, work.candidate_lane_root, work.expected_signer,
            VCS_ZCODE_LANE_CANDIDATE, &work.task, &work.candidate,
            &work.policy, &work.proven, &work.candidate_lane))
        return false;

    memcpy(work.frontier_root,
           work.candidate_lane.prior_receipt_root, 32);
    if (!accepted_chain_lane_valid(
            workspace, work.frontier_root, work.expected_signer,
            VCS_ZCODE_LANE_FRONTIER, &work.task, &work.candidate,
            &work.policy, &work.candidate_lane, &work.frontier) ||
        !accepted_lane_proof_sets_valid(
            workspace, &work.candidate_lane, &work.proven,
            &work.task, &work.candidate))
        return false;

    *out = work;
    return true;
}

/* ── FIPS 205 SLH-DSA-SHAKE-192s signed accepted-work receipt ─────────── */

static_assert(ZCODE_ACCEPTED_WORK_PQ_MAGIC_BYTES ==
                  sizeof(ZCODE_ACCEPTED_WORK_PQ_MAGIC) - 1u,
              "the wire magic is its 8 spelled bytes");
static_assert(ZCODE_ACCEPTED_WORK_PQ_ALG ==
                  (unsigned)ZCL_SLHDSA_ENV_SHAKE_192S,
              "the wire algorithm is SLH-DSA-SHAKE-192s");
static_assert(ZCODE_ACCEPTED_WORK_PQ_PK_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
              "the wire public key has the FIPS 205 size");
static_assert(ZCODE_ACCEPTED_WORK_PQ_SK_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
              "the wire secret key has the FIPS 205 size");
static_assert(ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES ==
                  (size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
              "the wire signature has the FIPS 205 size");

/* Half-open intersection test. accepted_pq_spans_disjoint establishes
 * representable ends before it calls this. */
static bool accepted_pq_ranges_overlap(const void *a, size_t a_len,
                                       const void *b, size_t b_len)
{
    uintptr_t sa = (uintptr_t)a, sb = (uintptr_t)b;
    return sa < sb + b_len && sb < sa + a_len;
}

struct accepted_pq_span {
    const void *base;
    size_t len;
};

/* Every span must be addressable -- non-NULL, ending inside the address
 * space -- and share no byte with any other. */
static bool accepted_pq_spans_disjoint(const struct accepted_pq_span *spans,
                                       size_t count)
{
    for (size_t i = 0u; i < count; i++) {
        uintptr_t base = (uintptr_t)spans[i].base;
        if (!spans[i].base || base + spans[i].len < base)
            return false;
        for (size_t j = i + 1u; j < count; j++)
            if (accepted_pq_ranges_overlap(spans[i].base, spans[i].len,
                                           spans[j].base, spans[j].len))
                return false;
    }
    return true;
}

/* 1..63 bytes of [a-z0-9._-], a terminator, then nothing but zeros. */
static bool accepted_pq_lane_name_valid(
    const char name[ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES])
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789._-";
    size_t len = 0u;
    while (len < ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES && name[len] != '\0')
        len++;
    bool ok = len > 0u && len < ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES;
    for (size_t i = 0u; ok && i < len; i++)
        ok = strchr(alphabet, (unsigned char)name[i]) != nullptr;
    return ok &&
           zcl_bytes_all_zero((const uint8_t *)name + len + 1u,
                              ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES -
                                  len - 1u);
}

/* The wire rules for every field except the signature. */
static bool accepted_pq_fields_valid(const struct zcode_accepted_work_pq *rec)
{
    return zcl_bytes_any_set(rec->task_root, sizeof rec->task_root) &&
           zcl_bytes_any_set(rec->candidate_root,
                             sizeof rec->candidate_root) &&
           zcl_bytes_any_set(rec->review_quorum_root,
                             sizeof rec->review_quorum_root) &&
           zcl_bytes_any_set(rec->repro_root, sizeof rec->repro_root) &&
           zcl_bytes_any_set(rec->acceptor_pk, sizeof rec->acceptor_pk) &&
           zcl_bytes_any_set(rec->worker_pk, sizeof rec->worker_pk) &&
           memcmp(rec->acceptor_pk, rec->worker_pk,
                  sizeof rec->acceptor_pk) != 0 &&
           (rec->accept_flags &
            ~ZCODE_ACCEPTED_WORK_PQ_ACCEPT_FLAG_MASK) == 0u &&
           accepted_pq_lane_name_valid(rec->lane_name);
}

/* Each cursor records its first failure and keeps it, so every field is
 * written plainly and the result is read once at the end. */
static bool accepted_pq_body_write(const struct zcode_accepted_work_pq *rec,
                                   uint8_t *body)
{
    struct zcl_codec_writer w;
    size_t written = 0u;
    zcl_codec_writer_init(&w, body, ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES);
    zcl_codec_write_bytes(&w, ZCODE_ACCEPTED_WORK_PQ_MAGIC,
                          ZCODE_ACCEPTED_WORK_PQ_MAGIC_BYTES);
    zcl_codec_write_u8(&w, ZCODE_ACCEPTED_WORK_PQ_VERSION);
    zcl_codec_write_u8(&w, ZCODE_ACCEPTED_WORK_PQ_ALG);
    zcl_codec_write_bytes(&w, rec->task_root, sizeof rec->task_root);
    zcl_codec_write_bytes(&w, rec->candidate_root,
                          sizeof rec->candidate_root);
    zcl_codec_write_bytes(&w, rec->review_quorum_root,
                          sizeof rec->review_quorum_root);
    zcl_codec_write_bytes(&w, rec->repro_root, sizeof rec->repro_root);
    zcl_codec_write_bytes(&w, rec->acceptor_pk, sizeof rec->acceptor_pk);
    zcl_codec_write_bytes(&w, rec->worker_pk, sizeof rec->worker_pk);
    zcl_codec_write_u64le(&w, rec->accepted_at_unix);
    zcl_codec_write_u32le(&w, rec->accept_flags);
    zcl_codec_write_bytes(&w, rec->lane_name, sizeof rec->lane_name);
    return zcl_codec_writer_finish(&w, &written) &&
           written == ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES;
}

/* The fields after version and alg. The caller has matched the magic and
 * reads the reader's result when it finishes. */
static void accepted_pq_body_read(struct zcl_codec_reader *r,
                                  struct zcode_accepted_work_pq *rec)
{
    zcl_codec_read_bytes(r, rec->task_root, sizeof rec->task_root);
    zcl_codec_read_bytes(r, rec->candidate_root, sizeof rec->candidate_root);
    zcl_codec_read_bytes(r, rec->review_quorum_root,
                         sizeof rec->review_quorum_root);
    zcl_codec_read_bytes(r, rec->repro_root, sizeof rec->repro_root);
    zcl_codec_read_bytes(r, rec->acceptor_pk, sizeof rec->acceptor_pk);
    zcl_codec_read_bytes(r, rec->worker_pk, sizeof rec->worker_pk);
    zcl_codec_read_u64le(r, &rec->accepted_at_unix);
    zcl_codec_read_u32le(r, &rec->accept_flags);
    zcl_codec_read_bytes(r, rec->lane_name, sizeof rec->lane_name);
}

/* Exact header and canonical fields. The caller has already matched the
 * wire length, so the reader's bound is the body's. */
static bool accepted_pq_wire_valid(const uint8_t *wire,
                                   struct zcode_accepted_work_pq *rec)
{
    uint8_t version = 0u, alg = 0u;
    struct zcl_codec_reader r;
    if (memcmp(wire, ZCODE_ACCEPTED_WORK_PQ_MAGIC,
               ZCODE_ACCEPTED_WORK_PQ_MAGIC_BYTES) != 0)
        return false;
    zcl_codec_reader_init(&r, wire + ZCODE_ACCEPTED_WORK_PQ_MAGIC_BYTES,
                          ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES -
                              ZCODE_ACCEPTED_WORK_PQ_MAGIC_BYTES);
    bool header = zcl_codec_read_u8(&r, &version) &&
                  zcl_codec_read_u8(&r, &alg) &&
                  version == ZCODE_ACCEPTED_WORK_PQ_VERSION &&
                  alg == ZCODE_ACCEPTED_WORK_PQ_ALG;
    if (!header)
        return false;
    accepted_pq_body_read(&r, rec);
    return zcl_codec_reader_finish(&r) &&
           accepted_pq_fields_valid(rec);
}

/* The record must name the signing key, and the secret key must carry it:
 * a FIPS 205 secret key ends with its own public key. */
static bool accepted_pq_signer_valid(
    const struct zcode_accepted_work_pq *rec,
    const uint8_t acceptor_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES],
    const uint8_t acceptor_sk[ZCODE_ACCEPTED_WORK_PQ_SK_BYTES])
{
    return accepted_pq_fields_valid(rec) &&
           memcmp(rec->acceptor_pk, acceptor_pk,
                  ZCODE_ACCEPTED_WORK_PQ_PK_BYTES) == 0 &&
           memcmp(acceptor_pk, acceptor_sk + ZCODE_ACCEPTED_WORK_PQ_PK_BYTES,
                  ZCODE_ACCEPTED_WORK_PQ_PK_BYTES) == 0;
}

bool zcode_accepted_work_pq_sign(
    const struct zcode_accepted_work_pq *rec,
    const uint8_t acceptor_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES],
    const uint8_t acceptor_sk[ZCODE_ACCEPTED_WORK_PQ_SK_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    const struct accepted_pq_span spans[] = {
        {rec, sizeof *rec},
        {acceptor_pk, ZCODE_ACCEPTED_WORK_PQ_PK_BYTES},
        {acceptor_sk, ZCODE_ACCEPTED_WORK_PQ_SK_BYTES},
        {out, out_cap},
        {out_len, sizeof *out_len},
    };
    if (out_cap < ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES ||
        !accepted_pq_spans_disjoint(spans, sizeof spans / sizeof spans[0]) ||
        !accepted_pq_signer_valid(rec, acceptor_pk, acceptor_sk))
        return false;
    uint8_t wire[ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES];
    size_t sig_len = 0u;
    bool ok = accepted_pq_body_write(rec, wire) &&
              zcl_slhdsa_envelope_sign(
                  (enum zcl_slhdsa_envelope_alg)ZCODE_ACCEPTED_WORK_PQ_ALG,
                  ZCODE_ACCEPTED_WORK_PQ_DOMAIN, wire,
                  ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES, acceptor_sk,
                  ZCODE_ACCEPTED_WORK_PQ_SK_BYTES,
                  wire + ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES,
                  ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES, &sig_len) &&
              sig_len == ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES &&
              zcl_slhdsa_envelope_verify(
                  (enum zcl_slhdsa_envelope_alg)ZCODE_ACCEPTED_WORK_PQ_ALG,
                  ZCODE_ACCEPTED_WORK_PQ_DOMAIN, wire,
                  ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES, acceptor_pk,
                  ZCODE_ACCEPTED_WORK_PQ_PK_BYTES,
                  wire + ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES, sig_len);
    if (ok) {
        memcpy(out, wire, sizeof wire);
        *out_len = sizeof wire;
    }
    memory_cleanse(wire, sizeof wire);
    return ok;
}

bool zcode_accepted_work_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_acceptor_pk_opt[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES],
    struct zcode_accepted_work_pq *out)
{
    struct zcode_accepted_work_pq rec;
    memset(&rec, 0, sizeof rec);
    /* The pin compares public bytes; refuse a foreign acceptor before
     * paying for the signature. */
    bool ok = wire && wire_len == ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES &&
              accepted_pq_wire_valid(wire, &rec) &&
              (!expected_acceptor_pk_opt ||
               memcmp(rec.acceptor_pk, expected_acceptor_pk_opt,
                      ZCODE_ACCEPTED_WORK_PQ_PK_BYTES) == 0) &&
              zcl_slhdsa_envelope_verify(
                  (enum zcl_slhdsa_envelope_alg)ZCODE_ACCEPTED_WORK_PQ_ALG,
                  ZCODE_ACCEPTED_WORK_PQ_DOMAIN, wire,
                  ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES, rec.acceptor_pk,
                  ZCODE_ACCEPTED_WORK_PQ_PK_BYTES,
                  wire + ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES,
                  ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES);
    if (ok) {
        memcpy(rec.sig, wire + ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES,
               ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES);
        if (out)
            *out = rec;
    }
    return ok;
}

bool zcode_accepted_work_pq_binds_result(
    const struct zcode_accepted_work_pq *rec,
    const uint8_t expected_task_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES],
    const uint8_t expected_candidate_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES],
    const uint8_t expected_worker_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES])
{
    return rec && expected_task_root && expected_candidate_root &&
           expected_worker_pk &&
           memcmp(rec->task_root, expected_task_root,
                  sizeof rec->task_root) == 0 &&
           memcmp(rec->candidate_root, expected_candidate_root,
                  sizeof rec->candidate_root) == 0 &&
           memcmp(rec->worker_pk, expected_worker_pk,
                  sizeof rec->worker_pk) == 0;
}
