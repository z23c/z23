/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Verified view of a PROVEN ZCODE lane chain; FIPS 205 receipts. */

#ifndef ZCL_VCS_ZCODE_ACCEPTED_WORK_H
#define ZCL_VCS_ZCODE_ACCEPTED_WORK_H

#include "vcs/zcode_dev.h"
#include "vcs/zcode_lane.h"

#include <stdint.h>

/* This is a derived view, not a new canonical object. accepted_work_root is
 * the existing PROVEN lane-receipt root. The three receipts remain the
 * authority in the workspace CAS. */
struct vcs_zcode_accepted_work_v1 {
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_zcode_proof_policy_v1 policy;
    struct vcs_zcode_lane_receipt_v1 frontier;
    struct vcs_zcode_lane_receipt_v1 candidate_lane;
    struct vcs_zcode_lane_receipt_v1 proven;
    uint8_t task_root[32];
    uint8_t candidate_root[32];
    uint8_t proof_policy_root[32];
    uint8_t proof_set_root[32];
    uint8_t frontier_root[32];
    uint8_t candidate_lane_root[32];
    uint8_t accepted_work_root[32];
    uint8_t expected_signer[32];
};

/* Reload and rehash the complete existing FRONTIER -> CANDIDATE -> PROVEN
 * chain from CAS. Signatures are checked against candidate.author_pubkey,
 * never against a key supplied by the receipt itself. Every proof-set member
 * is reloaded, re-rooted, signature-checked and candidate-bound. */
bool vcs_zcode_accepted_work_resolve(
    const char *workspace, const uint8_t accepted_work_root[32],
    int64_t now_unix, struct vcs_zcode_accepted_work_v1 *out);

/* ── Signed accepted-work receipt (FIPS 205 SLH-DSA-SHAKE-192s) ─────────
 * One acceptor's signature over the result it accepts. Security rests on
 * SHAKE256 and the envelope's SHA3-256; no elliptic-curve or lattice
 * primitive takes part.
 *
 * Wire: fixed 16534 bytes, little-endian integers, one canonical encoding.
 *     0   8  magic "ZCAWPQ\r\n"
 *     8   1  version = ZCODE_ACCEPTED_WORK_PQ_VERSION
 *     9   1  alg = ZCODE_ACCEPTED_WORK_PQ_ALG
 *    10  32  task_root          non-zero
 *    42  32  candidate_root     non-zero
 *    74  32  review_quorum_root non-zero
 *   106  32  repro_root         non-zero
 *   138 48  acceptor_pk         non-zero, differs from worker_pk
 *   186 48  worker_pk           non-zero
 *   234  8  accepted_at_unix
 *   242  4  accept_flags        within ZCODE_ACCEPTED_WORK_PQ_ACCEPT_FLAG_MASK
 *   246 64  lane_name           [a-z0-9._-], NUL-terminated, zero tail
 *   310 16224 signature over bytes 0..309, a slhdsa_envelope signature
 * under ZCODE_ACCEPTED_WORK_PQ_DOMAIN. Bytes 0..309 are the body.
 *
 * accepted_at_unix is carried, never judged: freshness and replay are the
 * caller's policy, exactly like the acceptor pin. */
#define ZCODE_ACCEPTED_WORK_PQ_MAGIC "ZCAWPQ\r\n"
#define ZCODE_ACCEPTED_WORK_PQ_MAGIC_BYTES 8u
#define ZCODE_ACCEPTED_WORK_PQ_DOMAIN "z23.zcode.accepted_work.pq.v1"
#define ZCODE_ACCEPTED_WORK_PQ_VERSION 1u
#define ZCODE_ACCEPTED_WORK_PQ_ALG 1u
#define ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES 32u
#define ZCODE_ACCEPTED_WORK_PQ_PK_BYTES 48u
#define ZCODE_ACCEPTED_WORK_PQ_SK_BYTES 96u
#define ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES 16224u
#define ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES 64u
#define ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES 310u
#define ZCODE_ACCEPTED_WORK_PQ_WIRE_BYTES \
    (ZCODE_ACCEPTED_WORK_PQ_BODY_BYTES + ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES)

/* What the acceptor attests beyond accepting: the proof-policy flag bits
 * it verified as satisfied. The mask is closed; any other bit is refused. */
enum zcode_accepted_work_pq_flag {
    ZCODE_ACCEPTED_WORK_PQ_ACCEPT_INDEPENDENT_SIGNERS = 1u << 0,
    ZCODE_ACCEPTED_WORK_PQ_ACCEPT_RELEASE_BYTE_IDENTITY = 1u << 1,
};

#define ZCODE_ACCEPTED_WORK_PQ_ACCEPT_FLAG_MASK \
    (ZCODE_ACCEPTED_WORK_PQ_ACCEPT_INDEPENDENT_SIGNERS | \
     ZCODE_ACCEPTED_WORK_PQ_ACCEPT_RELEASE_BYTE_IDENTITY)

/* sig is produced by zcode_accepted_work_pq_sign and is ignored when
 * signing. lane_name holds 1..63 bytes and a zero tail. */
struct zcode_accepted_work_pq {
    uint8_t task_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES];
    uint8_t candidate_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES];
    uint8_t review_quorum_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES];
    uint8_t repro_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES];
    uint8_t acceptor_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES];
    uint8_t worker_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES];
    uint64_t accepted_at_unix;
    uint32_t accept_flags;
    char lane_name[ZCODE_ACCEPTED_WORK_PQ_LANE_NAME_BYTES];
    uint8_t sig[ZCODE_ACCEPTED_WORK_PQ_SIG_BYTES];
};

/* Sign rec as acceptor_pk. Refuses a NULL argument, out_cap below the wire
 * size, any two of rec, acceptor_pk, acceptor_sk, out[0..out_cap) and
 * *out_len that share a byte or run past the top of the address space, a
 * record that breaks the wire rules, an acceptor_pk other than
 * rec->acceptor_pk, and a secret key whose last 48 bytes differ from
 * acceptor_pk. The signature is verified against acceptor_pk before out is
 * written; on failure out and *out_len keep their bytes. Signing is
 * deterministic, so one record and key give one wire. The caller owns
 * acceptor_sk and cleanses it. */
[[nodiscard]] bool zcode_accepted_work_pq_sign(
    const struct zcode_accepted_work_pq *rec,
    const uint8_t acceptor_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES],
    const uint8_t acceptor_sk[ZCODE_ACCEPTED_WORK_PQ_SK_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Verify wire: its exact length, the header and field rules, then the
 * signature under the wire's own acceptor_pk. A non-NULL
 * expected_acceptor_pk_opt must equal that key and is compared before the
 * signature is checked. Without it the wire proves only that the acceptor
 * it names signed it. out may be NULL to verify alone, and may overlap
 * wire. Nothing is written unless the whole wire verifies. */
[[nodiscard]] bool zcode_accepted_work_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_acceptor_pk_opt[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES],
    struct zcode_accepted_work_pq *out);

/* True when rec names exactly this task, this candidate and this worker.
 * A pure comparison of those three fields: no signature is checked. */
[[nodiscard]] bool zcode_accepted_work_pq_binds_result(
    const struct zcode_accepted_work_pq *rec,
    const uint8_t expected_task_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES],
    const uint8_t expected_candidate_root[ZCODE_ACCEPTED_WORK_PQ_ROOT_BYTES],
    const uint8_t expected_worker_pk[ZCODE_ACCEPTED_WORK_PQ_PK_BYTES]);

#endif /* ZCL_VCS_ZCODE_ACCEPTED_WORK_H */
