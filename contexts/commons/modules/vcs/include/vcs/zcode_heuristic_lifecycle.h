/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: local-policy-relative lifecycle projection for heuristic evidence,
 *          and the SLH-DSA-SHAKE-192s signed transition proof for it. */
#ifndef ZCL_VCS_ZCODE_HEURISTIC_LIFECYCLE_H
#define ZCL_VCS_ZCODE_HEURISTIC_LIFECYCLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/zcode_attention_bid.h"

#define VCS_ZCODE_HEURISTIC_LIFECYCLE_MAX_STATEMENTS 64u
#define VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_VERSION 1u
#define VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_DOMAIN \
    "zcl.heuristic_lifecycle_snapshot.v1"

enum vcs_zcode_heuristic_lifecycle_status {
    VCS_ZCODE_HEURISTIC_LIFECYCLE_UNDETERMINED = 0,
    VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED = 1,
    VCS_ZCODE_HEURISTIC_LIFECYCLE_RETIRED = 2,
};

enum vcs_zcode_heuristic_lifecycle_reason {
    VCS_ZCODE_HEURISTIC_LIFECYCLE_REASON_NONE = 0,
    VCS_ZCODE_HEURISTIC_LIFECYCLE_REASON_EMPTY = 1,
    VCS_ZCODE_HEURISTIC_LIFECYCLE_REASON_AMBIGUOUS = 2,
};

/* This snapshot is output of caller-owned local acceptance policy. Its roots
 * are canonical, sorted, and exact; a signature or CAS presence alone must
 * never cause a root to enter this set. The caller also owns evidence that
 * the anchor passed the verified attention selector: this fold cannot infer
 * selection from object bytes. It is read-only and creates no authority. */
struct vcs_zcode_heuristic_lifecycle_snapshot_v1 {
    uint16_t schema_version;
    uint16_t statement_count;
    uint8_t local_policy_root[32];
    uint8_t expected_signer[32];
    uint8_t heuristic_root[32];
    uint8_t anchor_statement_root[32];
    uint8_t statement_roots
        [VCS_ZCODE_HEURISTIC_LIFECYCLE_MAX_STATEMENTS][32];
};

struct vcs_zcode_heuristic_lifecycle_report {
    uint8_t status;
    uint8_t reason;
    bool complete;
    uint16_t validated_count;
    uint8_t head_statement_root[32];
    uint8_t snapshot_root[32];
};

/* Resolve the accepted snapshot through the existing workspace CAS, reroot
 * and verify every statement and relation set, then fold one connected,
 * acyclic, unforked chain from the exact RESULT anchor. Only explicit
 * SUPERSESSION and RETRACTION statements are lifecycle transitions;
 * unsupported profiles fail closed. Ambiguous but complete evidence returns
 * OK/UNDETERMINED. Missing, corrupt, forged, or misbound accepted evidence
 * fails closed. Timestamps and input order never choose a winner. The result
 * is a projection only: no task, execution,
 * publication, wallet, consensus, or local-acceptance authority is granted. */
enum vcs_zcode_attention_error vcs_zcode_heuristic_lifecycle_fold(
    const char *workspace,
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report);

/* ── Signed lifecycle proof, pq.v1 ─────────────────────────────────────
 * One steward's SLH-DSA-SHAKE-192s signature over one transition of one
 * heuristic. Its security rests on Keccak alone: SHAKE256 for the signature
 * and SHA3-256 for the envelope digest. A proof is its steward's attestation:
 * it grants no acceptance, selection, execution or publication authority,
 * and nothing here judges the evidence it names.
 *
 * Wire: fixed 16459 bytes, little-endian integers, one canonical encoding.
 *     0   7  magic "Z23HLPQ"
 *     7   1  version = ZCODE_HEURISTIC_LIFECYCLE_PQ_VERSION
 *     8   1  alg     = ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG
 *     9  32  heuristic_root  non-zero: the heuristic that moved
 *    41  32  evidence_root   non-zero: the evidence the move rests on
 *    73  32  parent_root     all zero for an original heuristic, non-zero
 *                            for one derived from that parent
 *   105  48  steward_pk     non-zero: the signing key
 *   153   8  transitioned_at_unix  u64, non-zero, carried and never judged
 *   161   1  from_stage      known, and different from to_stage
 *   162   1  to_stage        known
 *   163   4  trial_count     u32, 1..UINT32_MAX
 *   167   4  lifecycle_flags u32, inside the known flag mask
 *                            ZCODE_HEURISTIC_LIFECYCLE_PQ_KNOWN_FLAGS
 *   171  64  heuristic_slug  1..63 bytes of [a-z0-9._-], NUL, zero tail
 *   235 16224 signature      zcl_slhdsa_envelope over bytes 0..234 under
 *                            ZCODE_HEURISTIC_LIFECYCLE_PQ_DOMAIN
 * 16459 bytes in all; bytes 0..234 are the body. Freshness, replay and
 * steward trust stay the caller's policy. */
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_DOMAIN \
    "z23.zcode.heuristic_lifecycle.pq.v1"
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC "Z23HLPQ"
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC_BYTES 7u
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_VERSION 1u
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG ZCL_SLHDSA_ENV_SHAKE_192S
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_ROOT_BYTES 32u
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_PK_BYTES \
    ((size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE)
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_SK_BYTES \
    ((size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE)
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_SIG_BYTES \
    ((size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE)
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_SLUG_BYTES 64u
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_BODY_BYTES                                \
    (ZCODE_HEURISTIC_LIFECYCLE_PQ_MAGIC_BYTES + 2u +                           \
     3u * ZCODE_HEURISTIC_LIFECYCLE_PQ_ROOT_BYTES +                            \
     ZCODE_HEURISTIC_LIFECYCLE_PQ_PK_BYTES + 8u + 2u + 8u +                    \
     ZCODE_HEURISTIC_LIFECYCLE_PQ_SLUG_BYTES)
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_WIRE_BYTES \
    (ZCODE_HEURISTIC_LIFECYCLE_PQ_BODY_BYTES + \
     ZCODE_HEURISTIC_LIFECYCLE_PQ_SIG_BYTES)

/* A heuristic climbs PROPOSED, TRIAL, CANDIDATE and PROMOTED, and leaves by
 * RETIRED. Any move between two distinct stages is a well-formed transition;
 * whether a move is justified is the steward's to attest, not the wire's. */
enum zcode_heuristic_lifecycle_pq_stage {
    ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_PROPOSED = 1,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_TRIAL = 2,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_CANDIDATE = 3,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_PROMOTED = 4,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_RETIRED = 5,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_COUNT = 6,
};

/* What the steward attests about the trials behind evidence_root. */
enum zcode_heuristic_lifecycle_pq_flag {
    ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_INDEPENDENT_REPLICATION = 1u << 0,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_PREREGISTERED_TRIAL = 1u << 1,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_NON_AUTHOR_REVIEW = 1u << 2,
};

/* The set is closed: any other bit is refused, so a proof carrying a meaning
 * this code does not know never passes as a plain one. */
#define ZCODE_HEURISTIC_LIFECYCLE_PQ_KNOWN_FLAGS \
    (ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_INDEPENDENT_REPLICATION | \
     ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_PREREGISTERED_TRIAL | \
     ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_NON_AUTHOR_REVIEW)

enum zcode_heuristic_lifecycle_pq_error {
    ZCODE_HEURISTIC_LIFECYCLE_PQ_OK = 0,
    /* a required pointer is NULL */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_ARGUMENT_ERROR,
    /* buffers share a byte, or a span wraps the address space */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_OVERLAP_ERROR,
    /* out_cap is below the wire */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_CAPACITY_ERROR,
    /* length or magic */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_WIRE_ERROR,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_VERSION_ERROR,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG_ERROR,
    /* a zero heuristic_root, evidence_root, steward_pk or transitioned_at_unix */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_FIELD_ERROR,
    /* an unknown stage, or from_stage equal to to_stage */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_ERROR,
    /* a zero trial_count */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_TRIAL_ERROR,
    /* a bit outside the known flags */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_FLAG_ERROR,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_SLUG_ERROR,
    /* steward_pk, steward_sk and the proof disagree */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_KEY_ERROR,
    /* the steward is not the pinned one */
    ZCODE_HEURISTIC_LIFECYCLE_PQ_PIN_ERROR,
    ZCODE_HEURISTIC_LIFECYCLE_PQ_SIGNATURE_ERROR,
};

/* Fields follow the wire. signature is filled only by verify; sign ignores
 * it. */
struct zcode_heuristic_lifecycle_pq {
    uint8_t heuristic_root[ZCODE_HEURISTIC_LIFECYCLE_PQ_ROOT_BYTES];
    uint8_t evidence_root[ZCODE_HEURISTIC_LIFECYCLE_PQ_ROOT_BYTES];
    uint8_t parent_root[ZCODE_HEURISTIC_LIFECYCLE_PQ_ROOT_BYTES];
    uint8_t steward_pk[ZCODE_HEURISTIC_LIFECYCLE_PQ_PK_BYTES];
    uint64_t transitioned_at_unix;
    uint8_t from_stage;
    uint8_t to_stage;
    uint32_t trial_count;
    uint32_t lifecycle_flags;
    char heuristic_slug[ZCODE_HEURISTIC_LIFECYCLE_PQ_SLUG_BYTES];
    uint8_t signature[ZCODE_HEURISTIC_LIFECYCLE_PQ_SIG_BYTES];
};

/* Sign proof as steward_pk and write the wire to out. Refuses a NULL
 * argument; any two of proof, steward_pk, steward_sk, out[0..out_cap) and
 * out_len that share a byte or run past the top of the address space; an
 * out_cap below the wire size; a proof that breaks the wire rules; a
 * steward_pk other than proof->steward_pk; and a secret key whose last 48
 * bytes differ from steward_pk. The signature is verified under steward_pk
 * before out is written, so on refusal out and *out_len keep their bytes.
 * Signing is deterministic: one proof and key give one wire. Nothing is
 * allocated; the call needs about 20 KiB of stack. The caller owns steward_sk
 * and cleanses it. */
[[nodiscard]] enum zcode_heuristic_lifecycle_pq_error
zcode_heuristic_lifecycle_pq_sign(
    const struct zcode_heuristic_lifecycle_pq *proof,
    const uint8_t steward_pk[ZCODE_HEURISTIC_LIFECYCLE_PQ_PK_BYTES],
    const uint8_t steward_sk[ZCODE_HEURISTIC_LIFECYCLE_PQ_SK_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Verify wire: its exact size, header and field rules, then the signature
 * under the wire's own steward_pk. A non-NULL expected_steward_pk_opt must
 * equal that key and is compared before the signature is checked; without
 * one the wire proves only that the steward it names signed it. out
 * receives the proof, signature included, only when everything passes, and
 * may be NULL to verify alone. wire, the pin and out must not share a byte.
 * Nothing is allocated; the call needs about 20 KiB of stack. */
[[nodiscard]] enum zcode_heuristic_lifecycle_pq_error
zcode_heuristic_lifecycle_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_steward_pk_opt
        [ZCODE_HEURISTIC_LIFECYCLE_PQ_PK_BYTES],
    struct zcode_heuristic_lifecycle_pq *out);

/* True when proof moves exactly expected_heuristic_root into PROMOTED. A
 * pure comparison of two fields: no signature is checked, so apply it to a
 * proof that verify accepted. A NULL argument never matches, and an all-zero
 * expected root never matches a verified proof, whose heuristic_root is
 * never zero. */
[[nodiscard]] bool zcode_heuristic_lifecycle_pq_is_promoted(
    const struct zcode_heuristic_lifecycle_pq *proof,
    const uint8_t expected_heuristic_root
        [ZCODE_HEURISTIC_LIFECYCLE_PQ_ROOT_BYTES]);

#endif /* ZCL_VCS_ZCODE_HEURISTIC_LIFECYCLE_H */
