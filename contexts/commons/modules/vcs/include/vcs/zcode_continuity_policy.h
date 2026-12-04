/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical continuity policies, v1 simulation-only and PQ-signed. */
#ifndef ZCL_VCS_ZCODE_CONTINUITY_POLICY_H
#define ZCL_VCS_ZCODE_CONTINUITY_POLICY_H

#include "vcs/zcode_patronage.h"
#include "vcs/zcode_creation_attribution.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_score_receipt.h"

#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_CONTINUITY_POLICY_DOMAIN \
    "zcl.zcode.continuity_policy.v1"
#define VCS_ZCODE_CONTINUITY_POLICY_ROOT_DOMAIN \
    "zcl.zcode.continuity_policy.root.v1"
#define VCS_ZCODE_CONTINUITY_EVENT_KEY_DOMAIN \
    "zcl.zcode.continuity_event_key.v1"
#define VCS_ZCODE_CREATION_EVENT_KEY_DOMAIN \
    "zcl.zcode.creation_event_key.v1"
#define VCS_ZCODE_CONTINUITY_POLICY_VERSION 1u
#define VCS_ZCODE_CONTINUITY_POLICY_BODY_BYTES 352u
#define VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES 416u

#define VCS_ZCODE_CONTINUITY_BORN_RED_FIX UINT16_C(0x0001)
#define VCS_ZCODE_CONTINUITY_SECURITY_FIX UINT16_C(0x0002)
#define VCS_ZCODE_CONTINUITY_INDEPENDENT_REPRODUCTION UINT16_C(0x0004)
#define VCS_ZCODE_CONTINUITY_COMPATIBILITY UINT16_C(0x0008)
#define VCS_ZCODE_CONTINUITY_PRESERVATION UINT16_C(0x0010)
#define VCS_ZCODE_CONTINUITY_ALLOWED_EVENT_MASK \
    (VCS_ZCODE_CONTINUITY_BORN_RED_FIX | \
     VCS_ZCODE_CONTINUITY_SECURITY_FIX | \
     VCS_ZCODE_CONTINUITY_INDEPENDENT_REPRODUCTION | \
     VCS_ZCODE_CONTINUITY_COMPATIBILITY | \
     VCS_ZCODE_CONTINUITY_PRESERVATION)

#define VCS_ZCODE_CONTINUITY_NO_AUTHORITY 0x01u
#define VCS_ZCODE_CONTINUITY_SIMULATION_ONLY 0x02u
#define VCS_ZCODE_CONTINUITY_ANONYMOUS_DISPLAY 0x04u

enum vcs_zcode_continuity_error {
    VCS_ZCODE_CONTINUITY_OK = 0,
    VCS_ZCODE_CONTINUITY_NULL,
    VCS_ZCODE_CONTINUITY_WIRE_SIZE,
    VCS_ZCODE_CONTINUITY_MAGIC,
    VCS_ZCODE_CONTINUITY_VERSION,
    VCS_ZCODE_CONTINUITY_EVENT_MASK,
    VCS_ZCODE_CONTINUITY_FLAGS,
    VCS_ZCODE_CONTINUITY_ROOT,
    VCS_ZCODE_CONTINUITY_TRANSITION,
    VCS_ZCODE_CONTINUITY_CAP,
    VCS_ZCODE_CONTINUITY_TIME,
    VCS_ZCODE_CONTINUITY_SEQUENCE,
    VCS_ZCODE_CONTINUITY_SIGNATURE,
    VCS_ZCODE_CONTINUITY_CONTEXT,
    VCS_ZCODE_CONTINUITY_CAS,
    VCS_ZCODE_CONTINUITY_NETWORK,
    VCS_ZCODE_CONTINUITY_CONTRIBUTOR,
    VCS_ZCODE_CONTINUITY_PACKAGE,
    VCS_ZCODE_CONTINUITY_RELEASE,
    VCS_ZCODE_CONTINUITY_PROOF_POLICY,
};

struct vcs_zcode_continuity_policy_v1 {
    uint16_t schema_version;
    uint16_t event_mask;
    uint8_t flags;
    uint8_t network_genesis_root[32];
    uint8_t zc23_token_or_simulation_root[32];
    uint8_t patron_contributor_binding_root[32];
    uint8_t patron_zid_pubkey[32];
    uint8_t package_root[32];
    uint8_t current_release_root[32];
    uint8_t from_capsule_root[32];
    uint8_t to_capsule_root[32];
    uint8_t proof_policy_root[32];
    uint32_t maximum_cycles;
    uint64_t per_cycle_cap_atoms;
    uint64_t total_cap_atoms;
    int64_t created_unix;
    int64_t expires_unix;
    uint64_t sequence;
    uint8_t signature[64];
};

const char *vcs_zcode_continuity_error_string(
    enum vcs_zcode_continuity_error error);
enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_validate(
    const struct vcs_zcode_continuity_policy_v1 *policy);
enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_serialize(
    const struct vcs_zcode_continuity_policy_v1 *policy,
    uint8_t out[VCS_ZCODE_CONTINUITY_POLICY_WIRE_BYTES]);
enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_continuity_policy_v1 *out);
enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_root(
    const struct vcs_zcode_continuity_policy_v1 *policy, uint8_t out[32]);
enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_seal(
    struct vcs_zcode_continuity_policy_v1 *policy,
    const uint8_t secret[32], const uint8_t pubkey[32]);
enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_verify(
    const struct vcs_zcode_continuity_policy_v1 *policy, int64_t now_unix);
enum vcs_zcode_continuity_error vcs_zcode_continuity_policy_verify_cas(
    const struct vcs_zcode_continuity_policy_v1 *policy,
    const struct vcs_zcode_patronage_validation_context *context);
enum vcs_zcode_continuity_error vcs_zcode_continuity_event_key(
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_continuity_policy_v1 *policy,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_score_receipt_v1 *score, uint8_t out[32]);

/* Neutral duplicate identity for continuity creation.  It is derived only
 * from registered creation evidence and never from a patronage policy, so a
 * useful repair/reproduction/preservation exists independently of funding.
 * SECURITY_FIX deliberately aliases BORN_RED_FIX until a future wire binds
 * a structured security-finding authority. */
enum vcs_zcode_continuity_error vcs_zcode_creation_event_key(
    const struct vcs_zcode_creation_attribution_v1 *attribution,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_score_receipt_v1 *score, uint8_t out[32]);

/* ── Signed decentralized continuity policy (FIPS 205 SLH-DSA-SHAKE-192s) ──
 *
 * A custodian's signed statement of how a package outlives any one operator:
 * which policy and recovery manifest govern, which distinct key recovers when
 * the custodian cannot, for which window, and how many mirrors no older than
 * max_stale_seconds a recovery needs. The signature is a slhdsa_envelope
 * signature under ZCODE_CONTINUITY_POLICY_PQ_DOMAIN, using SHA3-256 envelope
 * hashing and the SHAKE256-based signature scheme.
 *
 * Wire: fixed 16486 bytes, little-endian integers, one canonical encoding.
 *      0   8  magic "ZCCPPQ\r\n"
 *      8   1  version = ZCODE_CONTINUITY_POLICY_PQ_VERSION
 *      9   1  alg = ZCODE_CONTINUITY_POLICY_PQ_ALG
 *     10  32  policy_root            non-zero
 *     42  32  recovery_manifest_root non-zero
 *     74  48  custodian_pk           non-zero, differs from backup_pk
 *    122  48  backup_pk              non-zero
 *    170   8  effective_at_unix      positive
 *    178   8  expires_at_unix        not before effective_at_unix
 *    186   4  min_mirror_quorum      at least 1
 *    190   4  max_stale_seconds      at least 1
 *    194   4  continuity_flags       zero in version 1
 *    198  64  policy_slug            [a-z0-9._-], a NUL, a zero tail
 *    262 16224 signature over bytes 0..261
 * Bytes 0..261 are the body. Sign and verify apply the same field rules. */
#define ZCODE_CONTINUITY_POLICY_PQ_DOMAIN \
    "z23.zcode.continuity_policy.pq.v1"
#define ZCODE_CONTINUITY_POLICY_PQ_MAGIC "ZCCPPQ\r\n"
#define ZCODE_CONTINUITY_POLICY_PQ_MAGIC_BYTES 8u
#define ZCODE_CONTINUITY_POLICY_PQ_HEADER_BYTES 10u
#define ZCODE_CONTINUITY_POLICY_PQ_VERSION 1u
#define ZCODE_CONTINUITY_POLICY_PQ_ALG 1u
#define ZCODE_CONTINUITY_POLICY_PQ_ROOT_BYTES 32u
#define ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES 48u
#define ZCODE_CONTINUITY_POLICY_PQ_SK_BYTES 96u
#define ZCODE_CONTINUITY_POLICY_PQ_SIG_BYTES 16224u
#define ZCODE_CONTINUITY_POLICY_PQ_SLUG_BYTES 64u
#define ZCODE_CONTINUITY_POLICY_PQ_BODY_BYTES 262u
#define ZCODE_CONTINUITY_POLICY_PQ_WIRE_BYTES \
    (ZCODE_CONTINUITY_POLICY_PQ_BODY_BYTES + \
     ZCODE_CONTINUITY_POLICY_PQ_SIG_BYTES)

/* Version 1 defines no flag bit, so the word must be zero. */
#define ZCODE_CONTINUITY_POLICY_PQ_KNOWN_FLAGS UINT32_C(0)

enum zcode_continuity_policy_pq_error {
    ZCODE_CONTINUITY_POLICY_PQ_OK = 0,
    ZCODE_CONTINUITY_POLICY_PQ_NULL_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_OVERLAP_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_SIZE_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_MAGIC_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_VERSION_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_ALG_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_ROOT_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_CUSTODIAN_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_TIME_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_QUORUM_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_STALE_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_FLAGS_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_SLUG_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_KEY_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_PIN_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_SIGNATURE_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_NOT_YET_EFFECTIVE_ERROR,
    ZCODE_CONTINUITY_POLICY_PQ_EXPIRED_ERROR,
};

/* signature holds the wire's signature after verify. It is not signed and
 * sign ignores it. */
struct zcode_continuity_policy_pq {
    uint8_t policy_root[ZCODE_CONTINUITY_POLICY_PQ_ROOT_BYTES];
    uint8_t recovery_manifest_root[ZCODE_CONTINUITY_POLICY_PQ_ROOT_BYTES];
    uint8_t custodian_pk[ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES];
    uint8_t backup_pk[ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES];
    int64_t effective_at_unix;
    int64_t expires_at_unix;
    uint32_t min_mirror_quorum;
    uint32_t max_stale_seconds;
    uint32_t continuity_flags;
    char policy_slug[ZCODE_CONTINUITY_POLICY_PQ_SLUG_BYTES];
    uint8_t signature[ZCODE_CONTINUITY_POLICY_PQ_SIG_BYTES];
};

const char *zcode_continuity_policy_pq_error_string(
    enum zcode_continuity_policy_pq_error error);

/* Sign policy as its custodian. custodian_sk is a FIPS 205 secret key whose
 * last 48 bytes are policy->custodian_pk. policy, custodian_sk[0..96),
 * out[0..out_cap) and *out_len must each end inside the address space and
 * share no byte. A NULL pointer answers NULL_ERROR and such a span answers
 * OVERLAP_ERROR; neither reads or writes anything. Past that check *out_len
 * is 0 on every refusal. The wire is built in private storage and checked
 * with zcode_continuity_policy_pq_verify before out receives it, so out is
 * written only on success. Signing is deterministic: one policy and key give
 * one wire, and each of the three calls keeps about 16 KiB on the stack.
 * The caller owns custodian_sk and wipes it with memory_cleanse(). */
[[nodiscard]] enum zcode_continuity_policy_pq_error
zcode_continuity_policy_pq_sign(
    const struct zcode_continuity_policy_pq *policy,
    const uint8_t custodian_sk[ZCODE_CONTINUITY_POLICY_PQ_SK_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Decode wire and check the signature under the wire's own custodian_pk. A
 * non-NULL expected_custodian_pk must equal that key; it is compared once
 * the wire is decoded, before the fields are judged or the signature is
 * verified. out may be NULL to verify alone. wire[0..wire_len), the expected
 * key and out follow the same span rule. Past that check out is all zero
 * unless the whole wire verifies. */
[[nodiscard]] enum zcode_continuity_policy_pq_error
zcode_continuity_policy_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_custodian_pk[ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES],
    struct zcode_continuity_policy_pq *out);

/* OK only when the wire verifies exactly as
 * zcode_continuity_policy_pq_verify requires and now_unix lies in
 * [effective_at_unix, expires_at_unix); a verified policy outside that
 * window answers NOT_YET_EFFECTIVE_ERROR or EXPIRED_ERROR. The signature is
 * verified on every call. out follows the verify span rule and is all zero
 * unless the answer is OK. */
[[nodiscard]] enum zcode_continuity_policy_pq_error
zcode_continuity_policy_pq_active(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_custodian_pk[ZCODE_CONTINUITY_POLICY_PQ_PK_BYTES],
    int64_t now_unix, struct zcode_continuity_policy_pq *out);

#endif /* ZCL_VCS_ZCODE_CONTINUITY_POLICY_H */
