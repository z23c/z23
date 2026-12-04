/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical simulation-only epoch proposal over signed v2 claims,
 * and an allocation-free SLH-DSA-SHAKE-192s claim-epoch envelope. */
#ifndef ZCL_VCS_ZCODE_CLAIM_EPOCH_H
#define ZCL_VCS_ZCODE_CLAIM_EPOCH_H

#include "vcs/zcode_commons.h"

#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_CLAIM_EPOCH_DOMAIN \
    "zcl.zcode.claim_epoch_proposal.v2"
#define VCS_ZCODE_CLAIM_EPOCH_VERSION VCS_ZCODE_CREATION_CLAIM_V2_VERSION
#define VCS_ZCODE_CLAIM_EPOCH_HEADER_BYTES 228u
#define VCS_ZCODE_CLAIM_EPOCH_MAX_SELECTED VCS_ZCODE_COMMONS_MAX_CLAIMS
#define VCS_ZCODE_CLAIM_EPOCH_MAX_WIRE_BYTES \
    (VCS_ZCODE_CLAIM_EPOCH_HEADER_BYTES + \
     VCS_ZCODE_CLAIM_EPOCH_MAX_SELECTED * 32u)
#define VCS_ZCODE_CLAIM_EPOCH_KAT_ROOT \
    "991d9075d085d2d90bb9b86d7bbebe5ae4aa967d4ea13604a4834921fd4a5623"

enum vcs_zcode_claim_epoch_error {
    VCS_ZCODE_CLAIM_EPOCH_OK = 0,
    VCS_ZCODE_CLAIM_EPOCH_NULL,
    VCS_ZCODE_CLAIM_EPOCH_ALLOC,
    VCS_ZCODE_CLAIM_EPOCH_SIZE,
    VCS_ZCODE_CLAIM_EPOCH_MAGIC,
    VCS_ZCODE_CLAIM_EPOCH_VERSION_ERROR,
    VCS_ZCODE_CLAIM_EPOCH_FLAGS,
    VCS_ZCODE_CLAIM_EPOCH_RESERVED,
    VCS_ZCODE_CLAIM_EPOCH_ROOT,
    VCS_ZCODE_CLAIM_EPOCH_TIME,
    VCS_ZCODE_CLAIM_EPOCH_COUNT,
    VCS_ZCODE_CLAIM_EPOCH_SUM,
    VCS_ZCODE_CLAIM_EPOCH_DUPLICATE,
    VCS_ZCODE_CLAIM_EPOCH_SELECTION,
};

struct vcs_zcode_claim_epoch_proposal_v2 {
    uint16_t schema_version;
    uint16_t flags;
    uint64_t epoch;
    uint64_t cutoff_height;
    int64_t cutoff_mtp;
    uint64_t epoch_capacity_atoms;
    uint64_t selected_atoms;
    uint64_t expired_capacity_atoms;
    uint64_t recipient_cap_atoms;
    uint64_t lineage_cap_atoms;
    uint32_t claim_count;
    uint32_t selected_count;
    uint32_t deferred_count;
    uint32_t invalid_count;
    uint8_t first_category;
    uint8_t previous_epoch_root[32];
    uint8_t policy_root[32];
    uint8_t claim_projection_root[32];
    uint8_t epoch_selection_root[32];
    uint8_t (*selected_claim_roots)[32];
};

const char *vcs_zcode_claim_epoch_error_string(
    enum vcs_zcode_claim_epoch_error error);
void vcs_zcode_claim_epoch_init(
    struct vcs_zcode_claim_epoch_proposal_v2 *proposal);
void vcs_zcode_claim_epoch_free(
    struct vcs_zcode_claim_epoch_proposal_v2 *proposal);
enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_validate(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal);
enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_encode(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal,
    uint8_t **wire_out, size_t *wire_len_out);
enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_decode(
    struct vcs_zcode_claim_epoch_proposal_v2 *out,
    const uint8_t *wire, size_t wire_len);
enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_root(
    const struct vcs_zcode_claim_epoch_proposal_v2 *proposal,
    uint8_t out[32]);

/* Copies the complete selected-root set out of caller-owned selection input.
 * The proposal remains simulation evidence only; it grants no mint authority. */
enum vcs_zcode_claim_epoch_error vcs_zcode_claim_epoch_from_selection(
    const struct vcs_zcode_epoch_selection_v2 *input,
    const uint8_t policy_root[32],
    const uint8_t claim_projection_root[32],
    const struct vcs_zcode_epoch_selection_result_v2 *result,
    struct vcs_zcode_claim_epoch_proposal_v2 *out);

/* SLH-DSA-SHAKE-192s epoch envelope (HASH_PQ_ONLY). No elliptic curve and
 * no lattice. The signature is pure FIPS 205 via slhdsa_envelope under
 * VCS_CLAIM_EPOCH_PQ_DOMAIN. It authenticates one steward announcement.
 * It does not mint, spend, or change consensus.
 *
 * Wire, little-endian, no padding:
 *   domain including its terminating NUL
 *   epoch_root[32] | prev_epoch_root[32] | claims_merkle_root[32]
 *   steward_pk[48] | epoch_number u64 | opened_at_unix i64 | closes_at_unix i64
 *   claim_count u32 | epoch_flags u32 | epoch_slug[64]
 *   signature[16224]
 * epoch_slug is non-empty, NUL-terminated, zero-padded, and each byte
 * before the NUL is in [a-z0-9._/-]. opened_at_unix must be <= closes_at_unix.
 * The signature field is not part of the signed body; verify fills it.
 * Sign ignores it. Every integer is little-endian on the wire. */
#define VCS_CLAIM_EPOCH_PQ_DOMAIN "z23.zcode.claim_epoch.pq.v1"
#define VCS_CLAIM_EPOCH_PQ_ROOT_BYTES 32u
#define VCS_CLAIM_EPOCH_PQ_PK_BYTES 48u
#define VCS_CLAIM_EPOCH_PQ_SK_BYTES 96u
#define VCS_CLAIM_EPOCH_PQ_SIG_BYTES 16224u
#define VCS_CLAIM_EPOCH_PQ_SLUG_BYTES 64u
#define VCS_CLAIM_EPOCH_PQ_PK_OFFSET VCS_CLAIM_EPOCH_PQ_PK_BYTES
#define VCS_CLAIM_EPOCH_PQ_OFF_EPOCH_ROOT 0u
#define VCS_CLAIM_EPOCH_PQ_OFF_PREV_ROOT 32u
#define VCS_CLAIM_EPOCH_PQ_OFF_CLAIMS_ROOT 64u
#define VCS_CLAIM_EPOCH_PQ_OFF_STEWARD_PK 96u
#define VCS_CLAIM_EPOCH_PQ_OFF_EPOCH_NUMBER 144u
#define VCS_CLAIM_EPOCH_PQ_OFF_OPENED 152u
#define VCS_CLAIM_EPOCH_PQ_OFF_CLOSES 160u
#define VCS_CLAIM_EPOCH_PQ_OFF_CLAIM_COUNT 168u
#define VCS_CLAIM_EPOCH_PQ_OFF_FLAGS 172u
#define VCS_CLAIM_EPOCH_PQ_OFF_SLUG 176u
#define VCS_CLAIM_EPOCH_PQ_BODY_BYTES \
    (VCS_CLAIM_EPOCH_PQ_OFF_SLUG + VCS_CLAIM_EPOCH_PQ_SLUG_BYTES)
#define VCS_CLAIM_EPOCH_PQ_BODY_OFFSET (sizeof(VCS_CLAIM_EPOCH_PQ_DOMAIN))
#define VCS_CLAIM_EPOCH_PQ_SIG_OFFSET \
    (VCS_CLAIM_EPOCH_PQ_BODY_OFFSET + VCS_CLAIM_EPOCH_PQ_BODY_BYTES)
#define VCS_CLAIM_EPOCH_PQ_WIRE_BYTES \
    (VCS_CLAIM_EPOCH_PQ_SIG_OFFSET + VCS_CLAIM_EPOCH_PQ_SIG_BYTES)

struct vcs_claim_epoch_pq {
    uint8_t epoch_root[VCS_CLAIM_EPOCH_PQ_ROOT_BYTES];
    uint8_t prev_epoch_root[VCS_CLAIM_EPOCH_PQ_ROOT_BYTES];
    uint8_t claims_merkle_root[VCS_CLAIM_EPOCH_PQ_ROOT_BYTES];
    uint8_t steward_pk[VCS_CLAIM_EPOCH_PQ_PK_BYTES];
    uint64_t epoch_number;
    int64_t opened_at_unix;
    int64_t closes_at_unix;
    uint32_t claim_count;
    uint32_t epoch_flags;
    char epoch_slug[VCS_CLAIM_EPOCH_PQ_SLUG_BYTES];
    uint8_t signature[VCS_CLAIM_EPOCH_PQ_SIG_BYTES];
};

/* Sign into out[0, out_cap). On success *out_len is the exact wire size.
 * Self-verifies the SLH-DSA signature before any byte is written to out.
 * Rejects NULL, a bad slug or window, a secret key whose embedded public
 * key differs from steward_pk, and any address-space overlap among epoch,
 * sk, the full out_cap span, and out_len. On those overlaps nothing is
 * written. After the ranges are known to be disjoint, failure sets
 * *out_len to 0 and leaves out unchanged. The caller wipes sk. */
[[nodiscard]] bool vcs_claim_epoch_pq_sign(
    const struct vcs_claim_epoch_pq *epoch,
    const uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Authenticate one wire. steward_pin is optional: NULL accepts any steward,
 * and a non-NULL pin is 48 bytes compared in constant time BEFORE the
 * SLH-DSA verification. out may be NULL. On success out receives the
 * record, including the signature. On failure a non-overlapping out is
 * zeroed and an overlapping out is left untouched. */
[[nodiscard]] bool vcs_claim_epoch_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *steward_pin,
    struct vcs_claim_epoch_pq *out);

/* True when the record is well-formed and
 * opened_at_unix <= now_unix <= closes_at_unix. Does not verify a signature. */
[[nodiscard]] bool vcs_claim_epoch_pq_active(
    const struct vcs_claim_epoch_pq *epoch, int64_t now_unix);

#endif /* ZCL_VCS_ZCODE_CLAIM_EPOCH_H */
