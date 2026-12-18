/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical signed ZC23 creation claim objects (v2 and FIPS 205 pq.v1). */
#ifndef ZCL_VCS_ZCODE_CREATION_CLAIM_H
#define ZCL_VCS_ZCODE_CREATION_CLAIM_H

#include "vcs/zcode_commons.h"

#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"

#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_CREATION_CLAIM_SIGNING_DOMAIN \
    "zcl.zcode.creation_claim.signature.v2"
#define VCS_ZCODE_CREATION_CLAIM_WIRE_BYTES 288u
#define VCS_ZCODE_CREATION_CLAIM_UNSIGNED_BYTES 224u
#define VCS_ZCODE_CREATION_CLAIM_KAT_ROOT \
    "b71cb990297e455c68365f3c79d078877d74b0ef989002923cf1589f34fcf07f"

enum vcs_zcode_creation_claim_error {
    VCS_ZCODE_CREATION_CLAIM_OK = 0,
    VCS_ZCODE_CREATION_CLAIM_NULL,
    VCS_ZCODE_CREATION_CLAIM_WIRE_SIZE,
    VCS_ZCODE_CREATION_CLAIM_MAGIC_ERROR,
    VCS_ZCODE_CREATION_CLAIM_V2_VERSION_ERROR,
    VCS_ZCODE_CREATION_CLAIM_FLAGS,
    VCS_ZCODE_CREATION_CLAIM_ENUM,
    VCS_ZCODE_CREATION_CLAIM_ROOT,
    VCS_ZCODE_CREATION_CLAIM_TIME,
    VCS_ZCODE_CREATION_CLAIM_SIGNATURE,
    VCS_ZCODE_CREATION_CLAIM_PQ_VERSION_ERROR,
    VCS_ZCODE_CREATION_CLAIM_PQ_ALG_ERROR,
    VCS_ZCODE_CREATION_CLAIM_SLUG_ERROR,
    VCS_ZCODE_CREATION_CLAIM_KEY_ERROR,
    VCS_ZCODE_CREATION_CLAIM_PIN_ERROR,
    VCS_ZCODE_CREATION_CLAIM_OVERLAP_ERROR,
};

/* claim_root is the CAS root of these signed bytes and is populated only in
 * the selection projection. It is deliberately not self-serialized here. */
struct vcs_zcode_creation_claim_wire_v2 {
    uint16_t schema_version;
    uint16_t flags;
    uint16_t category;
    uint16_t reserved;
    uint8_t recipient_binding_root[32];
    uint8_t workspace_lineage_root[32];
    uint8_t semantic_lineage_root[32];
    uint8_t evidence_root[32];
    uint8_t commons_admission_root[32];
    uint64_t maturity_height;
    int64_t maturity_mtp;
    uint8_t signer_pubkey[32];
    uint8_t signature[64];
};

enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_validate(
    const struct vcs_zcode_creation_claim_wire_v2 *claim);
enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_sign(
    struct vcs_zcode_creation_claim_wire_v2 *claim,
    const uint8_t signer_seed[32]);
enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_encode(
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    uint8_t *wire, size_t wire_capacity, size_t *wire_len);
enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_decode(
    struct vcs_zcode_creation_claim_wire_v2 *out,
    const uint8_t *wire, size_t wire_len);
enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_wire_v2_root(
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    uint8_t out[32]);
void vcs_zcode_creation_claim_wire_v2_selection(
    const struct vcs_zcode_creation_claim_wire_v2 *claim,
    const uint8_t claim_root[32],
    struct vcs_zcode_creation_claim_v2 *out);

/* FIPS 205 SLH-DSA-SHAKE-192s signed creation claim, pq.v1: one fixed
 * 16460-byte wire, little-endian, no padding.
 *
 * WIRE LAYOUT
 *     0  magic           [6]  "ZCCLPQ"
 *     6  version         u8   = VCS_ZCODE_CREATION_CLAIM_PQ_VERSION
 *     7  alg             u8   = VCS_ZCODE_CREATION_CLAIM_PQ_ALG
 *     8  work_root       [32]
 *    40  parent_work_root[32] all zero for an original creation
 *    72  license_root    [32]
 *   104  creator_pk      [48] SLH-DSA-SHAKE-192s public key
 *   152  epoch_index     u64
 *   160  claimed_at_unix u64
 *   168  claim_flags     u32
 *   172  work_slug       [64]
 *   236  signature       [16224] zcl_slhdsa_envelope over bytes 0..235 under
 *                               VCS_ZCODE_CREATION_CLAIM_PQ_DOMAIN
 * Nothing is allocated. */
#define VCS_ZCODE_CREATION_CLAIM_PQ_DOMAIN "z23.zcode.creation_claim.pq.v1"
#define VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC "ZCCLPQ"
#define VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC_BYTES 6u
#define VCS_ZCODE_CREATION_CLAIM_PQ_VERSION 1
#define VCS_ZCODE_CREATION_CLAIM_PQ_ALG ZCL_SLHDSA_ENV_SHAKE_192S
#define VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES 32u
#define VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES \
    ((size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE)
#define VCS_ZCODE_CREATION_CLAIM_PQ_SK_BYTES \
    ((size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE)
#define VCS_ZCODE_CREATION_CLAIM_PQ_SIG_BYTES \
    ((size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE)
#define VCS_ZCODE_CREATION_CLAIM_PQ_SLUG_BYTES 64u
/* pq.v1 defines no claim flag. Every set bit is refused, so a claim carrying
 * semantics this code does not know never passes as a plain one. */
#define VCS_ZCODE_CREATION_CLAIM_PQ_KNOWN_FLAGS 0u
#define VCS_ZCODE_CREATION_CLAIM_PQ_BODY_BYTES                                   \
    (VCS_ZCODE_CREATION_CLAIM_PQ_MAGIC_BYTES + 2u +                              \
     3u * VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES +                                \
     VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES + 8u + 8u + 4u +                        \
     VCS_ZCODE_CREATION_CLAIM_PQ_SLUG_BYTES)
#define VCS_ZCODE_CREATION_CLAIM_PQ_WIRE_BYTES                                   \
    (VCS_ZCODE_CREATION_CLAIM_PQ_BODY_BYTES +                                    \
     VCS_ZCODE_CREATION_CLAIM_PQ_SIG_BYTES)

/* version and alg are constants of the format and are not stored.
 * parent_work_root is all zero for an original creation and non-zero for a
 * derived work. signature is filled only by
 * vcs_zcode_creation_claim_pq_verify. */
struct vcs_zcode_creation_claim_pq {
    uint8_t work_root[VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES];
    uint8_t parent_work_root[VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES];
    uint8_t license_root[VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES];
    uint8_t creator_pk[VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES];
    uint64_t epoch_index;
    uint64_t claimed_at_unix;
    uint32_t claim_flags;
    char work_slug[VCS_ZCODE_CREATION_CLAIM_PQ_SLUG_BYTES];
    uint8_t signature[VCS_ZCODE_CREATION_CLAIM_PQ_SIG_BYTES];
};

/* A claim is valid once work_root, license_root and creator_pk are non-zero,
 * claimed_at_unix is non-zero, claim_flags lies inside
 * VCS_ZCODE_CREATION_CLAIM_PQ_KNOWN_FLAGS, and work_slug is a NUL-terminated
 * non-empty run of [a-z0-9._-] whose remaining bytes are zero.
 *
 * vcs_zcode_creation_claim_pq_sign also requires an all-zero claim->signature
 * (signing never edits the claim), claim->creator_pk equal to pk, and pk equal
 * to the last 48 bytes of sk. It writes the wire to out and its length to
 * *out_len only after verifying the signature under pk. On refusal out and
 * *out_len are untouched. VCS_ZCODE_CREATION_CLAIM_SIGNATURE also reports a
 * secret key that does not reproduce its embedded public key.
 *
 * Either function answers VCS_ZCODE_CREATION_CLAIM_OVERLAP_ERROR unless its
 * buffers are pairwise disjoint over their full declared lengths: for sign
 * claim, pk, sk, out[0..out_cap) and out_len; for verify wire, the pin and
 * out. A span that would run past the top of the address space counts as an
 * alias and is never read.
 *
 * vcs_zcode_creation_claim_pq_verify accepts exactly
 * VCS_ZCODE_CREATION_CLAIM_PQ_WIRE_BYTES and fills *out only when the header,
 * the fields, the optional creator pin and the signature all pass. A non-NULL
 * expected_creator_pk_opt is compared before the signature is verified. On
 * refusal *out is untouched, so read it only after
 * VCS_ZCODE_CREATION_CLAIM_OK.
 *
 * vcs_zcode_creation_claim_pq_matches_work is a pure predicate: no signature
 * is checked, so verify first. A NULL argument or an all-zero expected root
 * never matches. */
[[nodiscard]] enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_pq_sign(
    const struct vcs_zcode_creation_claim_pq *claim,
    const uint8_t pk[VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES],
    const uint8_t sk[VCS_ZCODE_CREATION_CLAIM_PQ_SK_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len);
[[nodiscard]] enum vcs_zcode_creation_claim_error
vcs_zcode_creation_claim_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_creator_pk_opt[VCS_ZCODE_CREATION_CLAIM_PQ_PK_BYTES],
    struct vcs_zcode_creation_claim_pq *out);
[[nodiscard]] bool vcs_zcode_creation_claim_pq_matches_work(
    const struct vcs_zcode_creation_claim_pq *claim,
    const uint8_t expected_work_root[VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES],
    const uint8_t expected_license_root[VCS_ZCODE_CREATION_CLAIM_PQ_ROOT_BYTES]);

#endif /* ZCL_VCS_ZCODE_CREATION_CLAIM_H */
