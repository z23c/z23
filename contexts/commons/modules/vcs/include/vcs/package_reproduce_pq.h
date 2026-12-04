/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: domain-separated SLH-DSA-192s reproduction attestation API. */
#ifndef ZCL_VCS_PACKAGE_REPRODUCE_PQ_H
#define ZCL_VCS_PACKAGE_REPRODUCE_PQ_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ── SLH-DSA-SHAKE-192s independent reproduction attestation ──────────
 *
 * HASH_PQ_ONLY. The signature is SLH-DSA-SHAKE-192s through
 * slhdsa_envelope under the domain below. There is no ECC and no lattice
 * algorithm on this path.
 *
 * The signed payload is the little-endian layout named by the OFF_
 * constants: three 32-byte commitments, the reproducer public key, the
 * builder public key, reproduced_at_unix (u64), artifact_bytes (u64),
 * repro_flags (u32), then the two fixed 64-byte text fields. signature is
 * not part of the payload. Sign ignores signature on input.
 *
 * target_triple is a non-empty, NUL-terminated, zero-padded, hyphen-
 * separated token whose bytes match [a-z0-9_-] (at least one hyphen, no
 * empty segment). package_name is a non-empty, NUL-terminated, zero-padded
 * token whose bytes match [a-z0-9._/-]. artifact_bytes must be non-zero.
 * memcmp(reproducer_pk, builder_pk, 48) != 0: the reproducer and the
 * builder are different keys. reproduced_at_unix and repro_flags are
 * bound as given.
 *
 * Sign checks address-space wrap and pairwise disjointness of the claim
 * object, the secret span (sk_len bytes), the output span (the full
 * out_cap, not the written length), and out_len. Overlap or wrap writes
 * nothing. Any later refusal clears min(out_cap, wire) bytes, sets
 * *out_len to 0, and leaves a tail past that prefix untouched. The
 * signature is self-verified against reproducer_pk before it is copied
 * out. The wire scratch is memory_cleanse'd on every path.
 *
 * Verify's optional pin is NULL with pin_len 0, or 48 bytes that must
 * equal reproducer_pk. The pin is compared after the structural rules and
 * before SLH-DSA. Wrap and overlap use the full wire_len, the full
 * pin_len, and the full output object; those refusals leave out
 * unchanged. Invalid arguments or wire/pin lengths also leave out unchanged.
 * A structural, pin or signature refusal memory_cleanse's out.
 *
 * matches_repro compares source_root, recipe_root, and artifact_sha3
 * after the structural rules. It does not verify the signature. */

#define VCS_PACKAGE_REPRODUCE_PQ_DOMAIN "z23.commons.package_reproduce.pq.v1"

enum {
    VCS_PACKAGE_REPRODUCE_PQ_PK_LEN = 48,
    VCS_PACKAGE_REPRODUCE_PQ_SK_LEN = 96,
    VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN = 16224,
    VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN = 64,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_SOURCE = 0,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_RECIPE = 32,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_ARTIFACT = 64,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_REPRODUCER = 96,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_BUILDER = 144,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_TIME = 192,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_BYTES = 200,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_FLAGS = 208,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_TRIPLE = 212,
    VCS_PACKAGE_REPRODUCE_PQ_OFF_NAME = 276,
    VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN = 340,
    VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN =
        VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN + VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN
};

enum vcs_package_reproduce_pq_status {
    VCS_PACKAGE_REPRODUCE_PQ_OK = 0,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT = 1,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS = 2,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE = 3,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_INDEPENDENT = 4,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_TEXT = 5,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_BYTES = 6,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_PIN = 7,
    VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE = 8
};

struct vcs_package_reproduce_pq {
    uint8_t source_root[32];
    uint8_t recipe_root[32];
    uint8_t artifact_sha3[32];
    uint8_t reproducer_pk[VCS_PACKAGE_REPRODUCE_PQ_PK_LEN];
    uint8_t builder_pk[VCS_PACKAGE_REPRODUCE_PQ_PK_LEN];
    uint64_t reproduced_at_unix;
    uint64_t artifact_bytes;
    uint32_t repro_flags;
    char target_triple[VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN];
    char package_name[VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN];
    uint8_t signature[VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN];
};

[[nodiscard]] enum vcs_package_reproduce_pq_status
vcs_package_reproduce_pq_sign(const struct vcs_package_reproduce_pq *claim,
                              const uint8_t *sk, size_t sk_len,
                              uint8_t *out, size_t out_cap, size_t *out_len);

[[nodiscard]] enum vcs_package_reproduce_pq_status
vcs_package_reproduce_pq_verify(const uint8_t *wire, size_t wire_len,
                                const uint8_t *reproducer_pin, size_t pin_len,
                                struct vcs_package_reproduce_pq *out);

[[nodiscard]] bool vcs_package_reproduce_pq_matches_repro(
    const struct vcs_package_reproduce_pq *att,
    const uint8_t source_root[32], const uint8_t recipe_root[32],
    const uint8_t artifact_sha3[32]);

#endif /* ZCL_VCS_PACKAGE_REPRODUCE_PQ_H */
