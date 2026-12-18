/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Dedicated chunked CAS manifest for one build object artifact. */

#ifndef ZCL_VCS_BUILD_ARTIFACT_MANIFEST_H
#define ZCL_VCS_BUILD_ARTIFACT_MANIFEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_BUILD_ARTIFACT_CHUNK_BYTES (1024u * 1024u)
#define VCS_BUILD_ARTIFACT_MAX_CHUNKS 256u
#define VCS_BUILD_ARTIFACT_MAX_BYTES \
    (UINT64_C(256) * 1024u * 1024u)
#define VCS_BUILD_ARTIFACT_WIRE_MAX \
    (4u + 2u + 32u + 8u + 4u + 4u + VCS_BUILD_ARTIFACT_MAX_CHUNKS * 32u)

struct vcs_build_artifact_manifest_v1 {
    uint8_t action_sha3[32];
    uint64_t total_bytes;
    uint32_t chunk_bytes;
    uint32_t chunk_count;
    uint8_t chunk_sha3[VCS_BUILD_ARTIFACT_MAX_CHUNKS][32];
};

bool vcs_build_artifact_manifest_v1_valid(
    const struct vcs_build_artifact_manifest_v1 *manifest);
bool vcs_build_artifact_manifest_v1_root(
    const struct vcs_build_artifact_manifest_v1 *manifest, uint8_t out[32]);
bool vcs_build_artifact_manifest_v1_serialize(
    const struct vcs_build_artifact_manifest_v1 *manifest,
    uint8_t *wire, size_t wire_cap, size_t *wire_len);
bool vcs_build_artifact_manifest_v1_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_build_artifact_manifest_v1 *out);
bool vcs_build_artifact_manifest_v1_verify_chunk(
    const struct vcs_build_artifact_manifest_v1 *manifest, uint32_t index,
    const uint8_t *bytes, size_t length);

/* SLH-DSA-SHAKE-192s envelope. Domain z23.commons.build_artifact_manifest.pq.v1
 * is bound by slhdsa_envelope (HASH_PQ_ONLY, no ECC, no lattice). The signed
 * body is the packed fields below, not the signature member. Wire layout is
 * "ZBAMPQ" || version 1 || reserved 0 || body || 16224-byte signature.
 * target_triple is non-empty, NUL-terminated, zero-padded, hyphen-separated,
 * and drawn from [a-z0-9_-]. artifact_name is non-empty, NUL-terminated,
 * zero-padded, and drawn from [a-z0-9._/-]. binary_bytes and entry_count
 * are both non-zero.
 *
 * Spans must not wrap the address space and must be pairwise disjoint,
 * including the caller's full out_cap and the out_len object. Sign
 * self-verifies into scratch and writes the wire only after that succeeds,
 * then cleanses the scratch. A NULL builder_pin skips the pin; a non-NULL
 * pin is compared to builder_pk before SLH-DSA verify. Failure leaves every
 * caller output that was not yet proven disjoint unchanged.
 * matches_artifact checks manifest root, byte length, artifact name and
 * SHA3-256(artifact). It does not verify the signature. */
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_DOMAIN \
    "z23.commons.build_artifact_manifest.pq.v1"
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN 48u
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_SK_LEN 96u
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN 16224u
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN 64u
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN 8u
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN \
    (32u + 32u + 32u + VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN + 8u + 8u + \
     4u + 4u + VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN + \
     VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN)
#define VCS_BUILD_ARTIFACT_MANIFEST_PQ_WIRE_LEN \
    (VCS_BUILD_ARTIFACT_MANIFEST_PQ_HEADER_LEN + \
     VCS_BUILD_ARTIFACT_MANIFEST_PQ_BODY_LEN + \
     VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN)

struct vcs_build_artifact_manifest_pq {
    uint8_t manifest_root[32];
    uint8_t binary_sha3[32];
    uint8_t source_root[32];
    uint8_t builder_pk[VCS_BUILD_ARTIFACT_MANIFEST_PQ_PK_LEN];
    uint64_t built_at_unix;
    uint64_t binary_bytes;
    uint32_t entry_count;
    uint32_t manifest_flags;
    char target_triple[VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN];
    char artifact_name[VCS_BUILD_ARTIFACT_MANIFEST_PQ_TEXT_LEN];
    uint8_t signature[VCS_BUILD_ARTIFACT_MANIFEST_PQ_SIG_LEN];
};

[[nodiscard]] bool vcs_build_artifact_manifest_pq_sign(
    const struct vcs_build_artifact_manifest_pq *manifest,
    const uint8_t *secret_key, size_t secret_key_len,
    uint8_t *out, size_t out_cap, size_t *out_len);
[[nodiscard]] bool vcs_build_artifact_manifest_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *builder_pin, size_t builder_pin_len,
    struct vcs_build_artifact_manifest_pq *out);
[[nodiscard]] bool vcs_build_artifact_manifest_pq_matches_artifact(
    const struct vcs_build_artifact_manifest_pq *manifest,
    const uint8_t manifest_root[32],
    const uint8_t *artifact, size_t artifact_len,
    const char *artifact_name);

#endif /* ZCL_VCS_BUILD_ARTIFACT_MANIFEST_H */
