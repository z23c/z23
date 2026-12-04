/* purpose: Declare inert release artifact metadata, verified carrier admission and signed release claims. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_VCS_RELEASE_ARTIFACT_H
#define ZCL_VCS_RELEASE_ARTIFACT_H

#include "slhdsa/slhdsa.h"
#include "vcs/package_content.h"

#define VCS_RELEASE_ARTIFACT_SCHEMA "z23.release-artifact/1"
#define VCS_RELEASE_ARTIFACT_METADATA_PATH "release.json"
#define VCS_RELEASE_ARTIFACT_PROGRAM_PATH "bin/program"
#define VCS_RELEASE_ARTIFACT_NAME_MAX 64u
#define VCS_RELEASE_ARTIFACT_VERSION_MAX 32u
#define VCS_RELEASE_ARTIFACT_TARGET_MAX 32u
#define VCS_RELEASE_ARTIFACT_METADATA_MAX 2048u

/* Name/version are nonempty printable ASCII, matching ZIDR capacity.
 * Target labels are declarations, not compatibility qualification: each is
 * 1..32 bytes of [A-Za-z0-9._+-], case-sensitive. Receiver policy owns the
 * supported values. The digest is raw SHA3-256 of the complete program. */
struct vcs_release_artifact {
    char name[VCS_RELEASE_ARTIFACT_NAME_MAX + 1u];
    char version[VCS_RELEASE_ARTIFACT_VERSION_MAX + 1u];
    char os[VCS_RELEASE_ARTIFACT_TARGET_MAX + 1u];
    char arch[VCS_RELEASE_ARTIFACT_TARGET_MAX + 1u];
    char abi[VCS_RELEASE_ARTIFACT_TARGET_MAX + 1u];
    char isa[VCS_RELEASE_ARTIFACT_TARGET_MAX + 1u];
    uint64_t size;
    uint8_t program_digest[32];
};

/* Exact canonical JSON only: fixed key order, no whitespace or trailing
 * bytes. Unknown/duplicate keys, alternate escapes, NUL and non-ASCII labels
 * are refused. Caller owns serialized bytes. Parse zeroes output on failure. */
bool vcs_release_artifact_serialize(const struct vcs_release_artifact *artifact,
    uint8_t **out, size_t *out_len);
bool vcs_release_artifact_parse(const uint8_t *bytes, size_t len,
    struct vcs_release_artifact *out);

/* Pure preparation over caller-owned immutable snapshots. Metadata size and
 * digest are derived from program bytes; neither supplied value is trusted.
 * Produces exactly LICENSE, bin/program and release.json in content.v2.
 * Initializes manifest; caller frees it even after failure. Persists nothing. */
bool vcs_release_artifact_prepare(const struct vcs_release_artifact *labels,
    const uint8_t *program, size_t program_len,
    const uint8_t *license, size_t license_len,
    struct vcs_package_manifest *manifest, uint8_t root[32]);

/* Re-derives the carrier before admitting through the existing CAS. A
 * partial refusal may leave resumable staging; it never grants serving,
 * signing, installation or execution authority. Idempotent exact redelivery. */
bool vcs_release_artifact_admit(struct vcs_package_store *store,
    const struct vcs_release_artifact *labels,
    const uint8_t *program, size_t program_len,
    const uint8_t *license, size_t license_len, uint8_t root[32]);

/* Re-roots the manifest, verifies all three files from CAS, checks canonical
 * metadata, license and whole-program digest. Caller owns *program. Does not
 * verify a ZIDR signature or receiver target policy; D4 must do both. */
bool vcs_release_artifact_verify(struct vcs_package_store *store,
    const uint8_t root[32], struct vcs_release_artifact *out,
    uint8_t **program, size_t *program_len);

/* Signed release claims: SLH-DSA-SHAKE-192s is the only signature primitive.
 * Wire = payload || signature, 16495 bytes. The 271-byte payload is exactly
 * what the signature covers under VCS_RELEASE_ARTIFACT_PQ_DOMAIN:
 * VCS_RELEASE_ARTIFACT_PQ_MAGIC || version u16le (1) || alg u16le (1) ||
 * the fields of struct vcs_release_artifact_pq in declaration order, integers
 * little-endian and char arrays as stored. Each value has one encoding:
 * no padding and no alternate framing reach the wire. */
#define VCS_RELEASE_ARTIFACT_PQ_DOMAIN "z23.commons.release_artifact.pq.v1"
#define VCS_RELEASE_ARTIFACT_PQ_MAGIC "Z23RAPQ"
#define VCS_RELEASE_ARTIFACT_PQ_VERSION 1u
#define VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE
#define VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE
#define VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE
#define VCS_RELEASE_ARTIFACT_PQ_VERSION_TAG_MAX 32u
#define VCS_RELEASE_ARTIFACT_PQ_TARGET_MAX 64u
#define VCS_RELEASE_ARTIFACT_PQ_HEADER_BYTES 11u
#define VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES 271u
#define VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES \
    (VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES + VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES)

/* Publisher declarations bound by the signature, not facts a receiver may
 * infer from the key alone: REPRODUCED asserts an independent rebuild gave
 * these artifact bytes and PRERELEASE marks a non-final cut. A verifier
 * accepts only these bits. */
enum vcs_release_artifact_pq_flags {
    VCS_RELEASE_ARTIFACT_PQ_FLAG_REPRODUCED = 1u << 0,
    VCS_RELEASE_ARTIFACT_PQ_FLAG_PRERELEASE = 1u << 1
};
#define VCS_RELEASE_ARTIFACT_PQ_KNOWN_FLAGS \
    (VCS_RELEASE_ARTIFACT_PQ_FLAG_REPRODUCED | VCS_RELEASE_ARTIFACT_PQ_FLAG_PRERELEASE)

/* source_root identifies the exact source, artifact_sha3 is the whole-program
 * digest and manifest_root the release carrier. The three roots and
 * publisher_pk are non-zero and artifact_bytes is positive. version_tag holds
 * 1..31 bytes of [A-Za-z0-9._-]. target_triple holds 1..63 bytes of
 * [a-z0-9_-] in non-empty hyphen-separated parts. Each label ends at a NUL
 * and every byte after it is zero. Labels and flags are declarations: receiver
 * policy owns what it accepts. */
struct vcs_release_artifact_pq {
    uint8_t source_root[32];
    uint8_t artifact_sha3[32];
    uint8_t manifest_root[32];
    uint8_t publisher_pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint64_t artifact_bytes;
    uint64_t released_at_unix;
    uint32_t release_flags;
    char version_tag[VCS_RELEASE_ARTIFACT_PQ_VERSION_TAG_MAX];
    char target_triple[VCS_RELEASE_ARTIFACT_PQ_TARGET_MAX];
};

/* None of the three allocates or keeps state between calls.
 *
 * Sign requires valid claims and one consistent key: art->publisher_pk, pk
 * and the public half of sk (sk + 48) are equal. art, pk, sk, out and out_len
 * are pairwise disjoint over their full extents (out over out_cap, out_len
 * over sizeof(size_t)) and none wraps its address. It signs the payload with
 * deterministic SLH-DSA-SHAKE-192s, verifies that signature against pk, and
 * only then writes VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES bytes to out and the
 * length to *out_len. It needs about 16.5 KiB of stack and cleanses it. A
 * refusal returns false, logs, and leaves out and *out_len untouched. The
 * caller owns sk and wipes it with memory_cleanse() when done.
 *
 * Verify accepts exactly VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES bytes: truncation
 * and trailing bytes are refused. wire, expected_publisher_pk_opt and out
 * are pairwise disjoint and none wraps its address. The body must satisfy
 * the rules Sign enforces; expected_publisher_pk_opt, when not NULL, must
 * equal the embedded publisher_pk and is checked before the signature. *out
 * is written only on success. Untrusted bytes are refused silently; the
 * caller reports.
 *
 * MatchesDigest is true exactly when art is valid and its source_root,
 * artifact_sha3 and target_triple equal the expected values. */
[[nodiscard]] bool vcs_release_artifact_pq_sign(const struct vcs_release_artifact_pq *art,
    const uint8_t pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES],
    const uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len);
[[nodiscard]] bool vcs_release_artifact_pq_verify(const uint8_t *wire, size_t len,
    const uint8_t expected_publisher_pk_opt[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES],
    struct vcs_release_artifact_pq *out);
[[nodiscard]] bool vcs_release_artifact_pq_matches_digest(
    const struct vcs_release_artifact_pq *art,
    const uint8_t expected_source_root[32], const uint8_t expected_artifact_sha3[32],
    const char *expected_target_triple);

#endif
