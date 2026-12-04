/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: compressed transport for an already-authoritative ZVCS source tree. */

#ifndef ZCL_VCS_SOURCE_BUNDLE_H
#define ZCL_VCS_SOURCE_BUNDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct vcs_entry;
struct vcs_manifest;

#define VCS_SOURCE_BUNDLE_VERSION 1u
#define VCS_SOURCE_BUNDLE_CODEC_ZLIB 1u
#define VCS_SOURCE_BUNDLE_HEADER_BYTES 68u
#define VCS_SOURCE_BUNDLE_MAX_MANIFEST_BYTES (4u * 1024u * 1024u)
#define VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES \
    (UINT64_C(256) * 1024u * 1024u)
#define VCS_SOURCE_BUNDLE_MAX_WIRE_BYTES \
    (UINT64_C(64) * 1024u * 1024u)

#define VCS_SOURCE_BUNDLE_SHARDED_VERSION 2u
#define VCS_SOURCE_BUNDLE_SHARD_COUNT 256u
#define VCS_SOURCE_BUNDLE_SHARD_HEADER_BYTES 64u
#define VCS_SOURCE_BUNDLE_SHARD_PATH_MAX 48u

enum vcs_source_bundle_result {
    VCS_SOURCE_BUNDLE_OK = 0,
    VCS_SOURCE_BUNDLE_ERR_NULL,
    VCS_SOURCE_BUNDLE_ERR_SOURCE,
    VCS_SOURCE_BUNDLE_ERR_LIMIT,
    VCS_SOURCE_BUNDLE_ERR_ALLOC,
    VCS_SOURCE_BUNDLE_ERR_CODEC,
    VCS_SOURCE_BUNDLE_ERR_WIRE,
    VCS_SOURCE_BUNDLE_ERR_ROOT,
    VCS_SOURCE_BUNDLE_ERR_BLOB,
    VCS_SOURCE_BUNDLE_ERR_STORE,
    VCS_SOURCE_BUNDLE_ERR_OUTPUT,
};

struct vcs_source_bundle_metrics {
    uint64_t source_bytes;
    uint64_t compressed_bytes;
    uint64_t new_bytes;
    uint64_t reused_bytes;
    uint32_t file_count;
    uint32_t new_blobs;
    uint32_t reused_blobs;
    bool manifest_reused;
    bool repaired;
};

struct vcs_source_bundle_shard {
    uint16_t index;
    uint8_t *wire;
    size_t wire_len;
};

/* Delta-efficient representation of the same authoritative ZVCS tree. The
 * manifest is carried once, while source blobs are independently compressed
 * into stable path-selected shards. Editing one path therefore changes the
 * manifest and at most one shard instead of shifting a repository-wide
 * compression stream. */
struct vcs_source_bundle_sharded {
    uint8_t *manifest_wire;
    size_t manifest_wire_len;
    struct vcs_source_bundle_shard shards[VCS_SOURCE_BUNDLE_SHARD_COUNT];
    size_t shard_count;
    struct vcs_source_bundle_metrics metrics;
};

void vcs_source_bundle_sharded_init(
    struct vcs_source_bundle_sharded *bundle);
void vcs_source_bundle_sharded_free(
    struct vcs_source_bundle_sharded *bundle);

bool vcs_source_bundle_shard_path(uint16_t index, char *out, size_t out_size);

/* bundle must first be initialized with vcs_source_bundle_sharded_init(). */
enum vcs_source_bundle_result vcs_source_bundle_sharded_create(
    const char *workspace, const uint8_t tree_root[32],
    struct vcs_source_bundle_sharded *bundle);

/* Re-derive the tree root and every blob from a complete in-memory shard set.
 * Verification is read-only and detects missing, duplicate, misplaced,
 * truncated, corrupt, or superfluous shards. */
enum vcs_source_bundle_result vcs_source_bundle_sharded_verify(
    const struct vcs_source_bundle_sharded *bundle,
    const uint8_t expected_tree_root[32],
    struct vcs_source_bundle_metrics *metrics);

/* Verify the complete set first, then admit blobs and manifest into the
 * existing ZVCS CAS with exact-address deduplication and repair. */
enum vcs_source_bundle_result vcs_source_bundle_sharded_import(
    const struct vcs_source_bundle_sharded *bundle,
    const uint8_t expected_tree_root[32], const char *workspace,
    struct vcs_source_bundle_metrics *metrics);

const char *vcs_source_bundle_result_string(
    enum vcs_source_bundle_result result);

/* Build a deterministic zlib-compressed transport from a verified ZVCS tree.
 * The tree manifest and every domain-tagged blob are reloaded and rehashed.
 * The returned wire is transport only: tree_root remains the authority. */
enum vcs_source_bundle_result vcs_source_bundle_create(
    const char *workspace, const uint8_t tree_root[32], uint8_t **wire_out,
    size_t *wire_len_out, struct vcs_source_bundle_metrics *metrics);

/* Parse, decompress and fully rederive a bundle without writing anything. */
enum vcs_source_bundle_result vcs_source_bundle_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_tree_root[32],
    struct vcs_source_bundle_metrics *metrics);

/* The entire manifest and contiguous member bytes are authenticated before
 * this one callback. Both are borrowed only for the callback's duration. */
enum vcs_source_bundle_result vcs_source_bundle_consume_verified(
    const uint8_t *wire, size_t wire_len, const uint8_t expected_tree_root[32],
    bool (*consumer)(void *, const struct vcs_manifest *, const uint8_t *, size_t),
    void *context, struct vcs_source_bundle_metrics *metrics);

/* Authenticate the complete manifest and ALL blobs before the first callback.
 * Visits manifest order without CAS writes. Entry and bytes are borrowed,
 * read-only and valid only during the callback; copy anything retained.
 * A false callback stops visitation with ERR_OUTPUT (earlier callback effects
 * are not rolled back). Metrics describe the verified bundle, even on callback
 * refusal. NULL visitor is ERR_NULL; context may be NULL. */
enum vcs_source_bundle_result vcs_source_bundle_visit_verified(
    const uint8_t *wire, size_t wire_len, const uint8_t expected_tree_root[32],
    bool (*visitor)(void *, const struct vcs_entry *, const uint8_t *, size_t),
    void *context, struct vcs_source_bundle_metrics *metrics);

/* Verify the complete bundle first, then admit its blobs and manifest into the
 * existing ZVCS CAS. Existing valid objects are reused; corrupt objects at the
 * exact committed addresses are atomically repaired from verified bytes. */
enum vcs_source_bundle_result vcs_source_bundle_import(
    const uint8_t *wire, size_t wire_len,
    const uint8_t expected_tree_root[32], const char *workspace,
    struct vcs_source_bundle_metrics *metrics);

/* Fully decode/authenticate before output, then reconstruct directly into an
 * existing empty private destination under trusted ancestors. Caller owns it
 * exclusively until completion and removes partial output on failure. No CAS,
 * publication or durability promise: disposable source reconstruction only.
 * Bounds/hash/path/type validation are identical to verify/import. POSIX modes
 * are preserved; Windows explicitly refuses pending equivalent qualification.
 * Metrics describe verified transport; CAS new/reused counters remain zero. */
enum vcs_source_bundle_result vcs_source_bundle_materialize_disposable(
    const uint8_t *wire, size_t wire_len, const uint8_t expected_tree_root[32],
    const char *destination, struct vcs_source_bundle_metrics *metrics);

/* Allocation-free SLH-DSA-SHAKE-192s envelope for one source-bundle claim.
 * Domain z23.commons.source_bundle.pq.v1 goes through slhdsa_envelope (pure
 * FIPS 205, deterministic, empty context). No elliptic curve and no lattice.
 * The 16224-byte signature is not stored in the claim.
 *
 * repo_slug is 64 bytes: non-empty, NUL-terminated, zero-padded, and each
 * byte before the NUL is in [a-z0-9._/-]. bundle_bytes and file_count are
 * both non-zero. The signed body is a fixed 232-byte little-endian image:
 * tree_root || bundle_sha3 || commit_root || author_pk || u64 time ||
 * u64 bundle_bytes || u32 file_count || u32 flags || repo_slug[64].
 *
 * A span that wraps the address space is refused. sign requires bundle, sk,
 * out[0, out_cap) and *out_len to be pairwise disjoint, judging the whole
 * out_cap. The signature is self-verified before it is copied, and the
 * canonical scratch is memory_cleanse'd. Missing required pointers, wrapped
 * spans or overlapping spans leave outputs untouched. After those checks,
 * refusal sets *out_len to zero and clears min(out_cap, signature size)
 * output bytes; no signature is published. verify compares an optional author pin
 * with author_pk before SLH-DSA (a NULL pin of length 0 skips the pin).
 * matches_source checks tree_root, commit_root, file_count, bundle_bytes and
 * SHA3-256(source). It does not verify the signature. The caller cleanses sk. */
#define VCS_SOURCE_BUNDLE_PQ_DOMAIN "z23.commons.source_bundle.pq.v1"
#define VCS_SOURCE_BUNDLE_PQ_DIGEST 32u
#define VCS_SOURCE_BUNDLE_PQ_PK 48u
#define VCS_SOURCE_BUNDLE_PQ_SK 96u
#define VCS_SOURCE_BUNDLE_PQ_SIG 16224u
#define VCS_SOURCE_BUNDLE_PQ_SLUG 64u
#define VCS_SOURCE_BUNDLE_PQ_BODY                                          \
    (VCS_SOURCE_BUNDLE_PQ_DIGEST * 3u + VCS_SOURCE_BUNDLE_PQ_PK + 8u + 8u + \
     4u + 4u + VCS_SOURCE_BUNDLE_PQ_SLUG)

struct vcs_source_bundle_pq {
    uint8_t tree_root[VCS_SOURCE_BUNDLE_PQ_DIGEST];
    uint8_t bundle_sha3[VCS_SOURCE_BUNDLE_PQ_DIGEST];
    uint8_t commit_root[VCS_SOURCE_BUNDLE_PQ_DIGEST];
    uint8_t author_pk[VCS_SOURCE_BUNDLE_PQ_PK];
    uint64_t bundled_at_unix;
    uint64_t bundle_bytes;
    uint32_t file_count;
    uint32_t bundle_flags;
    char repo_slug[VCS_SOURCE_BUNDLE_PQ_SLUG];
};

[[nodiscard]] bool vcs_source_bundle_pq_sign(
    const struct vcs_source_bundle_pq *bundle, const uint8_t *sk, size_t sk_len,
    uint8_t *out, size_t out_cap, size_t *out_len);
[[nodiscard]] bool vcs_source_bundle_pq_verify(
    const struct vcs_source_bundle_pq *bundle, const uint8_t *sig, size_t sig_len,
    const uint8_t *author_pin, size_t pin_len);
[[nodiscard]] bool vcs_source_bundle_pq_matches_source(
    const struct vcs_source_bundle_pq *bundle,
    const uint8_t tree_root[VCS_SOURCE_BUNDLE_PQ_DIGEST], const uint8_t *source,
    size_t source_len, const uint8_t commit_root[VCS_SOURCE_BUNDLE_PQ_DIGEST],
    uint32_t file_count);

#endif /* ZCL_VCS_SOURCE_BUNDLE_H */
