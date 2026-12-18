/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical bounded public-API capsule for ZCODE C23 packages. */
#ifndef ZCL_VCS_PACKAGE_CAPSULE_H
#define ZCL_VCS_PACKAGE_CAPSULE_H

#include "vcs/package_manifest.h"
#include "vcs/package_recipe.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_PACKAGE_CAPSULE_VERSION 1u
#define VCS_PACKAGE_CAPSULE_ROOT_DOMAIN "zcl.zcode_api_capsule.v1"
#define VCS_PACKAGE_CAPSULE_MAX_HEADERS \
    VCS_PACKAGE_RECIPE_MAX_PATHS_PER_LIST
#define VCS_PACKAGE_CAPSULE_MAX_WIRE_BYTES (64u * 1024u)

#define VCS_PACKAGE_CAPSULE_PQ_DOMAIN "z23.commons.package_capsule.pq.v1"
#define VCS_PACKAGE_CAPSULE_PQ_PUBLIC_KEY_BYTES 48u
#define VCS_PACKAGE_CAPSULE_PQ_SECRET_KEY_BYTES 96u
#define VCS_PACKAGE_CAPSULE_PQ_SIGNATURE_BYTES 16224u
#define VCS_PACKAGE_CAPSULE_PQ_PAYLOAD_BYTES 244u
#define VCS_PACKAGE_CAPSULE_PQ_WIRE_BYTES 16468u

struct vcs_package_capsule_pq {
    uint8_t capsule_root[32];
    uint8_t source_root[32];
    uint8_t deps_merkle_root[32];
    uint8_t sealer_pk[VCS_PACKAGE_CAPSULE_PQ_PUBLIC_KEY_BYTES];
    uint64_t sealed_at_unix;
    uint64_t capsule_bytes;
    uint32_t file_count;
    uint32_t capsule_flags;
    char package_name[64];
    uint8_t signature[VCS_PACKAGE_CAPSULE_PQ_SIGNATURE_BYTES];
};

enum vcs_package_capsule_error {
    VCS_PACKAGE_CAPSULE_OK = 0,
    VCS_PACKAGE_CAPSULE_ERR_NULL,
    VCS_PACKAGE_CAPSULE_ERR_ALLOC,
    VCS_PACKAGE_CAPSULE_ERR_HEADER,
    VCS_PACKAGE_CAPSULE_ERR_COUNT,
    VCS_PACKAGE_CAPSULE_ERR_MAGIC,
    VCS_PACKAGE_CAPSULE_ERR_VERSION,
    VCS_PACKAGE_CAPSULE_ERR_TRUNCATED,
    VCS_PACKAGE_CAPSULE_ERR_TRAILING,
    VCS_PACKAGE_CAPSULE_ERR_ORDER,
    VCS_PACKAGE_CAPSULE_ERR_OVERSIZE,
};

struct vcs_package_capsule_header {
    char path[VCS_PACKAGE_PATH_MAX + 1u];
    uint8_t file_root[32];
};

struct vcs_package_capsule {
    struct vcs_package_capsule_header headers[VCS_PACKAGE_CAPSULE_MAX_HEADERS];
    size_t count;
};

const char *vcs_package_capsule_error_string(
    enum vcs_package_capsule_error error);
void vcs_package_capsule_init(struct vcs_package_capsule *capsule);
enum vcs_package_capsule_error vcs_package_capsule_derive(
    const struct vcs_package_manifest *manifest,
    const struct vcs_package_recipe *recipe,
    struct vcs_package_capsule *out);
enum vcs_package_capsule_error vcs_package_capsule_serialize(
    const struct vcs_package_capsule *capsule, uint8_t **wire,
    size_t *wire_len);
enum vcs_package_capsule_error vcs_package_capsule_parse(
    const uint8_t *wire, size_t wire_len, struct vcs_package_capsule *out);
enum vcs_package_capsule_error vcs_package_capsule_root(
    const struct vcs_package_capsule *capsule, uint8_t out[32]);

/* Allocation-free SLH-DSA-SHAKE-192s envelope. Wire offsets: magic
 * "Z23CPQ\r\n" at 0, le16 version=1 at 8, le16 algorithm=1 at 10,
 * capsule/source/dependency roots at 12/44/76, public key at 108,
 * le64 time/byte count at 156/164, le32 file count/flags at 172/176,
 * zero-padded name at 180, signature at 244. The envelope signs the first
 * 244 bytes under PQ_DOMAIN. Names are nonempty [a-z0-9._/-], with a NUL
 * and only zero bytes thereafter; byte and file counts must be positive.
 * Every supplied range must be addressable and pairwise disjoint, including
 * the entire out_cap and out_len. Outputs remain unchanged on failure.
 * Sign ignores the input signature and self-verifies before publishing.
 * Verify checks an optional 48-byte public-key pin before cryptography.
 * Matches checks the canonical capsule root and serialized byte count;
 * file_count describes the package, not its public-header count. It does
 * not verify the signature. */
[[nodiscard]] bool vcs_package_capsule_pq_sign(
    const struct vcs_package_capsule_pq *capsule,
    const uint8_t *sk, size_t sk_len,
    uint8_t *out, size_t out_cap, size_t *out_len);
[[nodiscard]] bool vcs_package_capsule_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *expected_sealer_pk, struct vcs_package_capsule_pq *out);
[[nodiscard]] bool vcs_package_capsule_pq_matches_capsule(
    const struct vcs_package_capsule_pq *pq,
    const struct vcs_package_capsule *capsule);

#endif /* ZCL_VCS_PACKAGE_CAPSULE_H */
