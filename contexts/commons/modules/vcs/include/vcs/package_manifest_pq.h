/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Allocation-free package manifest post-quantum signature envelope API. */

#ifndef ZCL_VCS_PACKAGE_MANIFEST_PQ_H
#define ZCL_VCS_PACKAGE_MANIFEST_PQ_H

#include "vcs/package_manifest.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Allocation-free SHAKE-192s envelope. Wire fields follow struct field order,
 * without padding; integers are little-endian. Strings must be nonempty,
 * NUL-terminated and zero padded. Version allows [A-Za-z0-9._-]; package name
 * allows [a-z0-9._/-]. This signature establishes identity, not trust. */
#define VCS_PACKAGE_MANIFEST_PQ_DOMAIN "z23.commons.package_manifest.pq.v1"
#define VCS_PACKAGE_MANIFEST_PQ_PUBLIC_KEY_BYTES 48u
#define VCS_PACKAGE_MANIFEST_PQ_SECRET_KEY_BYTES 96u
#define VCS_PACKAGE_MANIFEST_PQ_SIGNATURE_BYTES 16224u
#define VCS_PACKAGE_MANIFEST_PQ_VERSION_TAG_BYTES 32u
#define VCS_PACKAGE_MANIFEST_PQ_PACKAGE_NAME_BYTES 64u
#define VCS_PACKAGE_MANIFEST_PQ_PAYLOAD_BYTES 256u
#define VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES 16480u

struct vcs_package_manifest_pq {
    uint8_t manifest_root[32];
    uint8_t source_root[32];
    uint8_t abi_hash[32];
    uint8_t maintainer_pk[VCS_PACKAGE_MANIFEST_PQ_PUBLIC_KEY_BYTES];
    uint64_t authored_at_unix;
    uint32_t dep_count;
    uint32_t manifest_flags;
    char version_tag[VCS_PACKAGE_MANIFEST_PQ_VERSION_TAG_BYTES];
    char package_name[VCS_PACKAGE_MANIFEST_PQ_PACKAGE_NAME_BYTES];
    uint8_t signature[VCS_PACKAGE_MANIFEST_PQ_SIGNATURE_BYTES];
};

/* All supplied ranges must be addressable and pairwise disjoint, including
 * the entire out_cap and out_len. Outputs remain unchanged on failure except
 * that a valid, disjoint out_len is zeroed. The input signature is ignored.
 * Signing self-verifies before publishing any wire bytes. */
bool vcs_package_manifest_pq_sign(const struct vcs_package_manifest_pq *envelope,
    const uint8_t *sk, size_t sk_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
/* A NULL pin with length zero disables key pinning. Otherwise the pin must
 * be exactly 48 bytes and is checked before cryptographic verification.
 * out is required and is changed only on success. */
bool vcs_package_manifest_pq_verify(const uint8_t *wire, size_t wire_len,
    const uint8_t *maintainer_pk, size_t maintainer_pk_len,
    struct vcs_package_manifest_pq *out);
/* Compares the bound root with a validated, strictly ordered manifest.
 * Does not verify the signature and never allocates or sorts. */
bool vcs_package_manifest_pq_matches_manifest(
    const struct vcs_package_manifest_pq *envelope,
    const struct vcs_package_manifest *manifest);

#endif /* ZCL_VCS_PACKAGE_MANIFEST_PQ_H */
