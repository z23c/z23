/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: allocation-free canonical post-quantum package release claims. */
#ifndef ZCL_VCS_PACKAGE_RELEASE_PQ_H
#define ZCL_VCS_PACKAGE_RELEASE_PQ_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "slhdsa/slhdsa.h"
#define VCS_PACKAGE_RELEASE_PQ_DOMAIN "z23.commons.package_release.pq.v1"
enum {
    VCS_RELEASE_PQ_PK_BYTES = ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
    VCS_RELEASE_PQ_SK_BYTES = ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
    VCS_RELEASE_PQ_SIG_BYTES = ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
    VCS_RELEASE_PQ_PAYLOAD_MAX = 8 + 2 + 127 + 2 + 64 + 32 + 32 + 8 + 48,
    VCS_RELEASE_PQ_WIRE_MAX = VCS_RELEASE_PQ_PAYLOAD_MAX + VCS_RELEASE_PQ_SIG_BYTES
};
struct vcs_package_release_pq {
    char package_name[128], version[65];
    uint8_t source_manifest_root[32], dependency_lock_root[32];
    uint64_t released_at;
    uint8_t publisher_pk[VCS_RELEASE_PQ_PK_BYTES];
};
struct vcs_release_pq_pin {
    uint8_t publisher_pk[VCS_RELEASE_PQ_PK_BYTES];
    bool revoked;
};
struct vcs_release_pq_policy {
    const struct vcs_release_pq_pin *pins;
    size_t pin_count;
    const uint8_t *source_manifest_root; /* Required, 32 bytes. */
    const uint8_t *dependency_lock_root; /* Required, 32 bytes. */
};
/* Wire: "Z23RPQ" || version byte 1 || algorithm byte 1 || u16le name
 * length || name || u16le version length || version || source root || lock
 * root || u64le released_at || 48-byte publisher key || 16224-byte signature.
 * Names and versions are opaque ASCII tokens, not a semver interpretation:
 * first byte alphanumeric; remaining bytes alphanumeric or . _ + - / for
 * names, and . _ + - for versions. Bounds are 127 and 64 bytes, no NUL on
 * wire. Roots, timestamp and key must be nonzero. No alternate encodings.
 * Encode emits the signing payload only; sign appends its envelope signature.
 * Decode requires a complete signed frame but does not authenticate it.
 * Verify requires independently supplied roots and an explicit key allowlist;
 * any matching revoked pin wins. Success grants no execution authority.
 * All spans must be valid and stable; output spans must be disjoint from
 * inputs. Outputs are published only on success, except partial wire bytes
 * on encode/sign refusal must be discarded. Length is zero on refusal.
 * Caller owns secrets and is responsible for cleansing them. */
[[nodiscard]] bool vcs_package_release_pq_encode(
    const struct vcs_package_release_pq *, uint8_t *, size_t, size_t *);
[[nodiscard]] bool vcs_package_release_pq_sign(
    const struct vcs_package_release_pq *, const uint8_t *, size_t,
    uint8_t *, size_t, size_t *);
[[nodiscard]] bool vcs_package_release_pq_decode(
    const uint8_t *, size_t, struct vcs_package_release_pq *);
[[nodiscard]] bool vcs_package_release_pq_verify(
    const uint8_t *, size_t, const struct vcs_release_pq_policy *,
    struct vcs_package_release_pq *);
#endif
