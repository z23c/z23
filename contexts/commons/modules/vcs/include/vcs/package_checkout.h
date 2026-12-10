/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: inert checkout of one verified ordinary ZCODE package tree. */

#ifndef ZCL_VCS_PACKAGE_CHECKOUT_H
#define ZCL_VCS_PACKAGE_CHECKOUT_H

#include "vcs/package_store.h"

#include <stddef.h>
#include <stdint.h>

enum vcs_package_checkout_result {
    VCS_PACKAGE_CHECKOUT_OK = 0,
    VCS_PACKAGE_CHECKOUT_NULL,
    VCS_PACKAGE_CHECKOUT_INCOMPLETE,
    VCS_PACKAGE_CHECKOUT_MANIFEST,
    VCS_PACKAGE_CHECKOUT_CHUNK,
    VCS_PACKAGE_CHECKOUT_DESTINATION,
    VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN,
};

struct vcs_package_checkout_metrics {
    uint32_t files;
    uint32_t chunks;
    uint64_t bytes;
};

const char *vcs_package_checkout_result_string(
    enum vcs_package_checkout_result result);

/* Reconstruct one complete ordinary content.v2 package beneath an absent
 * destination. The package root and every chunk are reverified before the
 * staged tree is renamed into place. Downloaded bytes remain inert: this
 * function never builds, loads, tests, or executes them.
 * Windows requires a pinned local drive parent and accepts regular 0644
 * files only. Windows files and directories receive an owner/SYSTEM private
 * DACL. The POSIX executable bit has no equivalent in that policy.
 * OUTCOME_UNKNOWN means a move could not be verified or Windows staging
 * cleanup could not be confirmed. Reconcile the destination and any
 * remaining staging directory before retrying or removing either. */
enum vcs_package_checkout_result vcs_package_checkout(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const char *destination, struct vcs_package_checkout_metrics *metrics);

#if defined(_WIN32) && defined(ZCL_TESTING)
/* Run once before this thread's next staging move. */
void vcs_package_checkout_test_before_move(void (*hook)(const char *, void *), void *context);
#endif

/* Canonical wire: roots, public key, LE64 time, LE32 files, LE64 bytes,
 * LE32 flags, padded name, signature. No C structure padding is serialized.
 * A receipt attests a client's observation; it does not inspect a filesystem
 * or establish freshness. Callers enforce time and flag policy. */
#define VCS_PACKAGE_CHECKOUT_PQ_DOMAIN "z23.commons.package_checkout.pq.v1"
#define VCS_PACKAGE_CHECKOUT_PQ_PAYLOAD_BYTES 232u
#define VCS_PACKAGE_CHECKOUT_PQ_SIGNATURE_BYTES 16224u
#define VCS_PACKAGE_CHECKOUT_PQ_WIRE_BYTES 16456u

struct vcs_package_checkout_pq {
    uint8_t package_root[32], tree_root[32], manifest_root[32];
    uint8_t client_pk[48];
    uint64_t checked_out_at_unix;
    uint32_t file_count;
    uint64_t total_bytes;
    uint32_t checkout_flags;
    char package_name[64];
};

/* Allocation-free. All nonempty argument ranges must be pairwise disjoint,
 * including the full out_cap and sizeof(*out_len). Invalid ranges/overlap
 * leave outputs untouched; other failures also leave outputs untouched.
 * sk is exactly 96 bytes. Sign self-verifies against receipt->client_pk.
 * The caller owns and must cleanse sk. */
[[nodiscard]] bool vcs_package_checkout_pq_sign(
    const struct vcs_package_checkout_pq *receipt, const uint8_t sk[96],
    uint8_t *out, size_t out_cap, size_t *out_len);
/* Exact wire length only. Optional client pin is checked before cryptography.
 * Output is published only after successful validation and verification. */
[[nodiscard]] bool vcs_package_checkout_pq_verify(
    const uint8_t *wire, size_t wire_len, const uint8_t client_pin[48],
    struct vcs_package_checkout_pq *out);
/* Compare an already verified receipt with an independently measured tree.
 * This does not verify a signature. Ranges must be pairwise disjoint. */
[[nodiscard]] bool vcs_package_checkout_pq_matches_tree(
    const struct vcs_package_checkout_pq *receipt,
    const uint8_t package_root[32], const uint8_t tree_root[32],
    const uint8_t manifest_root[32], uint32_t file_count, uint64_t total_bytes);

#endif /* ZCL_VCS_PACKAGE_CHECKOUT_H */
