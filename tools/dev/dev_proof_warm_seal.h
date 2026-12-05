/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: SHA3-addressed, FIPS 205 sealed object cache API. */
#ifndef ZCL_DEV_PROOF_WARM_SEAL_H
#define ZCL_DEV_PROOF_WARM_SEAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct zcl_dev_warm_key {
    /* SHA3-256 of the exact source, dependencies, compiler and flags. */
    uint8_t closure_sha3[32];
};

/* The editor sees a private stage. On restore it runs after authentication. */
struct zcl_dev_warm_companion {
    struct zcl_dev_warm_key key;
    const char *leaf;
    size_t limit;
    bool (*edit)(int fd, const void *context);
    const void *context;
};

/* POSIX API. The caller supplies a trusted key and an existing store.
 * Writes require a directory owned by the effective uid or root, with
 * group/other writes disabled or sticky-file protection enabled.
 * The caller must isolate the build child from the signing key and store
 * paths. The restored inode is private to the destination.
 *
 * The store contains <object SHA3-256>.o and <closure SHA3-256>.seal.
 * A seal is closure || object digest || length LE64 || SHAKE-192s signature.
 * The signature covers the first 72 bytes with context z23.warm_obj.pq.v1.
 * A store failure after the seal rename can report uncertain durability.
 * A restore failure leaves the destination entry intact.
 * If supplied, why receives a bounded message or an empty string on success. */
bool zcl_dev_warm_seal_store(const char *store_dir, const uint8_t sk[96],
                            const struct zcl_dev_warm_key *key,
                            const char *src_obj_path, char *why, size_t why_cap);

bool zcl_dev_warm_seal_restore(const char *store_dir,
                              const uint8_t expected_pk[48],
                              const struct zcl_dev_warm_key *key,
                              const char *dest_obj_path, char *why, size_t why_cap);

bool zcl_dev_warm_seal_store_at(int store_dir_fd, const uint8_t sk[96],
                               int src_dir_fd, const char *src_leaf,
                               const struct zcl_dev_warm_key *key,
                               char *why, size_t why_cap);

bool zcl_dev_warm_seal_restore_at(int store_dir_fd, const uint8_t expected_pk[48],
                                 int dest_dir_fd, const char *dest_leaf,
                                 const struct zcl_dev_warm_key *key,
                                 char *why, size_t why_cap);

enum zcl_dev_warm_pair_result {
    ZCL_DEV_WARM_PAIR_REFUSED,
    ZCL_DEV_WARM_PAIR_MISSED,
    ZCL_DEV_WARM_PAIR_READY,
};

enum zcl_dev_warm_pair_result zcl_dev_warm_seal_store_pair_at(
    int store, const uint8_t sk[96], int source, const char *object,
    const struct zcl_dev_warm_key *key, const struct zcl_dev_warm_companion *dep);

/* Both files are authenticated before publication into a fresh destination. */
enum zcl_dev_warm_pair_result zcl_dev_warm_seal_restore_pair_at(
    int store, const uint8_t expected_pk[48], int dest, const char *object,
    const struct zcl_dev_warm_key *key, const struct zcl_dev_warm_companion *dep);

#endif
