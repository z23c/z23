/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Root-addressed signed test observations and local admission. */
#ifndef ZCL_DEV_PROOF_OBSERVATION_H
#define ZCL_DEV_PROOF_OBSERVATION_H

#include "dev_proof_receipt.h"

/* Harness-private CAS root a --emit-observations run writes signed leaves
 * into when set. The proof worker points this at a per-pair directory so
 * durable signed observations never share a content-addressed tree with the
 * unsigned, candidate-writable verdict records of the runner's own cache
 * store. The default proof worker scrubs this control and does not arm
 * observation emission. When unset, an explicit run uses the testcache
 * store root. */
#define ZCL_DEV_OBSERVATION_STORE_ENV "ZCL_DEV_OBSERVATION_STORE"

enum zcl_dev_observation_verdict {
    ZCL_DEV_OBSERVATION_MISSING = 0,
    ZCL_DEV_OBSERVATION_PASS,
    ZCL_DEV_OBSERVATION_FAIL,
    ZCL_DEV_OBSERVATION_CONFLICT,
};

/* Records one actual runner outcome. The caller supplies a complete input
 * key, canonical group, and fresh execution result. No key means no leaf. */
bool zcl_dev_observation_record(const char *store_root,
    const uint8_t key[ZCL_DEV_VERDICT_LEAF_KEY_BYTES], const char *group,
    enum zcl_dev_verdict_leaf_verdict verdict, uint64_t elapsed_ms,
    uint8_t root[ZCL_DEV_PROOF_ROOT_BYTES], char *why, size_t why_len);

/* Records one chained runner outcome bound to a monotonic log sequence and
 * predecessor head (NULL iff log_seq == 1). */
bool zcl_dev_observation_record_chained(const char *store_root,
    const uint8_t key[ZCL_DEV_VERDICT_LEAF_KEY_BYTES], const char *group,
    enum zcl_dev_verdict_leaf_verdict verdict, uint64_t elapsed_ms,
    uint64_t log_seq, const uint8_t prev_log_head[ZCL_DEV_PROOF_ROOT_BYTES],
    uint8_t root[ZCL_DEV_PROOF_ROOT_BYTES], char *why, size_t why_len);

/* Admit an explicit required root set. Invalid signatures and wrong-key/group
 * leaves are ineligible, not vetoes. Missing or corrupt addressed objects,
 * loss of signer trust at settlement and eligible contradictions refuse.
 * This does not claim that the
 * supplied root set is complete; proof-set coverage must establish that. */
enum zcl_dev_observation_verdict zcl_dev_observation_admit(
    const char *store_root,
    const uint8_t key[ZCL_DEV_VERDICT_LEAF_KEY_BYTES], const char *group,
    const uint8_t (*roots)[ZCL_DEV_PROOF_ROOT_BYTES], size_t n_roots,
    size_t *ineligible, char *why, size_t why_len);

#endif
