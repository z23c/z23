// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZCHUNKREPRO_H
#define ZCHUNKREPRO_H

#include <stddef.h>
#include <stdint.h>

enum { ZCR_LIMIT = 32, ZCR_BYTES = 32 };
enum zcr_target { ZCR_RV64, ZCR_LINUX_X64, ZCR_DARWIN_ARM64, ZCR_WIN_X64, ZCR_TARGETS };
enum zcr_status {
    ZCR_OK, ZCR_ERR_INVALID, ZCR_ERR_UNPINNED, ZCR_ERR_SIGNATURE,
    ZCR_ERR_POLICY, ZCR_ERR_EQUIVOCATION, ZCR_ERR_NONDETERMINISM,
    ZCR_ERR_QUORUM, ZCR_ERR_MISSING_RV64
};

typedef struct {
    uint8_t builder_id[ZCR_BYTES];
    uint8_t distinct_host_class;
} zcr_pin;

typedef struct {
    uint8_t builder_id[ZCR_BYTES];
    enum zcr_target target_arch;
    uint8_t source_root[ZCR_BYTES], recipe_hash[ZCR_BYTES], binary_chunk_root[ZCR_BYTES];
    uint8_t distinct_host_class;
    const uint8_t *signature;
    size_t signature_size;
} zcr_claim;

/* Verify the complete signed tuple (encoding in README) under builder_id. */
typedef bool (*zcr_authenticate)(const zcr_claim *claim, const void *context);

typedef struct {
    zcr_pin pins[ZCR_LIMIT];
    size_t pin_count, min_builders, min_host_classes;
    uint8_t required_source_root[ZCR_BYTES], required_recipe_hash[ZCR_BYTES];
    zcr_authenticate authenticate;
    const void *context;
} zcr_policy;

typedef struct {
    uint8_t binary_chunk_root[ZCR_BYTES];
    uint8_t builders, host_classes;
} zcr_quorum;

typedef struct {
    uint8_t certified_mask; /* one bit per target, RV64 at bit zero */
    zcr_quorum target[ZCR_TARGETS];
} zcr_matrix;

/* Optional evidence, separate from the zeroed certification on failure. */
typedef struct {
    uint8_t first[ZCR_BYTES], second[ZCR_BYTES];
    enum zcr_target target_arch;
} zcr_dissent;

/* Inputs must remain immutable and disjoint from outputs throughout the call.
 * Quorum takes one target. Matrix requires RV64 and verifies every supplied target. */
enum zcr_status zcr_verify_quorum(const zcr_policy *policy, const zcr_claim *claims,
                                size_t count, zcr_quorum *out, zcr_dissent *pair);
enum zcr_status zcr_check_matrix(const zcr_policy *policy, const zcr_claim *claims,
                               size_t count, zcr_matrix *out, zcr_dissent *pair);
#endif
