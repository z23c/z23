/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: authenticated reuse of passing file-local lint results. */
#ifndef ZCL_LINT_MMB_PROOF_H
#define ZCL_LINT_MMB_PROOF_H

#include "factoryproof/factoryproof.h"
#include <stdio.h>

struct lint_mmb_leaf {
    const char *path;
    uint8_t blob[32], dep_root[32], policy[32], verdict;
};

struct lint_mmb_pin {
    uint8_t commit[32], pk[FPROOF_PK];
};

struct lint_mmb_delta {
    size_t *indices; /* Caller supplies space for candidate_count entries. */
    size_t count, proven;
    int64_t build_us, consistency_us, multi_us, signature_us;
};

bool zcl_lint_mmb_leaf_hash(const struct lint_mmb_leaf *leaf, uint8_t out[32]);

/* Seal only after a full successful lint. Both lists must be strictly sorted
 * by path. The caller owns the streams and the secret key.
 * Manifest wire: "ZLMB", u8(1), u32le(count), then for each passing leaf
 * u32le(path length), path bytes, blob, dep_root, policy, u8(1).
 * Snapshot wire: manifest followed by exactly one signed factory receipt.
 * CLI: mmb-proof --delta SNAPSHOT MANIFEST PIN (raw commit then runner pk).
 * Only consume its newline-separated paths on exit 0. */
bool zcl_lint_mmb_seal(FILE *out, const struct lint_mmb_leaf *base, size_t count,
                       const struct lint_mmb_pin *pin, const uint8_t sk[FPROOF_SK]);

/* Supply an independently computed complete candidate manifest and trusted
 * base identity. False requires a full scan. Never consume indices on failure. */
bool zcl_lint_mmb_verify_delta(FILE *snapshot, const struct lint_mmb_pin *pin,
                               const struct lint_mmb_leaf *candidate, size_t count,
                               struct lint_mmb_delta *delta);
#endif
