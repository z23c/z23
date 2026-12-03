/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: canonical allocation-free SHA3 manifest roots and inclusion proofs. */
#ifndef BMERK_BLOBMERKLE_H
#define BMERK_BLOBMERKLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BMERK_MAX_LEAVES UINT32_C(65536)
#define BMERK_MAX_PATH UINT16_MAX
#define BMERK_MAX_DEPTH 16

struct bmerk_item {
    const uint8_t *path;
    size_t path_len;
    uint8_t blob_sha3[32];
};

/* Paths are strictly increasing unsigned-byte lexicographic names, with no
 * normalization. Bytes must be printable ASCII 0x21..0x7e excluding '\\' and
 * ':'. Slash separates nonempty components; '.' and '..' are forbidden.
 * Each digest commits to the file bytes selected by the caller's policy.
 * Leaves hash 0x00 || "Z23BM/leaf/v1" || path_len:u16le || path || digest.
 * Nodes hash 0x01 || "Z23BM/node/v1" || left || right. Odd nodes are promoted
 * unchanged. The empty root hashes 0x02 || "Z23BM/empty/v1". Domain strings
 * exclude their terminating NUL; all hashes are SHA3-256. */

/* In-memory representation, never a wire-format structure.
 * Root-only results use index == count and used == 0.
 * Proof siblings are ordered from the leaf toward the root. */
struct bmerk_result {
    uint8_t root[32];
    size_t count;
    size_t index;
    size_t used;
    uint8_t siblings[BMERK_MAX_DEPTH][32];
};

/* work_rows counts 32-byte rows. For count == 0, items/work may be NULL.
 * Only the first count work rows are touched or checked for overlap.
 * out must be a valid, suitably aligned object. Used work and out must be
 * disjoint from each other, the item descriptors and every path. Read-only
 * inputs may overlap. All pointers must denote accessible objects of the
 * stated sizes; integer span checks cannot establish object validity.
 * Rejection preserves out; scratch contents are disposable. */
bool bmerk_root(const struct bmerk_item *items, size_t count,
                uint8_t (*work)[32], size_t work_rows,
                struct bmerk_result *out);

bool bmerk_prove(const struct bmerk_item *items, size_t count,
                 size_t index, uint8_t (*work)[32], size_t work_rows,
                 struct bmerk_result *out);

/* expected_count/index must come from the caller's authenticated context.
 * All arguments are read-only; read-only aliasing is permitted.
 * An empty tree has no inclusion proof. */
bool bmerk_verify_proof(const struct bmerk_item *item,
                        const struct bmerk_result *proof,
                        const uint8_t expected_root[32],
                        size_t expected_count, size_t expected_index);

#endif
