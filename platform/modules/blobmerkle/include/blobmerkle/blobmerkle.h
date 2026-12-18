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

/* Chunk protocol, distinct from manifest leaves. Leaf preimage is
 * 0x03 || "Z23BM/chunk/v1" || index:u32le || count:u32le ||
 * total_bytes:u64le || length:u64le || bytes. Nodes and odd promotion use
 * the manifest node rule above.
 * count is 1..65536 for proofs, and total_bytes >= count (no empty chunks).
 * depth counts actual siblings, excluding odd promotions.
 * Wire format is version:u8=1 || index:u32le || count:u32le ||
 * total_bytes:u64le || depth:u8 || depth*32 sibling bytes, exactly
 * 18+32*depth bytes; trailing bytes and redundant siblings are rejected.
 * All APIs allocate no heap. Rejections preserve output and receiver state.
 * Pointers denote accessible, aligned objects; writable outputs must not
 * overlap inputs (except decode's input may overlap its output). */
#define BLOBMERKLE_MAX_CHUNKS BMERK_MAX_LEAVES
#define BLOBMERKLE_PROOF_MAX_BYTES (18u + 32u * BMERK_MAX_DEPTH)
struct blobmerkle_proof {
    uint32_t index;
    uint32_t count;
    uint64_t total_bytes;
    uint8_t depth;
    uint8_t siblings[BMERK_MAX_DEPTH][32];
};

bool blobmerkle_chunk_leaf(uint32_t index, uint32_t count,
                           uint64_t total_bytes, const void *bytes,
                           size_t length, uint8_t out[32]);
bool blobmerkle_proof_encode(const struct blobmerkle_proof *proof,
                             void *bytes, size_t capacity, size_t *written);
bool blobmerkle_proof_decode(const void *bytes, size_t length,
                             struct blobmerkle_proof *out);
bool blobmerkle_verify(const struct blobmerkle_proof *proof,
                       const void *bytes, size_t length,
                       const uint8_t expected_root[32]);
/* work contains count canonical chunk leaf hashes and is reduced in place.
 * Metadata must match those leaves. out/root/work are disjoint. */
bool blobmerkle_prove(uint8_t (*work)[32], size_t rows, uint32_t count,
                      uint64_t total_bytes, uint32_t index,
                      struct blobmerkle_proof *out, uint8_t root[32]);

/* Trusted root and geometry come from authenticated caller context. No chunk
 * bytes are stored. Caller persists accepted bytes separately. A receiver is
 * not safe for concurrent use without an external lock, including queries.
 * Before use it must be zero initialized or successfully initialized here;
 * callers must not modify its fields.
 * Zero total bytes are rejected.
 * chunk_size is nonzero; count is derived as ceil(total_bytes/chunk_size). */
struct blobmerkle_recv {
    uint8_t root[32];
    uint64_t total_bytes;
    uint32_t count;
    uint32_t chunk_size;
    uint32_t received;
    bool initialized;
    uint8_t seen[BMERK_MAX_LEAVES / 8];
};
bool blobmerkle_recv_init(struct blobmerkle_recv *recv,
                          const uint8_t root[32],
                          uint64_t total_bytes, uint32_t chunk_size);
bool blobmerkle_recv_accept_chunk(struct blobmerkle_recv *recv,
                                  uint32_t chunk_index, const void *bytes,
                                  size_t length,
                                  const struct blobmerkle_proof *proof);
bool blobmerkle_recv_complete(const struct blobmerkle_recv *recv);
uint32_t blobmerkle_recv_missing_count(const struct blobmerkle_recv *recv);
/* Scans from start_index without wrapping. Returns count when no missing
 * chunk remains at or after start_index (zero for an uninitialized recv). */
uint32_t blobmerkle_recv_next_missing(const struct blobmerkle_recv *recv,
                                       uint32_t start_index);
#endif
