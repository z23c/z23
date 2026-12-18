/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOOK_INTERNAL_H
#define ZCOOK_INTERNAL_H

#include "zcook/zcook.h"

/* Incremental SHA3-256. */
struct zcook_sha3 {
    uint64_t lane[25];
    uint32_t pos;
};

void zcook_sha3_init(struct zcook_sha3 *s);
void zcook_sha3_update(struct zcook_sha3 *s, const void *data, size_t n);
void zcook_sha3_u32(struct zcook_sha3 *s, uint32_t v);
void zcook_sha3_u64(struct zcook_sha3 *s, uint64_t v);
void zcook_sha3_final(struct zcook_sha3 *s, struct zcook_hash *out);
void zcook_sha3_sorted_hashes(struct zcook_sha3 *s, const struct zcook_hash *hashes,
                             uint32_t count);

/* Index of id, or node_count when absent. */
uint32_t zcook_dag_index(const struct zcook_dag *dag, uint32_t id);

/* Read-only cache lookup. The binding is valid until the cache is modified. */
const struct zcook_cooked *zcook_cache_peek(const struct zcook_cache *cache,
                                           const struct zcook_hash *key);

#endif
