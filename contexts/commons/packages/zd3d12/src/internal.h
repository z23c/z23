/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZD12_INTERNAL_H
#define ZD12_INTERNAL_H
#include <zd3d12/zd3d12.h>

static inline void zd12_put(unsigned char *out, uint64_t n, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i)
        out[i] = (unsigned char)(n >> (8 * i));
}

static inline uint64_t zd12_get(const unsigned char *in, size_t bytes)
{
    uint64_t n = 0;
    for (size_t i = 0; i < bytes; ++i)
        n |= (uint64_t)in[i] << (8 * i);
    return n;
}

static inline void zd12_hash_word(struct zcontract_digest *digest, uint64_t n, size_t bytes)
{
    unsigned char data[8];
    zd12_put(data, n, bytes);
    zcontract_digest_update(digest, data, bytes);
}

static inline void zd12_hash_u32(struct zcontract_digest *digest, uint32_t n)
{
    zd12_hash_word(digest, n, 4);
}

static inline void zd12_hash_u64(struct zcontract_digest *digest, uint64_t n)
{
    zd12_hash_word(digest, n, 8);
}

void zd12_heap_reset(zd12_heap *);
#endif
