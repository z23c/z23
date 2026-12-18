/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZRT_INTERNAL_H
#define ZRT_INTERNAL_H

#include <stdint.h>

/* FNV-1a-64 over the eight little-endian bytes of value. */
static inline uint64_t zrt_mix(uint64_t hash, uint64_t value)
{
    for (int i = 0; i < 8; i++) {
        hash ^= (value >> (8 * i)) & 0xffu;
        hash *= 0x100000001b3ull;
    }
    return hash;
}

static const uint64_t zrt_mix_seed = 0xcbf29ce484222325ull;

#endif /* ZRT_INTERNAL_H */
