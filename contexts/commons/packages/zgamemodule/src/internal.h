/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZGM_INTERNAL_H
#define ZGM_INTERNAL_H
#include <zgamemodule/zgamemodule.h>
#include <zcontract/zcontract.h>

struct zgm_range { const void *ptr; size_t size; };
#define ZGM_OBJECT(p) (struct zgm_range){(p), sizeof *(p)}

static inline bool zgm_valid(struct zgm_range r)
{
    return r.ptr && r.size && r.size <= UINTPTR_MAX - (uintptr_t)r.ptr;
}

static inline bool zgm_separate(struct zgm_range a, struct zgm_range b)
{
    return zgm_valid(a) && zgm_valid(b) &&
        ((uintptr_t)a.ptr + a.size <= (uintptr_t)b.ptr ||
         (uintptr_t)b.ptr + b.size <= (uintptr_t)a.ptr);
}

static inline void zgm_fold(struct zcontract_digest *d, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    zcontract_digest_update(d, bytes, sizeof bytes);
}

enum zgm_status zgm_validate(const struct zgm_manifest *m, const struct zgm_policy *p,
                             void *dst, size_t cap);
enum zgm_status zgm_prepare(const struct zgm_manifest *m, void *dst, const void *src,
                            size_t bytes, uint32_t version, uint64_t hash, uint64_t seed);
#endif
