/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: deterministic, allocation-free integer token-bucket policy. */
#ifndef ZCL_UTIL_TOKEN_BUCKET_H
#define ZCL_UTIL_TOKEN_BUCKET_H

#include <stdbool.h>
#include <stdint.h>

/* Caller owns storage and synchronization. Full buckets discard fractional
 * credit. Backwards clocks retain the previous high-water timestamp. */
struct zcl_token_bucket {
    uint64_t capacity;
    uint64_t rate_per_sec;
    uint64_t tokens;
    uint64_t rem_token_ms;
    uint64_t last_ms;
    bool seeded;
};

bool zcl_token_bucket_init(struct zcl_token_bucket *tb, uint64_t capacity,
                           uint64_t rate_per_sec, uint64_t initial_tokens);
void zcl_token_bucket_reset(struct zcl_token_bucket *tb, uint64_t initial_tokens);
/* Invalid buckets yield zero available, false consume, or UINT64_MAX wait. */
uint64_t zcl_token_bucket_available(struct zcl_token_bucket *tb, uint64_t now_ms);
bool zcl_token_bucket_consume(struct zcl_token_bucket *tb, uint64_t now_ms,
                              uint64_t cost);
/* Exact ceiling delay; UINT64_MAX also represents unrepresentable delays. */
uint64_t zcl_token_bucket_wait_ms(struct zcl_token_bucket *tb, uint64_t now_ms,
                                 uint64_t cost);
#endif
