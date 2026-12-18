/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: overflow-safe token refill with retained sub-token credit. */
#include "util/token_bucket.h"

static bool bucket_valid(const struct zcl_token_bucket *tb)
{
    return tb && tb->capacity && tb->rate_per_sec &&
           tb->tokens <= tb->capacity && tb->rem_token_ms < 1000;
}

/* Add a product only after proving it fits below the remaining ceiling. */
static uint64_t bucket_product(uint64_t a, uint64_t b, uint64_t room)
{
    if (b && a > room / b) return room;
    return a * b;
}

/* elapsed * rate / 1000, decomposed into bounded integer products. The
 * fractional product is at most 999*999+999; no wide integer is needed. */
static uint64_t bucket_credit(const struct zcl_token_bucket *tb,
                               uint64_t elapsed, uint64_t room,
                               uint64_t *remainder)
{
    uint64_t rate_rem = tb->rate_per_sec % 1000;
    uint64_t fraction = (elapsed % 1000) * rate_rem + tb->rem_token_ms;
    uint64_t credit = bucket_product(elapsed, tb->rate_per_sec / 1000, room);
    credit += bucket_product(elapsed / 1000, rate_rem, room - credit);
    uint64_t tail = fraction / 1000;
    credit += tail > room - credit ? room - credit : tail;
    *remainder = credit == room ? 0 : fraction % 1000;
    return credit;
}

bool zcl_token_bucket_init(struct zcl_token_bucket *tb, uint64_t capacity,
                           uint64_t rate_per_sec, uint64_t initial_tokens)
{
    if (!tb || !capacity || !rate_per_sec || initial_tokens > capacity) return false;
    *tb = (struct zcl_token_bucket){
        .capacity = capacity, .rate_per_sec = rate_per_sec, .tokens = initial_tokens
    };
    return true;
}

void zcl_token_bucket_reset(struct zcl_token_bucket *tb, uint64_t initial_tokens)
{
    if (!tb) return;
    tb->tokens = initial_tokens > tb->capacity ? tb->capacity : initial_tokens;
    tb->rem_token_ms = 0;
    tb->last_ms = 0;
    tb->seeded = false;
}

uint64_t zcl_token_bucket_available(struct zcl_token_bucket *tb, uint64_t now_ms)
{
    if (!bucket_valid(tb)) return 0;
    if (!tb->seeded) {
        tb->last_ms = now_ms;
        tb->seeded = true;
        return tb->tokens;
    }
    if (now_ms < tb->last_ms) return tb->tokens;
    tb->tokens += bucket_credit(tb, now_ms - tb->last_ms,
                                tb->capacity - tb->tokens, &tb->rem_token_ms);
    tb->last_ms = now_ms;
    return tb->tokens;
}

bool zcl_token_bucket_consume(struct zcl_token_bucket *tb, uint64_t now_ms,
                              uint64_t cost)
{
    if (!bucket_valid(tb)) return false;
    zcl_token_bucket_available(tb, now_ms);
    if (cost > tb->tokens) return false;
    tb->tokens -= cost;
    return true;
}

uint64_t zcl_token_bucket_wait_ms(struct zcl_token_bucket *tb, uint64_t now_ms,
                                 uint64_t cost)
{
    if (!bucket_valid(tb)) return UINT64_MAX;
    zcl_token_bucket_available(tb, now_ms);
    if (cost > tb->capacity) return UINT64_MAX;
    if (cost <= tb->tokens) return 0;
    uint64_t need = cost - tb->tokens;
    uint64_t low = 1, high = UINT64_MAX;
    /* Monotone capped credit permits an exact ceiling search in <=64 steps,
     * including delays whose token-millisecond numerator exceeds uint64. */
    while (low < high) {
        uint64_t mid = low + (high - low) / 2;
        uint64_t remainder;
        if (bucket_credit(tb, mid, need, &remainder) == need) high = mid;
        else low = mid + 1;
    }
    uint64_t gap = tb->last_ms > now_ms ? tb->last_ms - now_ms : 0;
    return low > UINT64_MAX - gap ? UINT64_MAX : low + gap;
}
