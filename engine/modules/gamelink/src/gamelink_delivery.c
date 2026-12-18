/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: deadline scheduling, delivery deduplication and erasure coding. */
#include "gamelink/gamelink_recovery.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

uint8_t gamelink_gf256_mul(uint8_t a, uint8_t b)
{
    uint8_t out = 0;
    for (unsigned i = 0; i < 8; i++) {
        if (b & 1u)
            out ^= a;
        bool high = (a & 0x80u) != 0;
        a = (uint8_t)(a << 1);
        if (high)
            a ^= 0x1du; /* x^8 + x^4 + x^3 + x^2 + 1 */
        b >>= 1;
    }
    return out;
}

static uint8_t inverse(uint8_t a)
{
    uint8_t result = 1;
    unsigned exponent = 254;
    while (exponent) {
        if (exponent & 1u)
            result = gamelink_gf256_mul(result, a);
        a = gamelink_gf256_mul(a, a);
        exponent >>= 1;
    }
    return result;
}

unsigned gamelink_fec_sources(enum gamelink_fec_mode mode)
{
    switch (mode) {
    case GAMELINK_FEC_NONE: return 1;
    case GAMELINK_FEC_XOR_4_1: return 4;
    case GAMELINK_FEC_RS_8_2: return 8;
    default: return 0;
    }
}

unsigned gamelink_fec_total(enum gamelink_fec_mode mode)
{
    unsigned sources = gamelink_fec_sources(mode);
    return sources ? sources + (mode == GAMELINK_FEC_RS_8_2 ? 2u :
                               mode == GAMELINK_FEC_XOR_4_1 ? 1u : 0u) : 0;
}

static bool valid_shards(enum gamelink_fec_mode mode, uint8_t *shards[10],
                         size_t len)
{
    unsigned total = gamelink_fec_total(mode);
    if (!total || !shards || !len)
        return false;
    for (unsigned i = 0; i < total; i++) {
        if (!shards[i])
            return false;
        for (unsigned j = 0; j < i; j++)
            if (shards[i] == shards[j])
                return false;
    }
    return true;
}

bool gamelink_fec_encode(enum gamelink_fec_mode mode, uint8_t *shards[10],
                          size_t len)
{
    if (!valid_shards(mode, shards, len))
        return false;
    unsigned n = gamelink_fec_sources(mode);
    if (mode == GAMELINK_FEC_NONE)
        return true;
    memset(shards[n], 0, len);
    if (mode == GAMELINK_FEC_RS_8_2)
        memset(shards[n + 1], 0, len);
    for (unsigned i = 0; i < n; i++)
        for (size_t b = 0; b < len; b++) {
            shards[n][b] ^= shards[i][b];
            if (mode == GAMELINK_FEC_RS_8_2)
                shards[n + 1][b] ^= gamelink_gf256_mul((uint8_t)(i + 1), shards[i][b]);
        }
    return true;
}

static unsigned missing_sources(unsigned n, unsigned total, uint16_t present,
                               unsigned missing[2])
{
    unsigned count = 0, available = 0;
    for (unsigned i = 0; i < total; i++) {
        if (present & (1u << i))
            available++;
        else if (i < n) {
            if (count == 2)
                return 3;
            missing[count++] = i;
        }
    }
    return available < n ? 3u : count;
}

static void recover_sources(uint8_t *shards[10], unsigned n, size_t len, uint16_t present,
                            const unsigned missing[2], unsigned count, bool p, bool q)
{
    uint8_t a = (uint8_t)(missing[0] + 1);
    uint8_t divisor = inverse(count == 2 ? (uint8_t)(a ^ (missing[1] + 1)) : a);
    for (size_t b = 0; b < len; b++) {
        uint8_t ps = p ? shards[n][b] : 0;
        uint8_t qs = q ? shards[n + 1][b] : 0;
        for (unsigned i = 0; i < n; i++)
            if (present & (1u << i)) {
                ps ^= shards[i][b];
                qs ^= gamelink_gf256_mul((uint8_t)(i + 1), shards[i][b]);
            }
        if (count == 1)
            shards[missing[0]][b] = p ? ps : gamelink_gf256_mul(qs, divisor);
        else {
            uint8_t second = gamelink_gf256_mul((uint8_t)(qs ^ gamelink_gf256_mul(a, ps)), divisor);
            shards[missing[1]][b] = second;
            shards[missing[0]][b] = ps ^ second;
        }
    }
}

/* Systematic [I; 1...1; 1...8] is MDS for two erasures: any two
 * distinct source columns have nonzero determinant over GF(256). */
bool gamelink_fec_recover(enum gamelink_fec_mode mode, uint8_t *shards[10],
                         uint16_t present, size_t len)
{
    if (!valid_shards(mode, shards, len))
        return false;
    unsigned n = gamelink_fec_sources(mode), total = gamelink_fec_total(mode);
    if ((present >> total) != 0)
        return false;
    unsigned missing[2] = {0};
    unsigned count = missing_sources(n, total, present, missing);
    if (count > 2)
        return false;
    if (!count)
        return true;
    bool p = (present & (1u << n)) != 0;
    bool q = mode == GAMELINK_FEC_RS_8_2 && (present & (1u << (n + 1))) != 0;
    if ((!p && !q) || (count == 2 && (!p || !q)))
        return false;
    recover_sources(shards, n, len, present, missing, count, p, q);
    return true;
}

void gamelink_fec_observe(struct gamelink_fec_policy *policy, bool lost)
{
    if (!policy)
        return;
    uint32_t sample = lost ? 1000000u : 0;
    policy->loss_ppm = (uint32_t)(((uint64_t)policy->loss_ppm * 31u + sample) / 32u);
    /* Separate entry/exit thresholds prevent oscillation around a boundary. */
    if (policy->mode == GAMELINK_FEC_RS_8_2) {
        if (policy->loss_ppm < 20000u)
            policy->mode = GAMELINK_FEC_XOR_4_1;
    } else if (policy->loss_ppm >= 60000u) {
        policy->mode = GAMELINK_FEC_RS_8_2;
    } else if (policy->mode == GAMELINK_FEC_XOR_4_1) {
        if (policy->loss_ppm < 3000u)
            policy->mode = GAMELINK_FEC_NONE;
    } else if (policy->loss_ppm >= 10000u) {
        policy->mode = GAMELINK_FEC_XOR_4_1;
    }
}

bool gamelink_delivery_eligible(int64_t now, int64_t deadline, int64_t rtt)
{
    if (now < 0 || deadline <= now || rtt < 0)
        return false;
    return rtt <= deadline - now;
}

enum gamelink_fec_mode gamelink_fec_select(const struct gamelink_fec_policy *policy,
                                           bool high_priority, int64_t now,
                                           int64_t deadline, int64_t rtt)
{
    if (!policy || !high_priority || !gamelink_delivery_eligible(now, deadline, rtt))
        return GAMELINK_FEC_NONE;
    if (policy->mode != GAMELINK_FEC_XOR_4_1 && policy->mode != GAMELINK_FEC_RS_8_2)
        return GAMELINK_FEC_NONE;
    return (enum gamelink_fec_mode)policy->mode;
}

static void advance_window(struct gamelink_delivery_window *window, uint64_t shift)
{
    /* Descending destinations keep both source words intact. */
    size_t words = shift >= 256 ? 4 : (size_t)(shift / 64);
    unsigned bits = (unsigned)(shift % 64);
    for (size_t i = 4; i-- > 0;) {
        uint64_t value = i >= words ? window->bits[i - words] << bits : 0;
        if (bits && i > words)
            value |= window->bits[i - words - 1] >> (64 - bits);
        window->bits[i] = value;
    }
}

bool gamelink_delivery_accept(struct gamelink_delivery_window *window, uint64_t id,
                                int64_t now, int64_t deadline)
{
    if (!window || !id || now < 0 || (deadline != 0 && deadline <= now))
        return false;
    if (!window->initialized) {
        *window = (struct gamelink_delivery_window){
            .initialized = true, .highest = id, .bits = {1}};
        return true;
    }
    if (id > window->highest) {
        advance_window(window, id - window->highest);
        window->bits[0] |= 1;
        window->highest = id;
        return true;
    }
    uint64_t back = window->highest - id;
    if (back >= 256 || (window->bits[back / 64] & (UINT64_C(1) << (back % 64))))
        return false;
    window->bits[back / 64] |= UINT64_C(1) << (back % 64);
    return true;
}

struct gamelink_delivery_frame *gamelink_delivery_find(
    struct gamelink_delivery_queue *queue, uint64_t id)
{
    for (size_t i = 0; i < GAMELINK_DELIVERY_SLOTS; i++)
        if (queue->frames[i].id == id)
            return &queue->frames[i];
    return NULL;
}

void gamelink_delivery_clear(struct gamelink_delivery_queue *queue,
    struct gamelink_delivery_frame *frame)
{
    if (frame->payload) {
        memory_cleanse(frame->payload, frame->len);
        free(frame->payload);
        gamelink_buffer_release(&queue->budget, frame->kind == DIRECTLINK_RELIABLE_CONTROL,
            frame->len);
    }
    memory_cleanse(frame, sizeof *frame);
}

static bool valid_delivery(enum directlink_delivery kind, int64_t deadline_us)
{
    return kind >= DIRECTLINK_ONE_SHOT && kind <= DIRECTLINK_RELIABLE_CONTROL &&
           deadline_us >= 0 && (kind != DIRECTLINK_UNTIL_DEADLINE || deadline_us > 0);
}

bool gamelink_delivery_push(struct gamelink_delivery_queue *queue,
    const uint8_t *payload, size_t len, enum directlink_delivery kind,
    int64_t deadline_us, bool high_priority)
{
    if (!valid_delivery(kind, deadline_us) || len > GAMELINK_MAX_PAYLOAD ||
        (len > 0 && !payload) || queue->next_id == UINT64_MAX)
        return false;
    /* An outstanding logical ID must stay inside the receiver dedup window. */
    for (size_t i = 0; i < GAMELINK_DELIVERY_SLOTS; i++)
        if (queue->frames[i].id && queue->next_id - queue->frames[i].id >= 255u)
            return false;
    struct gamelink_delivery_frame *slot = gamelink_delivery_find(queue, 0);
    if (!slot)
        return false;
    bool interactive = kind == DIRECTLINK_RELIABLE_CONTROL;
    if (len) {
        if (!gamelink_buffer_reserve(&queue->budget, interactive, len))
            return false;
        slot->payload = zcl_malloc(len, "gamelink delivery payload");
        if (!slot->payload) {
            gamelink_buffer_release(&queue->budget, interactive, len);
            return false;
        }
        memcpy(slot->payload, payload, len);
    }
    slot->id = ++queue->next_id;
    slot->kind = kind;
    slot->deadline_us = deadline_us;
    slot->high_priority = high_priority;
    slot->last_packet = UINT64_MAX;
    slot->len = len;
    return true;
}

bool gamelink_delivery_expired(const struct gamelink_delivery_frame *frame, uint64_t now_us)
{
    return frame->deadline_us > 0 && (uint64_t)frame->deadline_us <= now_us;
}

static bool earlier(const struct gamelink_delivery_frame *a,
                    const struct gamelink_delivery_frame *b)
{
    if (a->high_priority != b->high_priority)
        return a->high_priority;
    if (a->deadline_us != b->deadline_us)
        return a->deadline_us && (!b->deadline_us || a->deadline_us < b->deadline_us);
    return a->id < b->id;
}

struct gamelink_delivery_frame *gamelink_delivery_next(
    struct gamelink_delivery_queue *queue, uint64_t now_us, size_t max_payload,
    bool pto, bool have_anchor, unsigned blocked_classes, uint64_t *expired)
{
    struct gamelink_delivery_frame *best = NULL;
    for (size_t i = 0; i < GAMELINK_DELIVERY_SLOTS; i++) {
        struct gamelink_delivery_frame *f = &queue->frames[i];
        if (!f->id)
            continue;
        if (gamelink_delivery_expired(f, now_us)) {
            gamelink_delivery_clear(queue, f);
            ++*expired;
        } else if ((!f->waiting || pto) && (!f->deadline_us || have_anchor) &&
                   !(blocked_classes & gamelink_delivery_class(f->kind)) &&
                   f->len <= max_payload && (!best || earlier(f, best))) {
            best = f;
        }
    }
    return best;
}
