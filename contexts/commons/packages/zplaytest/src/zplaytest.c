/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: input tape, integer frame profiler. */

#include "zplaytest/zplaytest.h"

#include <stdio.h>
#include <string.h>

static const uint64_t k_fnv_offset = 14695981039346656037ull;
static const uint64_t k_fnv_prime = 1099511628211ull;

bool zplaytest_tape_init(struct zplaytest_tape *tape,
                         struct zplaytest_frame *frames, uint32_t cap)
{
    if (!tape || !frames || cap == 0)
        return false;
    tape->frames = frames;
    tape->cap = cap;
    tape->count = 0;
    tape->cursor = 0;
    return true;
}

bool zplaytest_tape_append(struct zplaytest_tape *tape,
                           const struct zplaytest_frame *frame)
{
    if (!tape || !tape->frames || !frame || tape->count >= tape->cap)
        return false;
    tape->frames[tape->count] = *frame;
    tape->count++;
    return true;
}

void zplaytest_tape_rewind(struct zplaytest_tape *tape)
{
    if (tape)
        tape->cursor = 0;
}

bool zplaytest_tape_next(struct zplaytest_tape *tape,
                         struct zplaytest_frame *out)
{
    if (!tape || !tape->frames || !out || tape->cursor >= tape->count)
        return false;
    *out = tape->frames[tape->cursor];
    tape->cursor++;
    return true;
}

static uint64_t fnv_byte(uint64_t h, unsigned char b)
{
    h ^= (uint64_t)b;
    return h * k_fnv_prime;
}

static uint64_t fnv_u32(uint64_t h, uint32_t v)
{
    h = fnv_byte(h, (unsigned char)v);
    h = fnv_byte(h, (unsigned char)(v >> 8));
    h = fnv_byte(h, (unsigned char)(v >> 16));
    return fnv_byte(h, (unsigned char)(v >> 24));
}

static uint64_t fnv_u64(uint64_t h, uint64_t v)
{
    h = fnv_u32(h, (uint32_t)v);
    return fnv_u32(h, (uint32_t)(v >> 32));
}

uint64_t zplaytest_digest_step(uint64_t prev, uint32_t tick,
                               const void *state, size_t len)
{
    if (!state && len != 0)
        return 0;
    const unsigned char *bytes = state;
    uint64_t h = k_fnv_offset;
    h = fnv_u64(h, prev);
    h = fnv_u32(h, tick);
    for (size_t i = 0; i < len; i++)
        h = fnv_byte(h, bytes[i]);
    return h;
}

size_t zplaytest_tape_wire_size(uint32_t count)
{
    if (count > (UINT32_MAX - ZPLAYTEST_TAPE_HEADER) / ZPLAYTEST_FRAME_BYTES)
        return 0;
    return ZPLAYTEST_TAPE_HEADER + (size_t)count * ZPLAYTEST_FRAME_BYTES;
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static void put_i16(unsigned char *p, int16_t v)
{
    uint16_t u = (uint16_t)v;
    p[0] = (unsigned char)u;
    p[1] = (unsigned char)(u >> 8);
}

static uint32_t get_u32(const unsigned char *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; i++)
        value |= (uint32_t)p[i] << (8u * i);
    return value;
}

static int16_t get_i16(const unsigned char *p)
{
    uint16_t u = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
    return (int16_t)u;
}

static void write_frame(unsigned char *p, const struct zplaytest_frame *f)
{
    put_u32(p, f->tick);
    put_u32(p + 4, f->buttons_mask);
    for (int i = 0; i < 4; i++)
        put_i16(p + 8 + (size_t)i * 2u, f->axes[i]);
}

static void read_frame(const unsigned char *p, struct zplaytest_frame *f)
{
    f->tick = get_u32(p);
    f->buttons_mask = get_u32(p + 4);
    for (int i = 0; i < 4; i++)
        f->axes[i] = get_i16(p + 8 + (size_t)i * 2u);
}

size_t zplaytest_tape_serialize(const struct zplaytest_tape *tape,
                                unsigned char *dst, size_t dst_cap)
{
    if (!tape || !dst)
        return 0;
    /* Corrupt metadata must not walk frames[0, count). */
    if (tape->count > tape->cap)
        return 0;
    if (tape->count > 0 && !tape->frames)
        return 0;
    size_t need = zplaytest_tape_wire_size(tape->count);
    if (!need || need > dst_cap)
        return 0;
    put_u32(dst, ZPLAYTEST_TAPE_MAGIC);
    put_u32(dst + 4, ZPLAYTEST_TAPE_VERSION);
    put_u32(dst + 8, tape->count);
    for (uint32_t i = 0; i < tape->count; i++)
        write_frame(dst + ZPLAYTEST_TAPE_HEADER + (size_t)i * ZPLAYTEST_FRAME_BYTES,
                    &tape->frames[i]);
    return need;
}

static bool header_ok(const unsigned char *src, size_t len, uint32_t *count)
{
    if (len < ZPLAYTEST_TAPE_HEADER)
        return false;
    if (get_u32(src) != ZPLAYTEST_TAPE_MAGIC)
        return false;
    if (get_u32(src + 4) != ZPLAYTEST_TAPE_VERSION)
        return false;
    *count = get_u32(src + 8);
    size_t need = zplaytest_tape_wire_size(*count);
    return need != 0 && need == len;
}

bool zplaytest_tape_deserialize(struct zplaytest_tape *tape,
                                const unsigned char *src, size_t len)
{
    uint32_t count = 0;
    if (!tape || !tape->frames || !src || !header_ok(src, len, &count))
        return false;
    if (count > tape->cap)
        return false;
    for (uint32_t i = 0; i < count; i++)
        read_frame(src + ZPLAYTEST_TAPE_HEADER + (size_t)i * ZPLAYTEST_FRAME_BYTES,
                   &tape->frames[i]);
    tape->count = count;
    tape->cursor = 0;
    return true;
}

bool zprofile_ring_init(struct zprofile_ring *ring,
                        struct zprofile_sample *samples, uint32_t cap)
{
    if (!ring || !samples || cap == 0)
        return false;
    ring->samples = samples;
    ring->cap = cap;
    ring->count = 0;
    ring->head = 0;
    return true;
}

bool zprofile_ring_push(struct zprofile_ring *ring,
                        const struct zprofile_sample *sample)
{
    if (!ring || !ring->samples || !sample || ring->cap == 0)
        return false;
    ring->samples[ring->head] = *sample;
    ring->head++;
    if (ring->head == ring->cap)
        ring->head = 0;
    if (ring->count < UINT32_MAX)
        ring->count++;
    return true;
}

static const struct zprofile_sample *window_at(const struct zprofile_ring *ring,
                                              uint32_t logical, uint32_t n)
{
    uint32_t start = ring->count < ring->cap ? 0u : ring->head;
    (void)n;
    if (ring->cap == 0)
        return NULL;
    uint32_t i = (uint32_t)(((uint64_t)start + (uint64_t)logical) %
                            (uint64_t)ring->cap);
    return &ring->samples[i];
}

static void sort_u32(uint32_t *a, uint32_t n)
{
    for (uint32_t gap = n / 2; gap > 0; gap /= 2) {
        for (uint32_t i = gap; i < n; i++) {
            uint32_t v = a[i];
            uint32_t j = i;
            while (j >= gap && a[j - gap] > v) {
                a[j] = a[j - gap];
                j -= gap;
            }
            a[j] = v;
        }
    }
}

uint32_t zprofile_rank_index(uint32_t n, uint32_t pct)
{
    if (n == 0)
        return 0;
    uint64_t rank = ((uint64_t)pct * (uint64_t)n + 99u) / 100u;
    if (rank < 1u)
        rank = 1u;
    if (rank > n)
        rank = n;
    return (uint32_t)rank - 1u;
}

bool zprofile_ring_stats(const struct zprofile_ring *ring, uint32_t *scratch,
                         uint32_t scratch_n, uint32_t budget_us,
                         struct zprofile_stats *out)
{
    if (!ring || !ring->samples || !scratch || !out || ring->count == 0)
        return false;
    uint32_t n = ring->count < ring->cap ? ring->count : ring->cap;
    if (n == 0 || scratch_n < n)
        return false;
    uint64_t sum = 0;
    uint32_t exceeded = 0;
    uint32_t lo = UINT32_MAX;
    uint32_t hi = 0;
    for (uint32_t i = 0; i < n; i++) {
        const struct zprofile_sample *sample = window_at(ring, i, n);
        if (!sample)
            return false;
        uint32_t us = sample->frame_us;
        scratch[i] = us;
        sum += us;
        if (us < lo)
            lo = us;
        if (us > hi)
            hi = us;
        if (us > budget_us)
            exceeded++;
    }
    sort_u32(scratch, n);
    memset(out, 0, sizeof(*out));
    out->n = n;
    out->min_us = lo;
    out->max_us = hi;
    out->mean_us = (uint32_t)(sum / n);
    out->p50_us = scratch[zprofile_rank_index(n, 50u)];
    out->p95_us = scratch[zprofile_rank_index(n, 95u)];
    out->p99_us = scratch[zprofile_rank_index(n, 99u)];
    out->budget_exceeded = exceeded;
    return true;
}

uint64_t zpt_digest(uint64_t previous, uint32_t tick, const struct zpt_sample *s)
{
    if (!s)
        return 0;
    uint64_t hash = fnv_u32(fnv_u64(k_fnv_offset, previous), tick);
    const float fields[] = {s->position.x, s->position.y, s->position.z,
                            s->velocity.x, s->velocity.y, s->velocity.z,
                            s->mass_kg, s->gravity};
    static_assert(sizeof(float) == sizeof(uint32_t));
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        uint32_t bits;
        memcpy(&bits, &fields[i], sizeof bits);
        hash = fnv_u32(hash, bits);
    }
    return fnv_u64(hash, (uint64_t)s->score);
}
