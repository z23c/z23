/* SPDX-License-Identifier: Apache-2.0 */
#include "zreplay/zreplay.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "stream_cases.h"
#include "stream_limits.h"

enum { ticks = 1000, interval = 32, width = 8, wire_bytes = 32 + 40 * 8 + 8000 + 256 };

typedef struct {
    zrp_run runs[40];
    uint64_t hashes[ticks];
    uint8_t frames[32 * width];
} buffers;

static zrp_storage storage(buffers *b)
{
    return (zrp_storage){b->runs, 40, b->hashes, ticks, b->frames, sizeof b->frames};
}

static uint32_t load(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)p[i] << (8 * i);
    return value;
}

static void store(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static bool physics(void *ctx, uint32_t tick, uint32_t input)
{
    uint8_t *p = ctx;
    uint32_t velocity = load(p + 4) + input - 3u + (tick % 2);
    store(p, load(p) + velocity);
    store(p + 4, velocity);
    return true;
}

static bool restore(void *ctx, const uint8_t *p, size_t bytes)
{
    assert(bytes == width);
    memcpy(ctx, p, bytes);
    return true;
}

/* Reach structural validation with an intact checksum. */
static void malformed(const uint8_t *wire, zrp_log *log)
{
    const size_t offsets[] = {24, 36, wire_bytes - 9};
    uint8_t invalid[wire_bytes], after[wire_bytes];
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        memcpy(invalid, wire, sizeof invalid);
        invalid[offsets[i]] ^= 1;
        uint64_t sum = test_fnv(invalid, wire_bytes - 8, UINT64_C(14695981039346656037));
        for (unsigned j = 0; j < 8; ++j)
            invalid[wire_bytes - 8 + j] = (uint8_t)(sum >> (8 * j));
        assert(!zrp_deserialize(log, invalid, sizeof invalid));
        assert(zrp_serialize(log, after, sizeof after));
        assert(memcmp(after, wire, sizeof after) == 0);
    }
}

static void round_trip(const zrp_log *a, zrp_log *b)
{
    uint8_t wire[wire_bytes + 1] = {0}, copy[wire_bytes];
    assert(zrp_wire_size(a) == wire_bytes);
    assert(!zrp_serialize(a, wire, wire_bytes - 1));
    assert(zrp_serialize(a, wire, wire_bytes));
    assert(memcmp(wire, "ZRK1", 4) == 0 && load(wire + 16) == ticks);
    assert(zrp_deserialize(b, wire, wire_bytes));
    malformed(wire, b);
    assert(!zrp_deserialize(b, wire, sizeof wire));
    for (size_t n = 0; n < wire_bytes; ++n)
        assert(!zrp_deserialize(b, wire, n));
    for (size_t bit = 0; bit < wire_bytes * 8; ++bit) {
        uint8_t mask = (uint8_t)(1u << (bit % 8));
        wire[bit / 8] ^= mask;
        assert(!zrp_deserialize(b, wire, wire_bytes));
        wire[bit / 8] ^= mask;
    }
    assert(zrp_serialize(b, copy, sizeof copy));
    assert(memcmp(wire, copy, sizeof copy) == 0);
    assert(zrp_digest(a) == zrp_digest(b));
}

static void scrub(const zrp_log *log, const uint8_t states[][width])
{
    uint8_t state[width];
    uint32_t seed = 123, steps;
    for (unsigned i = 0; i < ticks + 20; ++i) {
        seed = seed * 1664525u + 1013904223u;
        uint32_t t = i < 20 ? seed % ticks : i - 20;
        assert(zrp_seek(log, t, state, restore, physics, &steps));
        assert(steps == t % interval && steps <= 31);
        assert(memcmp(state, states[t], width) == 0);
        zrp_event event;
        assert(zrp_inspect(log, t, &event));
        assert(event.input == (t / 25) % 7 && event.run_index == t / 25);
        assert((event.frame != NULL) == (steps == 0));
    }
    assert(!zrp_seek(log, ticks, state, restore, physics, &steps));
}

static void compare(const zrp_log *a, zrp_log *b, const uint8_t states[][width])
{
    zrp_report r;
    assert(zrp_diff(a, b, &r));
    assert(r.first_divergent_tick == UINT32_MAX && r.first_input_tick == UINT32_MAX);
    assert(zrp_init(b, b->storage, interval, width));
    assert(zrp_diff(a, b, &r) && r.first_divergent_tick == 0 && r.first_input_tick == 0);
    for (uint32_t t = 0; t < ticks; ++t) {
        uint8_t snapshot[width];
        memcpy(snapshot, states[t], width);
        if (t == 613)
            snapshot[0] ^= 1;
        assert(zrp_append(b, (t / 25) % 7, snapshot));
    }
    assert(zrp_diff(a, b, &r));
    assert(r.first_divergent_tick == 613 && r.left_hash != r.right_hash);
    assert(r.first_input_tick == UINT32_MAX);
    assert(zrp_init(b, b->storage, interval, width));
    for (uint32_t t = 0; t < ticks; ++t)
        assert(zrp_append(b, ((t + (t == 49)) / 25) % 7, states[t]));
    assert(zrp_diff(a, b, &r));
    assert(r.first_divergent_tick == UINT32_MAX && r.first_input_tick == 49);
    assert(r.left_input == 1 && r.right_input == 2);
}


static int snapshot_tests(void)
{
    buffers left, right;
    zrp_log a, b;
    uint8_t states[ticks][width], state[width] = {0};
    assert(!zrp_init(&a, storage(&left), 0, width));
    assert(zrp_init(&a, storage(&left), interval, width));
    assert(zrp_init(&b, storage(&right), interval, width));
    for (uint32_t t = 0; t < ticks; ++t) {
        uint32_t input = (t / 25) % 7;
        assert(physics(state, t, input));
        memcpy(states[t], state, width);
        assert(zrp_append(&a, input, state));
    }
    assert(a.run_count == 40 && !zrp_append(&a, 0, state));
    round_trip(&a, &b);
    scrub(&b, states);
    compare(&a, &b, states);
    assert(zrp_digest(&a) == UINT64_C(0x5025e98ea66a4b26));
    printf("zreplay digest %016" PRIx64 "\n", zrp_digest(&a));
    return 0;
}

int main(void) {
    if (snapshot_tests() != 0) return 1;
    test_roundtrip();
    test_compress();
    test_marker_and_desync();
    test_errors();
    test_same_verify();
    test_frame_ceiling();
    test_key_integrity();
    test_atomic_nospace();
    test_run_boundary();
    test_dup_key_hides_missing();
    test_seek_rejects_trailing_key();
    test_decoder_tick_ceiling();
    test_trunc_key();
    if (g_fail) {
        fprintf(stderr, "zreplay tests failed\n");
        return 1;
    }
    printf("zreplay tests passed\n");
    return 0;
}
