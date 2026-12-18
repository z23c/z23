/* SPDX-License-Identifier: Apache-2.0 */
/* Purpose: qualification tests for quantized snapshots and spatial interest. */

#include "zreplicate/zreplicate.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fail;

static void expect(int condition, const char *name)
{
    if (condition)
        return;
    fprintf(stderr, "fail %s\n", name);
    g_fail++;
}

static int close_enough(float a, float b, float tolerance)
{
    return fabsf(a - b) <= tolerance;
}

static struct zrep_codec test_codec(void)
{
    struct zrep_codec c;
    memset(&c, 0, sizeof c);
    c.position_min = -1024.0f;
    c.position_max = 1024.0f;
    c.scale_min = 0.0f;
    c.scale_max = 4.0f;
    c.velocity_min = -100.0f;
    c.velocity_max = 100.0f;
    c.position_bits = 16;
    c.scale_bits = 12;
    c.velocity_bits = 12;
    c.quaternion_bits = 12;
    return c;
}

static struct zrep_entity_state test_entity(uint32_t id)
{
    struct zrep_entity_state s;
    memset(&s, 0, sizeof s);
    s.id = id;
    s.transform.position.x = 10.25f;
    s.transform.position.y = -20.5f;
    s.transform.position.z = 30.75f;
    s.transform.rotation.x = 0.5f;
    s.transform.rotation.y = 0.5f;
    s.transform.rotation.z = 0.5f;
    s.transform.rotation.w = 0.5f;
    s.transform.scale.x = 1.0f;
    s.transform.scale.y = 1.0f;
    s.transform.scale.z = 1.0f;
    s.velocity.x = 1.0f;
    s.velocity.y = -2.0f;
    s.velocity.z = 3.0f;
    s.flags = 0x10203040u;
    s.animation = 7;
    s.health = 100;
    return s;
}

static float quat_dot(struct zrep_quat a, struct zrep_quat b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z + a.w * b.w;
}

static void test_scalar_quantization(void)
{
    uint32_t q = 99;
    float value = 99.0f;
    expect(zrep_quantize_f32(0.0f, -10.0f, 10.0f, 16, &q), "scalar quant");
    expect(q == 32768u, "scalar rounding");
    expect(zrep_dequantize_f32(q, -10.0f, 10.0f, 16, &value), "scalar dequant");
    expect(close_enough(value, 0.0f, 0.001f), "scalar roundtrip");
    expect(zrep_quantize_f32(-99.0f, -10.0f, 10.0f, 16, &q), "scalar low clamp");
    expect(q == 0u, "scalar low value");
    expect(zrep_quantize_f32(99.0f, -10.0f, 10.0f, 16, &q), "scalar high clamp");
    expect(q == 65535u, "scalar high value");
    expect(zrep_quantize_f32(1.0f, -1.0f, 1.0f, 32, &q), "scalar 32 quant");
    expect(q == UINT32_MAX, "scalar 32 high");
    expect(zrep_dequantize_f32(UINT32_MAX, -1.0f, 1.0f, 32, &value),
           "scalar 32 dequant");
    expect(value == 1.0f, "scalar 32 exact high");
}

static void test_asymmetric_range(void)
{
    const float min_value = -0x1p60f;
    const float max_value = -1.0f;
    float value = 0.0f;
    unsigned step;
    expect(zrep_dequantize_f32(255u, min_value, max_value, 8, &value),
           "asymmetric high");
    expect(value == max_value, "asymmetric high exact");
    expect(zrep_dequantize_f32(0u, min_value, max_value, 8, &value),
           "asymmetric low");
    expect(value == min_value, "asymmetric low exact");
    for (step = 0u; step <= 255u; step++) {
        expect(zrep_dequantize_f32(step, min_value, max_value, 8, &value),
               "asymmetric step");
        expect(value >= min_value && value <= max_value, "asymmetric inside");
    }
}

static void test_scalar_refusals(void)
{
    uint32_t q = 123;
    float value = 42.0f;
    expect(!zrep_quantize_f32(NAN, -1.0f, 1.0f, 8, &q), "nan quant");
    expect(q == 123u, "nan quant untouched");
    expect(!zrep_quantize_f32(INFINITY, -1.0f, 1.0f, 8, &q), "inf quant");
    expect(!zrep_quantize_f32(0.0f, 1.0f, -1.0f, 8, &q), "range quant");
    expect(!zrep_quantize_f32(0.0f, -1.0f, 1.0f, 0, &q), "zero bits quant");
    expect(!zrep_quantize_f32(0.0f, -1.0f, 1.0f, 33, &q), "wide bits quant");
    expect(!zrep_quantize_f32(0.0f, -1.0f, 1.0f, 8, NULL), "null quant");
    expect(!zrep_dequantize_f32(256u, -1.0f, 1.0f, 8, &value), "wire range");
    expect(value == 42.0f, "dequant untouched");
    expect(!zrep_dequantize_f32(0u, -1.0f, 1.0f, 0, &value), "zero bits dequant");
    expect(!zrep_dequantize_f32(0u, NAN, 1.0f, 8, &value), "nan range dequant");
    expect(!zrep_dequantize_f32(0u, -1.0f, 1.0f, 8, NULL), "null dequant");
}

static void test_angles(void)
{
    const float pi = 3.14159265358979323846f;
    uint32_t q = 0;
    float angle = 0.0f;
    expect(zrep_quantize_angle(pi, 16, &q), "angle pi");
    expect(q == 32768u, "angle pi value");
    expect(zrep_quantize_angle(-pi * 0.5f, 16, &q), "angle negative");
    expect(q == 49152u, "angle wrap value");
    expect(zrep_quantize_angle(2.0f * pi, 16, &q), "angle full turn");
    expect(q == 0u, "angle full turn zero");
    expect(zrep_quantize_angle(5.0f * pi, 16, &q), "angle multi turn");
    expect(q == 32768u, "angle multi turn value");
    expect(zrep_dequantize_angle(q, 16, &angle), "angle dequant");
    expect(close_enough(angle, pi, 0.0001f), "angle roundtrip");
    expect(zrep_quantize_angle(1.0e20f, 16, &q), "angle huge finite");
    expect(q != 0u, "angle huge retained");
    expect(!zrep_quantize_angle(NAN, 16, &q), "angle nan");
    expect(!zrep_dequantize_angle(65536u, 16, &angle), "angle wire bound");
}

static void test_bitbuf(void)
{
    uint8_t bytes[5];
    struct zrep_bitbuf out;
    struct zrep_bitbuf in;
    uint32_t value = 0;
    size_t saved;
    expect(zrep_bitbuf_init_write(&out, bytes, sizeof bytes), "bit write init");
    expect(zrep_bitbuf_put(&out, 5u, 3), "bit put 3");
    expect(zrep_bitbuf_put(&out, 3u, 2), "bit put 2");
    expect(zrep_bitbuf_put(&out, 31u, 5), "bit put crossing");
    expect(bytes[0] == 253u, "bit canonical first byte");
    expect(bytes[1] == 3u, "bit canonical second byte");
    expect(zrep_bitbuf_put(&out, 0xa5u, 8), "bit put byte");
    expect(zrep_bitbuf_bytes(&out) == 3u, "bit bytes ceil");
    saved = out.bit_position;
    expect(!zrep_bitbuf_put(&out, UINT32_MAX, 32), "bit full refusal");
    expect(out.bit_position == saved, "bit full untouched");
    expect(!zrep_bitbuf_put(&out, 0u, 0), "bit zero width refusal");
    expect(zrep_bitbuf_init_read(&in, bytes, 3), "bit read init");
    expect(zrep_bitbuf_get(&in, 3, &value) && value == 5u, "bit get 3");
    expect(zrep_bitbuf_get(&in, 2, &value) && value == 3u, "bit get 2");
    expect(zrep_bitbuf_get(&in, 5, &value) && value == 31u, "bit get crossing");
    expect(zrep_bitbuf_get(&in, 8, &value) && value == 0xa5u, "bit get byte");
    expect(zrep_bitbuf_remaining(&in) == 6u, "bit remaining");
    value = 77;
    saved = in.bit_position;
    expect(!zrep_bitbuf_get(&in, 7, &value), "bit overread refusal");
    expect(value == 77u && in.bit_position == saved, "bit overread untouched");
}

static void test_quaternion_identity(void)
{
    struct zrep_quat identity = {0.0f, 0.0f, 0.0f, 1.0f};
    struct zrep_quat decoded;
    struct zrep_bitbuf stream;
    uint8_t bytes[8];
    uint32_t largest = 9;
    uint32_t components[3] = {0, 0, 0};
    expect(zrep_quantize_quaternion(&identity, 10, &largest, components),
           "quat identity quant");
    expect(largest == 3u, "quat identity largest");
    expect(zrep_dequantize_quaternion(largest, components, 10, &decoded),
           "quat identity dequant");
    expect(close_enough(fabsf(quat_dot(identity, decoded)), 1.0f, 0.0001f),
           "quat identity dot");
    expect(zrep_bitbuf_init_write(&stream, bytes, sizeof bytes), "quat write init");
    expect(zrep_encode_quaternion(&stream, &identity, 10), "quat wire encode");
    expect(zrep_bitbuf_bytes(&stream) == 4u, "quat compact size");
    expect(zrep_bitbuf_init_read(&stream, bytes, 4), "quat read init");
    expect(zrep_decode_quaternion(&stream, 10, &decoded), "quat wire decode");
    expect(close_enough(fabsf(quat_dot(identity, decoded)), 1.0f, 0.0001f),
           "quat wire dot");
}

static uint64_t next_random(uint64_t *state)
{
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static float random_float(uint64_t *state)
{
    return (float)(next_random(state) % 20001u) * 0.0001f - 1.0f;
}

static void test_quaternion_random(void)
{
    uint64_t random = 0x123456789abcdef0ull;
    float worst = 1.0f;
    int i;
    for (i = 0; i < 500; i++) {
        struct zrep_quat input;
        struct zrep_quat output;
        uint32_t largest;
        uint32_t components[3];
        float dot;
        float norm;
        input.x = random_float(&random);
        input.y = random_float(&random);
        input.z = random_float(&random);
        input.w = random_float(&random);
        norm = sqrtf(quat_dot(input, input));
        expect(zrep_quantize_quaternion(&input, 12, &largest, components),
               "quat random quant");
        expect(zrep_dequantize_quaternion(largest, components, 12, &output),
               "quat random dequant");
        dot = fabsf(quat_dot(input, output)) / norm;
        /* NaN compares false against worst, so a non-finite dot must fail here. */
        expect(isfinite(dot), "quat random finite dot");
        if (isfinite(dot) && dot < worst)
            worst = dot;
    }
    expect(worst > 0.998f, "quat random worst alignment");
}

static void test_quaternion_refusals(void)
{
    struct zrep_quat zero;
    struct zrep_quat out;
    struct zrep_quat negative = {-0.5f, -0.5f, -0.5f, -0.5f};
    uint32_t largest = 0;
    uint32_t components[3] = {0, 0, 0};
    memset(&zero, 0, sizeof zero);
    expect(!zrep_quantize_quaternion(&zero, 12, &largest, components),
           "quat zero refusal");
    zero.x = NAN;
    zero.w = 1.0f;
    expect(!zrep_quantize_quaternion(&zero, 12, &largest, components),
           "quat nan refusal");
    expect(!zrep_quantize_quaternion(&negative, 0, &largest, components),
           "quat bits refusal");
    expect(!zrep_dequantize_quaternion(4u, components, 12, &out),
           "quat index refusal");
    expect(zrep_quantize_quaternion(&negative, 12, &largest, components),
           "quat negative quant");
    expect(zrep_dequantize_quaternion(largest, components, 12, &out),
           "quat negative dequant");
    expect(fabsf(quat_dot(negative, out)) > 0.998f, "quat canonical sign");
}

static void expect_state_close(struct zrep_entity_state got,
                               struct zrep_entity_state want)
{
    expect(close_enough(got.transform.position.x, want.transform.position.x, 0.04f),
           "state position x");
    expect(close_enough(got.transform.position.y, want.transform.position.y, 0.04f),
           "state position y");
    expect(close_enough(got.transform.position.z, want.transform.position.z, 0.04f),
           "state position z");
    expect(fabsf(quat_dot(got.transform.rotation, want.transform.rotation)) > 0.999f,
           "state rotation");
    expect(close_enough(got.transform.scale.x, want.transform.scale.x, 0.002f),
           "state scale");
    expect(close_enough(got.velocity.y, want.velocity.y, 0.06f), "state velocity");
    expect(got.flags == want.flags, "state flags");
    expect(got.animation == want.animation, "state animation");
    expect(got.health == want.health, "state health");
}

static void test_state_roundtrip(void)
{
    struct zrep_codec codec = test_codec();
    struct zrep_entity_state input = test_entity(42);
    struct zrep_entity_state output;
    uint8_t bytes[ZREP_MAX_STATE_BYTES + 4];
    size_t written = 0;
    size_t consumed = 0;
    memset(&output, 0, sizeof output);
    expect(zrep_encode_state(&input, &codec, bytes, sizeof bytes, &written),
           "state encode");
    expect(written <= ZREP_MAX_STATE_BYTES, "state size bound");
    expect(zrep_decode_state(bytes, written, &codec, &output, &consumed),
           "state decode");
    expect(consumed == written, "state consumed");
    expect(output.id == input.id, "state id");
    expect_state_close(output, input);
    memset(&output, 0, sizeof output);
    expect(zrep_decode_state(bytes, sizeof bytes, &codec, &output, &consumed),
           "state trailing allowed");
    expect(consumed == written, "state trailing consumed");
}

static void test_state_malformed(void)
{
    struct zrep_codec codec = test_codec();
    struct zrep_entity_state input = test_entity(42);
    struct zrep_entity_state output;
    struct zrep_entity_state saved;
    uint8_t bytes[ZREP_MAX_STATE_BYTES];
    size_t written = 0;
    size_t consumed;
    size_t i;
    expect(zrep_encode_state(&input, &codec, bytes, sizeof bytes, &written),
           "state malformed encode");
    for (i = 0; i < written; i++) {
        memset(&output, 0x5a, sizeof output);
        saved = output;
        consumed = 999;
        expect(!zrep_decode_state(bytes, i, &codec, &output, &consumed),
               "state truncation refusal");
        expect(memcmp(&output, &saved, sizeof output) == 0,
               "state truncation transactional");
        expect(consumed == 999u, "state truncation count untouched");
    }
    bytes[written - 1] |= 0x80u;
    memset(&output, 0, sizeof output);
    expect(!zrep_decode_state(bytes, written, &codec, &output, &consumed),
           "state padding refusal");
    expect(zrep_encode_state(&input, &codec, bytes, sizeof bytes, &written),
           "state reserved reencode");
    bytes[4] = 0x80u;
    expect(!zrep_decode_state(bytes, written, &codec, &output, &consumed),
           "state mask refusal");
}

static void expect_ring_snapshot(struct zrep_ring *ring, uint64_t tick,
                                 uint32_t id)
{
    struct zrep_entity_state got;
    const struct zrep_entity_state *states;
    size_t count = 0;
    expect(zrep_ring_snapshot(ring, tick, &states, &count), "ring snapshot");
    expect(count == 2u, "ring snapshot count");
    expect(zrep_ring_get(ring, tick, id, &got), "ring get");
    expect(got.id == id, "ring get id");
}

static void test_ring_and_delta(void)
{
    struct zrep_snapshot frames[3];
    struct zrep_entity_state storage[6];
    struct zrep_entity_state pair[2];
    struct zrep_entity_state next[2];
    struct zrep_entity_state decoded;
    struct zrep_delta_header header;
    struct zrep_ring ring;
    struct zrep_codec codec = test_codec();
    uint8_t bytes[ZREP_MAX_DELTA_BYTES];
    size_t written = 0;
    size_t consumed = 0;
    uint32_t dirty = 0;
    pair[0] = test_entity(20);
    pair[1] = test_entity(10);
    next[0] = pair[0];
    next[1] = pair[1];
    next[1].transform.position.x += 5.0f;
    next[1].health = 75;
    expect(zrep_ring_init(&ring, frames, 3, storage, 2), "ring init");
    expect(zrep_ring_push(&ring, 10, pair, 2), "ring push baseline");
    expect(zrep_ring_push(&ring, 11, next, 2), "ring push current");
    expect_ring_snapshot(&ring, 10, 10);
    expect(zrep_encode_delta(&ring, 11, 10, 10, &codec, bytes, sizeof bytes,
                             &written, &dirty), "delta encode");
    expect(dirty == (ZREP_FIELD_POSITION | ZREP_FIELD_HEALTH), "delta dirty fields");
    expect(written < ZREP_MAX_STATE_BYTES, "delta smaller than full state");
    expect(zrep_ring_get(&ring, 10, 10, &decoded), "delta baseline get");
    expect(zrep_decode_delta(bytes, written, &codec, &decoded, &header, &consumed),
           "delta decode");
    expect(header.tick == 11u && header.baseline_tick == 10u, "delta header ticks");
    expect(header.dirty_mask == dirty && consumed == written, "delta header mask");
    expect(decoded.health == 75u, "delta health applied");
    expect(close_enough(decoded.transform.position.x, next[1].transform.position.x,
                        0.04f), "delta position applied");
    expect(zrep_encode_delta(&ring, 11, 10, 20, &codec, bytes, sizeof bytes,
                             &written, &dirty), "delta unchanged encode");
    expect(dirty == 0u && written == 24u, "delta unchanged minimal");
}

static void test_delta_full_fallback(void)
{
    struct zrep_snapshot frames[2];
    struct zrep_entity_state storage[4];
    struct zrep_entity_state states[2];
    struct zrep_entity_state decoded;
    struct zrep_delta_header header;
    struct zrep_ring ring;
    struct zrep_codec codec = test_codec();
    uint8_t bytes[ZREP_MAX_DELTA_BYTES];
    size_t written = 0;
    uint32_t dirty = 0;
    states[0] = test_entity(10);
    states[1] = test_entity(30);
    expect(zrep_ring_init(&ring, frames, 2, storage, 2), "fallback ring init");
    expect(zrep_ring_push(&ring, 20, states, 2), "fallback push 20");
    states[0].flags ^= 1u;
    expect(zrep_ring_push(&ring, 21, states, 2), "fallback push 21");
    expect(zrep_ring_push(&ring, 22, states, 2), "fallback wrap");
    expect(!zrep_ring_snapshot(&ring, 20,
                               &(const struct zrep_entity_state *){0},
                               &(size_t){0}), "ring expired snapshot");
    expect(zrep_encode_delta(&ring, 22, 20, 10, &codec, bytes, sizeof bytes,
                             &written, &dirty), "delta evicted baseline");
    expect(dirty == ZREP_FIELD_ALL, "delta evicted full mask");
    memset(&decoded, 0, sizeof decoded);
    decoded.id = 10;
    expect(zrep_decode_delta(bytes, written, &codec, &decoded, &header, NULL),
           "delta full decode");
    expect_state_close(decoded, states[0]);
    expect(zrep_encode_delta(&ring, 22, UINT64_MAX, 30, &codec, bytes,
                             sizeof bytes, &written, &dirty), "delta no baseline");
    expect(dirty == ZREP_FIELD_ALL, "delta no baseline full mask");
    expect(!zrep_encode_delta(&ring, 22, 23, 30, &codec, bytes, sizeof bytes,
                              &written, &dirty), "delta future ack refusal");
    expect(!zrep_encode_delta(&ring, 99, 20, 30, &codec, bytes, sizeof bytes,
                              &written, &dirty), "delta missing current refusal");
}

static void test_delta_malformed(void)
{
    struct zrep_snapshot frames[2];
    struct zrep_entity_state storage[2];
    struct zrep_entity_state base = test_entity(10);
    struct zrep_entity_state current = base;
    struct zrep_entity_state decoded;
    struct zrep_entity_state saved;
    struct zrep_delta_header header;
    struct zrep_delta_header saved_header;
    struct zrep_ring ring;
    struct zrep_codec codec = test_codec();
    uint8_t bytes[ZREP_MAX_DELTA_BYTES];
    size_t written = 0;
    size_t consumed;
    size_t i;
    current.velocity.x = 8.0f;
    expect(zrep_ring_init(&ring, frames, 2, storage, 1), "malformed ring init");
    expect(zrep_ring_push(&ring, 1, &base, 1), "malformed push base");
    expect(zrep_ring_push(&ring, 2, &current, 1), "malformed push current");
    expect(zrep_encode_delta(&ring, 2, 1, 10, &codec, bytes, sizeof bytes,
                             &written, NULL), "malformed delta encode");
    for (i = 0; i < written; i++) {
        decoded = base;
        saved = decoded;
        consumed = 777;
        expect(!zrep_decode_delta(bytes, i, &codec, &decoded, &header, &consumed),
               "delta truncation refusal");
        expect(memcmp(&decoded, &saved, sizeof decoded) == 0,
               "delta truncation transactional");
        expect(consumed == 777u, "delta truncation count untouched");
    }
    decoded = base;
    decoded.id = 11;
    saved = decoded;
    memset(&header, 0x33, sizeof header);
    saved_header = header;
    expect(!zrep_decode_delta(bytes, written, &codec, &decoded, &header, NULL),
           "delta id refusal");
    expect(memcmp(&decoded, &saved, sizeof decoded) == 0,
           "delta id transactional");
    expect(memcmp(&header, &saved_header, sizeof header) == 0,
           "delta header transactional");
    bytes[8] = 3;
    decoded = base;
    expect(!zrep_decode_delta(bytes, written, &codec, &decoded, NULL, NULL),
           "delta future baseline refusal");
    bytes[8] = 1;
    /* Baseline sits in bytes [8, 16). All-ones is UINT64_MAX with the partial
     * mask from the encode above still intact, so the target must not change. */
    memset(bytes + 8, 0xff, 8);
    decoded = base;
    saved = decoded;
    consumed = 777;
    memset(&header, 0x5a, sizeof header);
    saved_header = header;
    expect(!zrep_decode_delta(bytes, written, &codec, &decoded, &header, &consumed),
           "delta no-baseline partial mask refusal");
    expect(memcmp(&decoded, &saved, sizeof decoded) == 0,
           "delta no-baseline partial transactional");
    expect(memcmp(&header, &saved_header, sizeof header) == 0,
           "delta no-baseline header untouched");
    expect(consumed == 777u, "delta no-baseline count untouched");
    memset(bytes + 8, 0, 8);
    bytes[8] = 1;
    bytes[written - 1] |= 0x80u;
    expect(!zrep_decode_delta(bytes, written, &codec, &decoded, NULL, NULL),
           "delta padding refusal");
}

static void test_ring_snapshot_repush_overlap(void)
{
    struct zrep_snapshot frames[2];
    struct zrep_entity_state storage[4];
    struct zrep_entity_state first[2];
    struct zrep_entity_state saved[2];
    struct zrep_entity_state got;
    const struct zrep_entity_state *snap = NULL;
    struct zrep_ring ring;
    size_t count = 0;
    first[0] = test_entity(7);
    first[1] = test_entity(9);
    expect(zrep_ring_init(&ring, frames, 2, storage, 2), "overlap ring init");
    expect(zrep_ring_push(&ring, 1, first, 2), "overlap push first");
    expect(zrep_ring_push(&ring, 2, first, 2), "overlap fill");
    expect(zrep_ring_snapshot(&ring, 1, &snap, &count), "overlap snapshot");
    expect(count == 2u && snap == storage, "overlap own slot");
    saved[0] = snap[0];
    saved[1] = snap[1];
    expect(zrep_ring_push(&ring, 3, snap, 2), "overlap repush across wrap");
    expect(memcmp(storage, saved, sizeof saved) == 0, "overlap slot identical");
    expect(zrep_ring_get(&ring, 3, 7, &got), "overlap get repushed");
    expect(memcmp(&got, &saved[0], sizeof got) == 0, "overlap entity identical");
    expect(!zrep_ring_snapshot(&ring, 1, &snap, &count), "overlap oldest evicted");
}

static void test_ring_refusals(void)
{
    struct zrep_snapshot frames[2];
    struct zrep_entity_state storage[4];
    struct zrep_entity_state pair[2];
    struct zrep_ring ring;
    struct zrep_ring saved;
    pair[0] = test_entity(1);
    pair[1] = test_entity(1);
    expect(!zrep_ring_init(NULL, frames, 2, storage, 2), "ring null init");
    expect(!zrep_ring_init(&ring, frames, 0, storage, 2), "ring zero frames");
    expect(zrep_ring_init(&ring, frames, 2, storage, 2), "ring valid init");
    expect(!zrep_ring_push(&ring, 2, pair, 3), "ring excess entities");
    expect(!zrep_ring_push(&ring, 2, pair, 2), "ring duplicate entities");
    pair[1].id = 2;
    expect(zrep_ring_push(&ring, 2, pair, 2), "ring first push");
    saved = ring;
    expect(!zrep_ring_push(&ring, 2, pair, 2), "ring repeated tick");
    expect(!zrep_ring_push(&ring, 1, pair, 2), "ring descending tick");
    expect(memcmp(&ring, &saved, sizeof ring) == 0, "ring refusal untouched");
    pair[0].transform.position.x = NAN;
    expect(!zrep_ring_push(&ring, 3, pair, 2), "ring nonfinite state");
    ring.count = 3;
    expect(!zrep_ring_get(&ring, 2, 1, &pair[0]), "ring corrupt count refusal");
}

static struct zrep_interest_item interest_item(uint32_t id, float x,
                                               float priority, size_t bytes)
{
    struct zrep_interest_item item;
    memset(&item, 0, sizeof item);
    item.state = test_entity(id);
    item.state.transform.position.x = x;
    item.state.transform.position.y = 0.0f;
    item.state.transform.position.z = 0.0f;
    item.priority = priority;
    item.encoded_bytes = bytes;
    return item;
}

static void test_interest_budget(void)
{
    struct zrep_interest_item items[6];
    struct zrep_interest_result results[6];
    struct zrep_interest_config config;
    size_t count = 99;
    size_t used = 99;
    items[0] = interest_item(1, 1.0f, 2.0f, 20);
    items[1] = interest_item(2, 3.0f, 5.0f, 10);
    items[2] = interest_item(3, 9.0f, 100.0f, 30);
    items[3] = interest_item(4, 2.0f, 1.0f, 5);
    items[4] = interest_item(5, 1.0f, 2.0f, 5);
    items[5] = interest_item(6, 100.0f, 1000.0f, 1);
    memset(&config, 0, sizeof config);
    config.radius = 10.0f;
    config.byte_budget = 25;
    expect(zrep_interest_filter(items, 6, &config, results, 6, &count, &used),
           "interest filter");
    expect(count == 2u, "interest budget count");
    expect(used == 25u, "interest exact bytes");
    expect(results[0].entity_id == 1u, "interest nearby first");
    expect(results[1].entity_id == 5u, "interest small update fits");
    config.byte_budget = 1000;
    expect(zrep_interest_filter(items, 6, &config, results, 6, &count, &used),
           "interest full budget");
    expect(count == 5u, "interest radius culls");
    expect(results[0].entity_id == 3u, "interest score priority");
    expect(results[1].entity_id == 1u && results[2].entity_id == 5u,
           "interest deterministic tie");
    config.byte_budget = 0;
    expect(zrep_interest_filter(items, 6, &config, results, 6, &count, &used),
           "interest zero budget");
    expect(count == 0u && used == 0u, "interest zero budget empty");
    items[0] = interest_item(1, 1.0f, 100.0f, 0);
    items[1] = interest_item(2, 1.0f, 1.0f, 4);
    count = 7;
    used = 9;
    expect(zrep_interest_filter(items, 2, &config, results, 2, &count, &used),
           "interest zero budget with zero-byte update");
    expect(count == 0u && used == 0u, "interest zero budget selects nothing");
    config.byte_budget = 100;
    expect(zrep_interest_filter(items, 2, &config, results, 2, &count, &used),
           "interest skip zero-byte update");
    expect(count == 1u && used == 4u && results[0].entity_id == 2u,
           "interest zero-byte update skipped");
}

static void test_interest_refusals(void)
{
    struct zrep_interest_item items[2];
    struct zrep_interest_result results[2];
    struct zrep_interest_config config;
    size_t count = 55;
    size_t used = 66;
    items[0] = interest_item(1, 1.0f, 1.0f, 10);
    items[1] = interest_item(2, 20.0f, 1.0f, 10);
    memset(&config, 0, sizeof config);
    config.radius = 10.0f;
    config.byte_budget = 100;
    expect(!zrep_interest_filter(items, 2, &config, results, 0, &count, &used),
           "interest capacity refusal");
    expect(count == 55u && used == 66u, "interest refusal untouched");
    expect(zrep_interest_filter(items, 2, &config, results, 1, &count, &used),
           "interest exact eligible capacity");
    expect(count == 1u && results[0].entity_id == 1u, "interest eligible capacity");
    items[0].priority = NAN;
    expect(!zrep_interest_filter(items, 2, &config, results, 2, &count, &used),
           "interest nan priority");
    items[0].priority = 1.0f;
    items[0].state.transform.position.x = INFINITY;
    expect(!zrep_interest_filter(items, 2, &config, results, 2, &count, &used),
           "interest infinite position");
    items[0] = interest_item(1, 1.0f, 1.0f, 10);
    config.radius = NAN;
    expect(!zrep_interest_filter(items, 2, &config, results, 2, &count, &used),
           "interest nan radius");
    config.radius = 0.0f;
    expect(zrep_interest_filter(items, 0, &config, NULL, 0, &count, &used),
           "interest empty input");
    expect(count == 0u && used == 0u, "interest empty counts");
}

static void test_benchmark(void)
{
    enum { ITEM_COUNT = 1000, ROUNDS = 40 };
    static struct zrep_interest_item items[ITEM_COUNT];
    static struct zrep_interest_result results[ITEM_COUNT];
    struct zrep_interest_config config;
    clock_t started;
    clock_t ended;
    size_t count = 0;
    size_t used = 0;
    int round;
    int i;
    for (i = 0; i < ITEM_COUNT; i++) {
        items[i] = interest_item((uint32_t)i, (float)((i * 37) % 100),
                                 (float)((i * 17) % 23), 20 + (size_t)(i % 30));
    }
    memset(&config, 0, sizeof config);
    config.radius = 60.0f;
    config.byte_budget = 4096;
    started = clock();
    for (round = 0; round < ROUNDS; round++) {
        expect(zrep_interest_filter(items, ITEM_COUNT, &config, results,
                                    ITEM_COUNT, &count, &used), "benchmark filter");
    }
    ended = clock();
    expect(ended != (clock_t)-1, "benchmark clock");
    expect(count > 0u && used <= config.byte_budget, "benchmark bounds");
    fprintf(stderr, "benchmark_ms %ld\n", (long)((ended - started) * 1000 / CLOCKS_PER_SEC));
}

static int record_tests(void)
{
    test_scalar_quantization();
    test_asymmetric_range();
    test_scalar_refusals();
    test_angles();
    test_bitbuf();
    test_quaternion_identity();
    test_quaternion_random();
    test_quaternion_refusals();
    test_state_roundtrip();
    test_state_malformed();
    test_ring_and_delta();
    test_delta_full_fallback();
    test_ring_snapshot_repush_overlap();
    test_delta_malformed();
    test_ring_refusals();
    test_interest_budget();
    test_interest_refusals();
    test_benchmark();
    if (g_fail) {
        fprintf(stderr, "zreplicate tests failed %d\n", g_fail);
        return 1;
    }
    printf("zreplicate tests ok\n");
    return 0;
}
