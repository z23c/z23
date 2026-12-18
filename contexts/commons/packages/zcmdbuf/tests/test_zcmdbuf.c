/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zcmdbuf/zcmdbuf.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define E(enc, op, ...) zcmdbuf_encoder_emit((enc), (op), \
    (const uint32_t[]){__VA_ARGS__}, \
    sizeof((const uint32_t[]){__VA_ARGS__}) / sizeof(uint32_t))

static uint64_t make_key(unsigned trans, unsigned pipeline, unsigned material,
                         uint32_t depth)
{
    zcmdbuf_key_fields f = {2u, (uint8_t)trans, (uint16_t)pipeline,
                            (uint16_t)material, depth};
    uint64_t key = 0;
    assert(zcmdbuf_key_encode(&f, &key));
    return key;
}

static void add(uint8_t *stream, size_t *length, zcmdbuf_opcode op,
                const uint32_t *args, size_t count)
{
    assert(zcmdbuf_packet_write(stream + *length, op, args, count));
    *length += ZCMDBUF_PACKET_SIZE;
}

static void test_key_codec(void)
{
    zcmdbuf_key_fields f;
    uint64_t key = 77;
    uint32_t depth = 0;
    assert(!zcmdbuf_key_encode(NULL, &key));
    assert(!zcmdbuf_key_decode(0, NULL));
    f = (zcmdbuf_key_fields){255u, 2u, 1u, 2u, 3u};
    assert(!zcmdbuf_key_encode(&f, &key) && key == 77);
    f.transparency_mode = 1u;
    f.depth = ZCMDBUF_DEPTH_MAX + 1u;
    assert(!zcmdbuf_key_encode(&f, &key) && key == 77);
    assert(zcmdbuf_depth_quantize(0.0, &depth) && depth == 0);
    assert(zcmdbuf_depth_quantize(0.5, &depth) && depth == 4194304u);
    assert(zcmdbuf_depth_quantize(1.0, &depth) && depth == ZCMDBUF_DEPTH_MAX);
    assert(!zcmdbuf_depth_quantize(NAN, &depth));
    assert(!zcmdbuf_depth_quantize(-0.1, &depth));
    assert(!zcmdbuf_depth_quantize(1.1, &depth));
    assert(!zcmdbuf_depth_quantize(0.5, NULL));
}

static void test_opaque_sort(void)
{
    zcmdbuf_draw draws[9], scratch[9];
    zcmdbuf_key_fields f;
    unsigned i;
    for (i = 0; i < 9; ++i) {
        draws[8 - i].key = make_key(0, i % 2, i % 3, (i + 1) * 100);
        draws[8 - i].draw_id = i;
    }
    assert(zcmdbuf_sort_draws(draws, 9, scratch));
    for (i = 0; i < 9; ++i) {
        assert(zcmdbuf_key_decode(draws[i].key, &f));
        assert(f.transparency_mode == 0);
        if (i != 0) assert(draws[i - 1].key < draws[i].key);
        if (i != 0) {
            zcmdbuf_key_fields previous;
            assert(zcmdbuf_key_decode(draws[i - 1].key, &previous));
            assert(previous.pipeline_id < f.pipeline_id ||
                   (previous.pipeline_id == f.pipeline_id &&
                    previous.material_id <= f.material_id));
            if (previous.pipeline_id == f.pipeline_id &&
                previous.material_id == f.material_id)
                assert(previous.depth < f.depth);
        }
    }
}

static void test_translucent_sort(void)
{
    zcmdbuf_draw draws[8], scratch[8];
    zcmdbuf_key_fields f;
    unsigned i;
    for (i = 0; i < 8; ++i) {
        unsigned slot = (i * 3) % 8;
        draws[slot].key = make_key(1, i % 3, i % 2, (i + 1) * 1000);
        draws[slot].draw_id = i;
    }
    assert(zcmdbuf_sort_draws(draws, 8, scratch));
    for (i = 0; i < 8; ++i) {
        assert(zcmdbuf_key_decode(draws[i].key, &f));
        assert(f.transparency_mode == 1);
        if (i != 0) {
            zcmdbuf_key_fields previous;
            assert(zcmdbuf_key_decode(draws[i - 1].key, &previous));
            assert(previous.depth > f.depth);
            assert(draws[i - 1].key < draws[i].key);
        }
    }
}

static void test_stable_sort(void)
{
    zcmdbuf_draw stable[4], scratch[4];
    unsigned i;
    for (i = 0; i < 4; ++i) {
        stable[i].key = make_key(0, 3, 4, 5);
        stable[i].draw_id = 4 - i;
    }
    assert(zcmdbuf_sort_draws(stable, 4, scratch));
    for (i = 0; i < 4; ++i) assert(stable[i].draw_id == 4 - i);
}

static void build_encoding(zcmdbuf_encoder *enc)
{
    unsigned pass, i;
    for (pass = 0; pass < 2; ++pass) {
        assert(E(enc, ZCMDBUF_OP_BEGIN_PASS, pass) == ZCMDBUF_OK);
        assert(!enc->state.pipeline_bound && enc->state.desc_bound_mask == 0);
        assert(!enc->state.scissor_bound && !enc->state.vb.bound);
        assert(E(enc, ZCMDBUF_OP_BIND_VB, 4096, 0, 16) == ZCMDBUF_OK);
        assert(E(enc, ZCMDBUF_OP_BIND_IB, 4096, 0, 4) == ZCMDBUF_OK);
        for (i = 0; i < 32; ++i) {
            unsigned sequence = pass * 32 + i;
            assert(E(enc, ZCMDBUF_OP_BIND_PIPELINE, (i / 4) % 3) == ZCMDBUF_OK);
            assert(E(enc, ZCMDBUF_OP_BIND_DESC_SET, 0, i / 16) == ZCMDBUF_OK);
            assert(E(enc, ZCMDBUF_OP_SET_SCISSOR, 0, 0, 640, 480) == ZCMDBUF_OK);
            assert(E(enc, ZCMDBUF_OP_DRAW_INDEXED, 3, sequence * 3, 1) == ZCMDBUF_OK);
        }
        assert(zcmdbuf_encoder_emit(enc, ZCMDBUF_OP_END_PASS, NULL, 0) == ZCMDBUF_OK);
        assert(!enc->state.pipeline_bound && enc->state.desc_bound_mask == 0);
        assert(!enc->state.scissor_bound && !enc->state.ib.bound);
    }
}

static void check_encoding_stream(const uint8_t *bytes, size_t length)
{
    size_t offset, seen = 0, pipelines = 0, descriptors = 0, scissors = 0;
    for (offset = 0; offset < length; offset += ZCMDBUF_PACKET_SIZE) {
        zcmdbuf_packet packet;
        assert(zcmdbuf_packet_read(bytes + offset, &packet));
        if (packet.opcode == ZCMDBUF_OP_DRAW_INDEXED) {
            assert(packet.args[0] == 3 && packet.args[1] == seen * 3);
            assert(packet.args[2] == 1);
            ++seen;
        }
        if (packet.opcode == ZCMDBUF_OP_BIND_PIPELINE) ++pipelines;
        if (packet.opcode == ZCMDBUF_OP_BIND_DESC_SET) ++descriptors;
        if (packet.opcode == ZCMDBUF_OP_SET_SCISSOR) ++scissors;
    }
    assert(seen == 64 && pipelines == 16 && descriptors == 4 && scissors == 2);
}

static void test_encoding(void)
{
    uint8_t bytes[9000];
    zcmdbuf_encoder enc;
    zcmdbuf_stats stats;
    zcmdbuf_validation report;
    uint64_t digest1, digest2;
    assert(zcmdbuf_encoder_init(&enc, bytes, sizeof(bytes)) == ZCMDBUF_OK);
    build_encoding(&enc);
    assert(zcmdbuf_encoder_finish(&enc) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_stats(&enc, &stats));
    assert(stats.requested == 264 && stats.emitted == 94);
    assert(stats.pipeline_elided == 48 && stats.descriptor_elided == 60);
    assert(stats.scissor_elided == 62 && stats.saved_bytes == 170 * 32);
    assert(enc.length == stats.emitted * ZCMDBUF_PACKET_SIZE);
    assert(zcmdbuf_validate(bytes, enc.length, &report) == ZCMDBUF_OK);
    assert(report.packet_index == 94 && report.byte_offset == enc.length);
    check_encoding_stream(bytes, enc.length);
    assert(zcmdbuf_digest(bytes, enc.length, &digest1));
    assert(zcmdbuf_digest(bytes, enc.length, &digest2));
    assert(digest1 == digest2 && digest1 != 0);
    assert(E(&enc, ZCMDBUF_OP_DISPATCH, 1, 1, 1) == ZCMDBUF_ERROR_PIPELINE_UNBOUND);
}

static void test_validator(void)
{
    uint8_t stream[ZCMDBUF_PACKET_SIZE * 8] = {0};
    size_t length = 0;
    zcmdbuf_validation report;
    const uint32_t begin[] = {1};
    const uint32_t pipeline[] = {7};
    const uint32_t dispatch[] = {1, 1, 1};
    const uint32_t draw[] = {3, 0, 1};
    const uint32_t ib[] = {1024, 0, 4};
    add(stream, &length, ZCMDBUF_OP_DRAW_INDEXED, draw, 3);
    assert(zcmdbuf_validate(stream, length, &report) == ZCMDBUF_ERROR_DRAW_OUTSIDE);
    assert(report.packet_index == 0 && report.byte_offset == 0);
    length = 0;
    add(stream, &length, ZCMDBUF_OP_BEGIN_PASS, begin, 1);
    add(stream, &length, ZCMDBUF_OP_DISPATCH, dispatch, 3);
    assert(zcmdbuf_validate(stream, length, &report) == ZCMDBUF_ERROR_DISPATCH_INSIDE);
    assert(report.packet_index == 1);
    length = 0;
    add(stream, &length, ZCMDBUF_OP_BEGIN_PASS, begin, 1);
    add(stream, &length, ZCMDBUF_OP_DRAW_INDEXED, draw, 3);
    assert(zcmdbuf_validate(stream, length, &report) == ZCMDBUF_ERROR_PIPELINE_UNBOUND);
    length = ZCMDBUF_PACKET_SIZE;
    assert(zcmdbuf_validate(stream, length, &report) == ZCMDBUF_ERROR_PASS_UNCLOSED);
    assert(report.packet_index == 1 && report.byte_offset == length);
    assert(zcmdbuf_validate(stream, length - 1, &report) == ZCMDBUF_ERROR_TRUNCATED);
    assert(report.packet_index == 0 && report.byte_offset == 0);
    length = 0;
    add(stream, &length, ZCMDBUF_OP_BEGIN_PASS, begin, 1);
    add(stream, &length, ZCMDBUF_OP_BIND_PIPELINE, pipeline, 1);
    add(stream, &length, ZCMDBUF_OP_BIND_IB, ib, 3);
    add(stream, &length, ZCMDBUF_OP_DRAW_INDEXED, draw, 3);
    add(stream, &length, ZCMDBUF_OP_END_PASS, NULL, 0);
    assert(zcmdbuf_validate(stream, length, NULL) == ZCMDBUF_OK);
    assert(zcmdbuf_validate(stream, length - 1, &report) == ZCMDBUF_ERROR_TRUNCATED);
    assert(report.packet_index == 4 && report.byte_offset == 128);
    stream[1] = 1;
    assert(zcmdbuf_validate(stream, length, NULL) == ZCMDBUF_ERROR_ARGUMENT);
    stream[1] = 0;
    stream[0] = 99;
    assert(zcmdbuf_validate(stream, length, NULL) == ZCMDBUF_ERROR_OPCODE);
    stream[0] = ZCMDBUF_OP_BEGIN_PASS;
    length = 0;
    add(stream, &length, ZCMDBUF_OP_BEGIN_PASS, begin, 1);
    {
        const uint32_t bad_vb[] = {64, 65, 1};
        add(stream, &length, ZCMDBUF_OP_BIND_VB, bad_vb, 3);
    }
    assert(zcmdbuf_validate(stream, length, NULL) == ZCMDBUF_ERROR_BUFFER_BOUNDS);
    length = 0;
    add(stream, &length, ZCMDBUF_OP_BEGIN_PASS, begin, 1);
    add(stream, &length, ZCMDBUF_OP_BIND_PIPELINE, pipeline, 1);
    {
        const uint32_t large_ib[] = {UINT32_MAX, 0, 4};
        const uint32_t overflow_draw[] = {2, UINT32_MAX, 1};
        add(stream, &length, ZCMDBUF_OP_BIND_IB, large_ib, 3);
        add(stream, &length, ZCMDBUF_OP_DRAW_INDEXED, overflow_draw, 3);
    }
    assert(zcmdbuf_validate(stream, length, NULL) == ZCMDBUF_ERROR_OVERFLOW);
}

static void test_compute_and_indirect(void)
{
    uint8_t bytes[ZCMDBUF_PACKET_SIZE * 8];
    zcmdbuf_encoder enc;
    zcmdbuf_packet packet;
    assert(zcmdbuf_encoder_init(&enc, bytes, sizeof(bytes)) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BARRIER, 1, 2, 3) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BIND_PIPELINE, 5) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_DISPATCH, 4, 2, 1) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BEGIN_PASS, 2) == ZCMDBUF_OK);
    assert(!enc.state.pipeline_bound);
    assert(E(&enc, ZCMDBUF_OP_BIND_PIPELINE, 6) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_DRAW_INDIRECT, 256, 32, 4, 32) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_END_PASS, NULL, 0) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BARRIER, 3, 2, 1) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_finish(&enc) == ZCMDBUF_OK);
    assert(enc.stats.emitted == 8 && enc.length == sizeof(bytes));
    assert(zcmdbuf_validate(bytes, enc.length, NULL) == ZCMDBUF_OK);
    assert(zcmdbuf_packet_read(bytes + 2 * ZCMDBUF_PACKET_SIZE, &packet));
    assert(packet.opcode == ZCMDBUF_OP_DISPATCH && packet.args[0] == 4);
    assert(zcmdbuf_packet_read(bytes + 5 * ZCMDBUF_PACKET_SIZE, &packet));
    assert(packet.opcode == ZCMDBUF_OP_DRAW_INDIRECT);
    assert(packet.args[1] == 32 && packet.args[2] == 4 && packet.args[3] == 32);
}

static void check_indirect_packet(zcmdbuf_opcode op, unsigned setup,
                                  const uint32_t args[4], zcmdbuf_result expected)
{
    uint8_t bytes[ZCMDBUF_PACKET_SIZE * 5];
    zcmdbuf_encoder enc;
    assert(zcmdbuf_encoder_init(&enc, bytes, sizeof(bytes)) == ZCMDBUF_OK);
    if (setup >= 1) assert(E(&enc, ZCMDBUF_OP_BEGIN_PASS, 1) == ZCMDBUF_OK);
    if (setup >= 2) assert(E(&enc, ZCMDBUF_OP_BIND_PIPELINE, 7) == ZCMDBUF_OK);
    if (setup >= 3) assert(E(&enc, ZCMDBUF_OP_BIND_IB, 1024, 0, 4) == ZCMDBUF_OK);
    size_t length = enc.length;
    assert(zcmdbuf_encoder_emit(&enc, op, args, 4) == expected);
    if (expected == ZCMDBUF_OK) {
        assert(enc.length == length + ZCMDBUF_PACKET_SIZE);
        assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_END_PASS, NULL, 0) == ZCMDBUF_OK);
        assert(zcmdbuf_validate(bytes, enc.length, NULL) == ZCMDBUF_OK);
    } else {
        assert(enc.length == length);
        add(bytes, &length, op, args, 4);
        assert(zcmdbuf_validate(bytes, length, NULL) == expected);
    }
}

static void test_indirect_records(void)
{
    static const struct {
        zcmdbuf_opcode op;
        unsigned setup;
        uint32_t args[4];
        zcmdbuf_result expected;
    } cases[] = {
        {ZCMDBUF_OP_DRAW_INDIRECT, 2, {16, 0, 1, 16}, ZCMDBUF_OK},
        {ZCMDBUF_OP_DRAW_INDIRECT, 2, {15, 0, 1, 16}, ZCMDBUF_ERROR_BUFFER_BOUNDS},
        {ZCMDBUF_OP_DRAW_INDIRECT, 2, {31, 0, 2, 16}, ZCMDBUF_ERROR_BUFFER_BOUNDS},
        {ZCMDBUF_OP_DRAW_INDIRECT, 2, {32, 0, 2, 16}, ZCMDBUF_OK},
        {ZCMDBUF_OP_DRAW_INDIRECT, 2, {64, 60, 2, 16}, ZCMDBUF_ERROR_BUFFER_BOUNDS},
        {ZCMDBUF_OP_DRAW_INDIRECT, 2, {20, 0, 1, 0}, ZCMDBUF_ERROR_ARGUMENT},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 0, {20, 0, 1, 20}, ZCMDBUF_ERROR_DRAW_OUTSIDE},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 1, {20, 0, 1, 20}, ZCMDBUF_ERROR_PIPELINE_UNBOUND},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 2, {20, 0, 1, 20}, ZCMDBUF_ERROR_INDEX_UNBOUND},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {20, 0, 1, 20}, ZCMDBUF_OK},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {16, 0, 1, 20}, ZCMDBUF_ERROR_BUFFER_BOUNDS},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {20, 0, 1, 16}, ZCMDBUF_ERROR_ARGUMENT},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {43, 4, 2, 0}, ZCMDBUF_ERROR_BUFFER_BOUNDS},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {44, 4, 2, 0}, ZCMDBUF_OK},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {47, 4, 2, 24}, ZCMDBUF_ERROR_BUFFER_BOUNDS},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {48, 4, 2, 24}, ZCMDBUF_OK},
        {ZCMDBUF_OP_DRAW_INDEXED_INDIRECT, 3, {UINT32_MAX, 0, UINT32_MAX, 20}, ZCMDBUF_ERROR_OVERFLOW},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        check_indirect_packet(cases[i].op, cases[i].setup, cases[i].args, cases[i].expected);
}

static void test_guards(void)
{
    uint8_t full[80], before[80];
    zcmdbuf_encoder enc;
    zcmdbuf_stats stats;
    zcmdbuf_draw draws[2] = {{1, 0}, {0, 1}};
    uint64_t digest = 0;
    union {
        zcmdbuf_encoder enc;
        uint8_t bytes[sizeof(zcmdbuf_encoder)];
    } alias;
    assert(zcmdbuf_encoder_init(NULL, full, sizeof(full)) == ZCMDBUF_ERROR_NULL);
    assert(zcmdbuf_encoder_init(&enc, NULL, 1) == ZCMDBUF_ERROR_NULL);
    assert(zcmdbuf_encoder_init(&alias.enc, alias.bytes, sizeof(alias.bytes)) ==
           ZCMDBUF_ERROR_ALIAS);
    memset(full, 0xa5, sizeof(full));
    assert(zcmdbuf_encoder_init(&enc, full, sizeof(full)) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BEGIN_PASS, 0) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BIND_PIPELINE, 4) == ZCMDBUF_OK);
    memcpy(before, full, sizeof(full));
    assert(E(&enc, ZCMDBUF_OP_BIND_IB, 1024, 0, 4) == ZCMDBUF_ERROR_FULL);
    assert(enc.length == 64 && memcmp(before, full, sizeof(full)) == 0);
    assert(zcmdbuf_encoder_stats(&enc, &stats));
    assert(stats.requested == 2 && stats.emitted == 2 && stats.saved_bytes == 0);
    assert(E(&enc, ZCMDBUF_OP_BIND_PIPELINE, 4) == ZCMDBUF_ERROR_FULL);
    assert(zcmdbuf_encoder_finish(&enc) == ZCMDBUF_ERROR_FULL);
    assert(zcmdbuf_encoder_emit(NULL, ZCMDBUF_OP_END_PASS, NULL, 0) ==
           ZCMDBUF_ERROR_NULL);
    assert(zcmdbuf_encoder_init(&enc, NULL, 0) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BEGIN_PASS, 0) == ZCMDBUF_ERROR_FULL);
    assert(zcmdbuf_encoder_init(&enc, full, sizeof(full)) == ZCMDBUF_OK);
    assert(E(&enc, ZCMDBUF_OP_BEGIN_PASS, 0) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_finish(&enc) == ZCMDBUF_ERROR_PASS_UNCLOSED);
    assert(!zcmdbuf_encoder_stats(NULL, &stats));
    assert(!zcmdbuf_encoder_stats(&enc, NULL));
    assert(!zcmdbuf_sort_draws(NULL, 1, NULL));
    assert(zcmdbuf_sort_draws(NULL, 0, NULL));
    assert(!zcmdbuf_sort_draws(draws, 2, NULL));
    assert(!zcmdbuf_sort_draws(draws, 2, draws));
    assert(!zcmdbuf_sort_draws(draws, SIZE_MAX / sizeof(draws[0]) + 1, draws + 1));
    assert(zcmdbuf_digest(NULL, 0, &digest));
    assert(digest == UINT64_C(14695981039346656037));
    assert(zcmdbuf_digest("a", 1, &digest));
    assert(digest == UINT64_C(0xaf63dc4c8601ec8c));
    assert(!zcmdbuf_digest(NULL, 1, &digest));
    assert(!zcmdbuf_digest("a", 1, NULL));
    assert(zcmdbuf_validate(NULL, 0, NULL) == ZCMDBUF_OK);
    assert(zcmdbuf_validate(NULL, 1, NULL) == ZCMDBUF_ERROR_NULL);
    assert(!zcmdbuf_packet_write(NULL, ZCMDBUF_OP_END_PASS, NULL, 0));
    assert(!zcmdbuf_packet_read(NULL, NULL));
    assert(strcmp(zcmdbuf_status_string(ZCMDBUF_ERROR_FULL), "full") == 0);
    assert(strcmp(zcmdbuf_status_string((zcmdbuf_result)999), "unknown") == 0);
}

int main(void)
{
    test_key_codec();
    test_opaque_sort();
    test_translucent_sort();
    test_stable_sort();
    test_encoding();
    test_validator();
    test_compute_and_indirect();
    test_indirect_records();
    test_guards();
    puts("zcmdbuf: all tests passed");
    return 0;
}
