/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: pin canonical CompactSize, ULEB128, signed ZigZag and byte-frame
 * wire encodings, bounds, truncation, and unchanged outputs on refusal.
 * Expected vectors are independent constants; fixtures need no node or I/O. */
#include "test/test_core.h"
#include "util/varint_codec.h"

struct varint_vector {
    uint64_t value;
    size_t len;
    uint8_t bytes[10];
};

static int compact_vectors(void)
{
    int failures = 0;
    static const struct varint_vector vectors[] = {
        {0, 1, {0}}, {252, 1, {252}}, {253, 3, {253,253,0}},
        {254, 3, {253,254,0}}, {65535, 3, {253,255,255}},
        {65536, 5, {254,0,0,1,0}},
        {UINT32_MAX, 5, {254,255,255,255,255}},
        {UINT64_C(4294967296), 9, {255,0,0,0,0,1,0,0,0}},
        {UINT64_MAX, 9, {255,255,255,255,255,255,255,255,255}}
    };
    TEST("CompactSize: exact boundaries, bounded decode and every truncation") {
        for (size_t i = 0; i < sizeof(vectors)/sizeof(vectors[0]); ++i) {
            const struct varint_vector *v = &vectors[i];
            uint8_t out[12];
            size_t n = 99, used = 99;
            uint64_t value = 99;
            memset(out, 0xa5, sizeof(out));
            ASSERT_EQ(zcl_compact_size_encoded_len(v->value), v->len);
            ASSERT(zcl_compact_size_encode(v->value, out, v->len, &n));
            ASSERT_EQ(n, v->len);
            ASSERT_EQ(memcmp(out, v->bytes, n), 0);
            ASSERT_EQ(out[n], 0xa5);
            ASSERT(zcl_compact_size_decode(out, sizeof(out), &value, &used));
            ASSERT_EQ(value, v->value);
            ASSERT_EQ(used, v->len);
            ASSERT(zcl_compact_size_decode_bounded(out, n, v->value, &value, &used));
            for (size_t j = 0; j < n; ++j) {
                value = 42; used = 43;
                ASSERT(!zcl_compact_size_decode(out, j, &value, &used));
                ASSERT_EQ(value, 42); ASSERT_EQ(used, 43);
            }
            if (v->value != 0)
                ASSERT(!zcl_compact_size_decode_bounded(out, n, v->value - 1, &value, &used));
            n = 71;
            ASSERT(!zcl_compact_size_encode(v->value, out, v->len - 1, &n));
            ASSERT_EQ(n, 71);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int compact_invalid(void)
{
    int failures = 0;
    static const struct varint_vector invalid[] = {
        {0,3,{253,0,0}}, {0,3,{253,252,0}},
        {0,5,{254,255,255,0,0}}, {0,9,{255,255,255,255,255,0,0,0,0}}
    };
    TEST("CompactSize: nonminimal and missing required pointers refuse") {
        uint8_t out[10] = {0};
        uint64_t value = 42;
        size_t used = 43;
        for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) {
            ASSERT(!zcl_compact_size_decode(invalid[i].bytes, invalid[i].len, &value, &used));
            ASSERT_EQ(value, 42); ASSERT_EQ(used, 43);
        }
        ASSERT(!zcl_compact_size_encode(0, NULL, 1, &used));
        ASSERT(!zcl_compact_size_encode(0, out, 1, NULL));
        ASSERT(!zcl_compact_size_decode(NULL, 1, &value, &used));
        ASSERT(!zcl_compact_size_decode(out, 1, NULL, &used));
        ASSERT(!zcl_compact_size_decode(out, 1, &value, NULL));
        ASSERT(!zcl_compact_size_decode_bounded(out, 1, 0, NULL, &used));
        PASS();
    }
_test_next:;
    return failures;
}

static int uleb_vector_check(uint64_t value, const uint8_t *expected, size_t len)
{
    int failures = 0;
    TEST("ULEB128: vector, exact capacity, trailing byte and truncation") {
        uint8_t out[12];
        uint64_t decoded = 42;
        size_t n = 43, used = 44;
        memset(out, 0xa5, sizeof(out));
        ASSERT_EQ(zcl_uleb128_encoded_len(value), len);
        ASSERT(zcl_uleb128_encode(value, out, len, &n));
        ASSERT_EQ(n, len); ASSERT_EQ(memcmp(out, expected, len), 0);
        ASSERT_EQ(out[len], 0xa5);
        ASSERT(zcl_uleb128_decode(out, sizeof(out), &decoded, &used));
        ASSERT_EQ(decoded, value); ASSERT_EQ(used, len);
        for (size_t i = 0; i < len; ++i) {
            decoded = 42; used = 44;
            ASSERT(!zcl_uleb128_decode(out, i, &decoded, &used));
            ASSERT_EQ(decoded, 42); ASSERT_EQ(used, 44);
        }
        n = 43;
        ASSERT(!zcl_uleb128_encode(value, out, len - 1, &n));
        ASSERT_EQ(n, 43);
        PASS();
    }
_test_next:;
    return failures;
}

static int uleb_boundaries(void)
{
    int failures = 0;
    static const uint8_t zero[] = {0};
    static const uint8_t max[] = {255,255,255,255,255,255,255,255,255,1};
    static const uint8_t example[] = {0xe5,0x8e,0x26};
    failures += uleb_vector_check(0, zero, sizeof(zero));
    failures += uleb_vector_check(UINT64_MAX, max, sizeof(max));
    failures += uleb_vector_check(624485, example, sizeof(example));
    for (unsigned bits = 7; bits < 64; bits += 7) {
        uint8_t below[10], at[10] = {0};
        size_t len = bits / 7;
        memset(below, 255, len);
        below[len - 1] = 127;
        memset(at, 128, len); at[len] = 1;
        failures += uleb_vector_check((UINT64_C(1) << bits) - 1, below, len);
        failures += uleb_vector_check(UINT64_C(1) << bits, at, len + 1);
    }
    return failures;
}

static int uleb_invalid(void)
{
    int failures = 0;
    static const struct varint_vector bad[] = {
        {0,2,{128,0}}, {0,2,{129,0}}, {0,3,{128,128,0}},
        {0,10,{128,128,128,128,128,128,128,128,128,2}},
        {0,10,{255,255,255,255,255,255,255,255,255,2}},
        {0,10,{128,128,128,128,128,128,128,128,128,0}}
    };
    TEST("ULEB128: overlong, tenth-byte overflow, eleven bytes and NULL") {
        uint8_t eleven[11];
        uint64_t value = 42;
        size_t used = 43;
        memset(eleven, 128, sizeof(eleven)); eleven[10] = 1;
        for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
            ASSERT(!zcl_uleb128_decode(bad[i].bytes, bad[i].len, &value, &used));
            ASSERT_EQ(value, 42); ASSERT_EQ(used, 43);
        }
        ASSERT(!zcl_uleb128_decode(eleven, sizeof(eleven), &value, &used));
        ASSERT(!zcl_uleb128_decode(NULL, 1, &value, &used));
        ASSERT(!zcl_uleb128_decode(eleven, 1, NULL, &used));
        ASSERT(!zcl_uleb128_decode(eleven, 1, &value, NULL));
        ASSERT(!zcl_uleb128_encode(0, NULL, 1, &used));
        ASSERT(!zcl_uleb128_encode(0, eleven, 1, NULL));
        PASS();
    }
_test_next:;
    return failures;
}

static int signed_vectors(void)
{
    int failures = 0;
    static const struct { int64_t value; uint64_t mapped; } vectors[] = {
        {0,0}, {-1,1}, {1,2}, {-2,3}, {2,4}, {-64,127}, {64,128},
        {INT64_MIN,UINT64_MAX}, {INT64_MAX,UINT64_MAX - 1}
    };
    TEST("ZigZag: exact signed mappings, extreme wire values and round trips") {
        for (size_t i = 0; i < sizeof(vectors)/sizeof(vectors[0]); ++i) {
            uint8_t out[10], expected[10];
            size_t n = 0, expected_n = 0, used = 0;
            int64_t decoded = 0;
            ASSERT_EQ(zcl_zigzag_encode64(vectors[i].value), vectors[i].mapped);
            ASSERT_EQ(zcl_zigzag_decode64(vectors[i].mapped), vectors[i].value);
            ASSERT(zcl_uleb128_encode(vectors[i].mapped, expected, sizeof(expected), &expected_n));
            ASSERT_EQ(zcl_sleb128_zigzag_encoded_len(vectors[i].value), expected_n);
            ASSERT(zcl_sleb128_zigzag_encode(vectors[i].value, out, sizeof(out), &n));
            ASSERT_EQ(n, expected_n); ASSERT_EQ(memcmp(out, expected, n), 0);
            ASSERT(zcl_sleb128_zigzag_decode(out, n, &decoded, &used));
            ASSERT_EQ(decoded, vectors[i].value); ASSERT_EQ(used, n);
            ASSERT(!zcl_sleb128_zigzag_encode(vectors[i].value, out, n - 1, &used));
            for (size_t j = 0; j < n; ++j)
                ASSERT(!zcl_sleb128_zigzag_decode(out, j, &decoded, &used));
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int signed_invalid(void)
{
    int failures = 0;
    TEST("signed ZigZag: noncanonical, overflow and required pointers refuse") {
        uint8_t bad[10] = {255,255,255,255,255,255,255,255,255,2};
        const uint8_t overlong[] = {128,0};
        int64_t value = -42;
        size_t used = 43;
        ASSERT(!zcl_sleb128_zigzag_decode(bad, sizeof(bad), &value, &used));
        ASSERT(!zcl_sleb128_zigzag_decode(overlong, sizeof(overlong), &value, &used));
        ASSERT_EQ(value, -42); ASSERT_EQ(used, 43);
        ASSERT(!zcl_sleb128_zigzag_decode(NULL, 1, &value, &used));
        ASSERT(!zcl_sleb128_zigzag_decode(bad, 1, NULL, &used));
        ASSERT(!zcl_sleb128_zigzag_decode(bad, 1, &value, NULL));
        ASSERT(!zcl_sleb128_zigzag_encode(0, NULL, 1, &used));
        ASSERT(!zcl_sleb128_zigzag_encode(0, bad, 1, NULL));
        PASS();
    }
_test_next:;
    return failures;
}

static int framing_vectors(void)
{
    int failures = 0;
    TEST("byte frames: empty, normal and maximum permitted zero-copy payload") {
        const uint8_t data[] = {0x12,0,0xff};
        const uint8_t expected[] = {3,0x12,0,0xff};
        uint8_t out[258], large[253];
        const uint8_t *payload = NULL;
        size_t n = 0, len = 0, used = 0;
        ASSERT(zcl_varint_write_bytes(NULL, 0, out, sizeof(out), &n));
        ASSERT_EQ(n, 1); ASSERT_EQ(out[0], 0);
        ASSERT(zcl_varint_read_bytes(out, n, 0, &payload, &len, &used));
        ASSERT_EQ(len, 0); ASSERT_EQ(used, 1); ASSERT(payload == out + 1);
        ASSERT(zcl_varint_write_bytes(data, sizeof(data), out, sizeof(out), &n));
        ASSERT_EQ(n, sizeof(expected)); ASSERT_EQ(memcmp(out, expected, n), 0);
        ASSERT(zcl_varint_read_bytes(out, sizeof(out), 3, &payload, &len, &used));
        ASSERT(payload == out + 1); ASSERT_EQ(len, 3); ASSERT_EQ(used, 4);
        ASSERT_EQ(memcmp(payload, data, len), 0);
        memset(large, 0x5a, sizeof(large));
        ASSERT(zcl_varint_write_bytes(large, sizeof(large), out, sizeof(out), &n));
        ASSERT_EQ(n, 256); ASSERT_EQ(out[0], 253); ASSERT_EQ(out[1], 253);
        ASSERT_EQ(out[2], 0);
        ASSERT(zcl_varint_read_bytes(out, n, sizeof(large), &payload, &len, &used));
        ASSERT_EQ(len, sizeof(large)); ASSERT_EQ(used, n);
        ASSERT(payload == out + 3); ASSERT_EQ(memcmp(payload, large, len), 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int framing_invalid(void)
{
    int failures = 0;
    TEST("byte frames: bounds, truncated prefixes/payloads and overflow refuse") {
        uint8_t wire[12] = {3,1,2,3};
        const uint8_t huge[] = {255,255,255,255,255,255,255,255,255};
        const uint8_t *payload = wire;
        size_t len = 41, used = 42;
        for (size_t i = 0; i < 4; ++i) {
            ASSERT(!zcl_varint_read_bytes(wire, i, 3, &payload, &len, &used));
            ASSERT(payload == wire); ASSERT_EQ(len, 41); ASSERT_EQ(used, 42);
        }
        for (size_t i = 0; i <= sizeof(huge); ++i)
            ASSERT(!zcl_varint_read_bytes(huge, i, SIZE_MAX, &payload, &len, &used));
        ASSERT(!zcl_varint_read_bytes(wire, 4, 2, &payload, &len, &used));
        ASSERT(!zcl_varint_write_bytes(wire, 4, wire + 5, 4, &used));
        ASSERT_EQ(used, 42);
        ASSERT(!zcl_varint_write_bytes(NULL, 1, wire, sizeof(wire), &used));
        ASSERT(!zcl_varint_write_bytes(wire, SIZE_MAX, wire, sizeof(wire), &used));
        PASS();
    }
_test_next:;
    return failures;
}

static int framing_nulls(void)
{
    int failures = 0;
    TEST("byte frames: all required pointers reject NULL") {
        uint8_t wire[2] = {0};
        const uint8_t *payload = wire;
        size_t len = 41, used = 42;
        ASSERT(!zcl_varint_write_bytes(NULL, 0, NULL, 1, &used));
        ASSERT(!zcl_varint_write_bytes(NULL, 0, wire, sizeof(wire), NULL));
        ASSERT(!zcl_varint_read_bytes(NULL, 1, 0, &payload, &len, &used));
        ASSERT(!zcl_varint_read_bytes(wire, 1, 0, NULL, &len, &used));
        ASSERT(!zcl_varint_read_bytes(wire, 1, 0, &payload, NULL, &used));
        ASSERT(!zcl_varint_read_bytes(wire, 1, 0, &payload, &len, NULL));
        ASSERT(payload == wire); ASSERT_EQ(len, 41); ASSERT_EQ(used, 42);
        PASS();
    }
_test_next:;
    return failures;
}

int test_varint_codec(void);
int test_varint_codec(void)
{
    int failures = compact_vectors() + compact_invalid();
    failures += uleb_boundaries() + uleb_invalid();
    failures += signed_vectors() + signed_invalid();
    failures += framing_vectors() + framing_invalid() + framing_nulls();
    return failures;
}
