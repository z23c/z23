/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpack/zpack.h"

#include <assert.h>
#include <math.h>
#include <string.h>

static void golden(void)
{
    const uint8_t expected[] = {
        0x34, 0x12, 1, 0xac, 2, 2, 0, 2, 1,
        3, 0, 3, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f,
        4, 0, 4, 0, 5, 0, 5, 3, 'a', 0, 'b', 6, 0, 6, 0
    };
    uint8_t buf[sizeof expected];
    struct zpack_enc e = {buf, sizeof buf, 0, true};
    assert(zpack_enc_u64(&e, 0x1234, 300));
    assert(zpack_enc_i64(&e, 2, -1));
    assert(zpack_enc_f64(&e, 3, 1.0));
    assert(zpack_enc_bytes(&e, 4, nullptr, 0));
    assert(zpack_enc_str(&e, 5, "a\0b", 3));
    assert(zpack_enc_nested(&e, 6, nullptr, 0));
    assert(!zpack_enc_u64(&e, 7, 0));
    assert(e.len == sizeof expected);
    assert(!memcmp(buf, expected, e.len));

    struct zpack_dec d = {buf, e.len, true, 0};
    struct zpack_field f;
    uint16_t id;
    enum zpack_wire_type type;
    assert(zpack_dec_peek(&d, &id, &type));
    assert(id == 0x1234 && type == ZPACK_U64);
    assert(zpack_dec_skip(&d));
    assert(zpack_dec_next(&d, &f) && f.value.i64 == -1);
    assert(zpack_dec_next(&d, &f) && f.value.f64 == 1.0);
    assert(zpack_dec_skip(&d));
    assert(zpack_dec_next(&d, &f) && f.value.bytes.len == 3);
    assert(!memcmp(f.value.bytes.data, "a\0b", 3));
    assert(zpack_dec_skip(&d));
    assert(!d.len && !zpack_dec_skip(&d));
}

static void limits(void)
{
    uint8_t buf[256], blob[128] = {42};
    struct zpack_enc e = {buf, sizeof buf, 0, true};
    assert(!zpack_enc_bytes(&e, 1, blob, SIZE_MAX));
    assert(!zpack_enc_str(&e, 1, nullptr, 1));
    assert(e.len == 0);
    assert(zpack_enc_i64(&e, 0, INT64_MIN));
    assert(zpack_enc_bytes(&e, 3, blob, sizeof blob));
    assert(zpack_enc_i64(&e, 4, INT64_MAX));
    assert(zpack_enc_u64(&e, UINT16_MAX, UINT64_MAX));
    struct zpack_dec d = {buf, e.len, true, 0};
    struct zpack_field f;
    assert(zpack_dec_next(&d, &f) && f.value.i64 == INT64_MIN);
    assert(zpack_dec_skip(&d));
    assert(zpack_dec_next(&d, &f) && f.value.i64 == INT64_MAX);
    assert(zpack_dec_next(&d, &f) && f.id == UINT16_MAX);
    assert(f.value.u64 == UINT64_MAX && !d.len);
}

static void reject(const uint8_t *buf, size_t n)
{
    struct zpack_dec d = {buf, n, false, 0};
    struct zpack_field f;
    assert(!zpack_dec_next(&d, &f));
    assert(!zpack_dec_skip(&d));
    assert(d.data == buf && d.len == n);
}

static void malformed(void)
{
    uint8_t buf[] = {1, 0, 1, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2};
    for (size_t n = 0; n <= sizeof buf; ++n) reject(buf, n);
    buf[12] = 128;
    reject(buf, sizeof buf);
    buf[12] = 0;
    reject(buf, sizeof buf);
    buf[2] = ZPACK_BYTES;
    buf[12] = 1;
    reject(buf, sizeof buf);
    buf[3] = 128;
    buf[4] = 0;
    reject(buf, 5);
    buf[2] = ZPACK_NESTED;
    buf[3] = 1;
    reject(buf, 5);
    buf[2] = ZPACK_F64;
    reject(buf, 10);
    buf[2] = 7;
    reject(buf, sizeof buf);
}

static void floating(void)
{
    uint8_t buf[64];
    struct zpack_enc e = {buf, sizeof buf, 0, true};
    assert(!zpack_enc_f64(&e, 1, NAN));
    assert(zpack_enc_f64(&e, 1, -0.0));
    assert(zpack_enc_f64(&e, 2, INFINITY));
    e.strict = false;
    assert(zpack_enc_f64(&e, 3, NAN));
    size_t n;
    assert(zpack_seal_frame(&e, 3, buf, sizeof buf, &n));
    struct zpack_dec d;
    struct zpack_field f;
    uint16_t v;
    assert(!zpack_open_frame(buf, n, true, &v, &d));
    assert(zpack_open_frame(buf, n, false, &v, &d));
    assert(zpack_dec_next(&d, &f) && signbit(f.value.f64));
    assert(zpack_dec_next(&d, &f) && isinf(f.value.f64));
    d.strict = true;
    assert(!zpack_dec_skip(&d));
    d.strict = false;
    assert(zpack_dec_next(&d, &f) && isnan(f.value.f64));
}

static void depth(void)
{
    uint8_t buf[96] = {0x5a, 0x50, 0x34, 0x12, 68, 0, 0, 0,
                       0x02, 0x06, 0xf0, 0xa0, 0x7a, 0xf0, 0x7b, 0x32};
    struct zpack_enc e = {buf + 20, sizeof buf - 20, 0, true};
    for (unsigned i = 0; i < 16; ++i) {
        size_t n = e.len;
        e.len = 0;
        assert(zpack_enc_nested(&e, 1, e.data, n));
    }
    struct zpack_dec d = {e.data, e.len, true, 0};
    for (unsigned i = 1; i <= 16; ++i) {
        struct zpack_field f;
        assert(zpack_dec_next(&d, &f));
        d = f.value.nested;
        assert(d.depth == i);
    }
    assert(!d.len);
    struct zpack_enc outer = {buf + 16, 80, 0, true};
    assert(!zpack_enc_nested(&outer, 1, e.data, e.len));
    buf[16] = 1;
    buf[18] = 6;
    buf[19] = 64;
    reject(buf + 16, 68);
    uint16_t v;
    assert(!zpack_open_frame(buf, 84, true, &v, &d));
    size_t n;
    outer.len = 68;
    assert(!zpack_seal_frame(&outer, 1, buf, sizeof buf, &n));
    assert(zpack_seal_frame(&e, 1, buf, sizeof buf, &n));
    assert(zpack_open_frame(buf, n, true, &v, &d));
}

static void frames(void)
{
    const uint8_t empty[] = {0x5a, 0x50, 0x34, 0x12, 0, 0, 0, 0,
                             0x11, 0x4d, 0xa6, 0x5d, 0x2e, 0xf9, 0x9f, 0x5b};
    uint8_t buf[64] = {0};
    struct zpack_enc e = {buf, sizeof buf, 0, true};
    size_t n;
    assert(zpack_seal_frame(&e, 0x1234, buf, sizeof buf, &n));
    assert(n == sizeof empty && !memcmp(empty, buf, n));
    assert(zpack_enc_u64(&e, 1, 127));
    assert(!zpack_seal_frame(&e, 7, buf, 19, &n));
    assert(zpack_seal_frame(&e, 7, buf, 20, &n));
    struct zpack_dec d;
    uint16_t v;
    assert(zpack_open_frame(buf, n, true, &v, &d));
    assert(v == 7 && d.len == 4);
    for (size_t i = 0; i < n; ++i)
        assert(!zpack_open_frame(buf, i, true, &v, &d));
    assert(!zpack_open_frame(buf, n + 1, true, &v, &d));
    for (size_t i = 0; i < n * 8; ++i) {
        buf[i / 8] ^= 1u << (i % 8);
        assert(!zpack_open_frame(buf, n, true, &v, &d));
        buf[i / 8] ^= 1u << (i % 8);
    }
}

int main(void)
{
    golden();
    limits();
    malformed();
    floating();
    depth();
    frames();
    return 0;
}
