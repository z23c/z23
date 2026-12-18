/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdelta/zdelta.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const uint8_t a[] = "abc", b[] = "aXc!";
static const uint8_t golden[] = {
    'Z', 'D', 'L', 'T', 1, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0,
    75, 87, 65, 5, 25, 162, 31, 231, 36, 96, 244, 111, 131, 180, 161, 28,
    4, 0, 0, 0,
    1, 0, 0, 0, 0, 1, 0, 0, 0,
    2, 1, 0, 0, 0, 'X',
    1, 2, 0, 0, 0, 1, 0, 0, 0,
    2, 1, 0, 0, 0, '!'
};
enum { G = sizeof golden, MIB = 1024 * 1024 };
static uint8_t base[MIB], target[MIB], result[MIB], patch[36 + 15 * (MIB / 2)];

static void test_zdelta_wire(void)
{
    uint8_t d[G];
    uint32_t n;
    assert(zdelta_compute(a, 3, b, 4, d, G, &n));
    assert(n == G && !memcmp(d, golden, n));
    uint64_t h = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < n; ++i)
        h = (h ^ d[i]) * UINT64_C(1099511628211);
    assert(h == UINT64_C(0x6eb3640affd39a78));
    printf("zdelta FNV-1a-64 %016" PRIx64 "\n", h);
}

static void test_zdelta_roundtrip(const uint8_t *x, uint32_t xn, const uint8_t *y, uint32_t yn,
                      uint32_t expected)
{
    uint32_t n, m, u, v;
    assert(zdelta_measure(x, xn, y, yn, &m) && m == expected && m <= sizeof patch);
    patch[0] = 99;
    assert(!zdelta_compute(x, xn, y, yn, patch, m - 1, &n));
    assert(patch[0] == 99);
    assert(zdelta_compute(x, xn, y, yn, patch, m, &n) && n == m);
    assert(zdelta_validate(patch, n, &u, &v) && u == xn && v == yn);
    assert(zdelta_apply(x, xn, patch, n, yn ? result : NULL, yn, &m) && m == yn);
    assert(!yn || !memcmp(result, y, yn));
}

static void test_zdelta_sizes(void)
{
    test_zdelta_roundtrip(NULL, 0, NULL, 0, 36);
    test_zdelta_roundtrip(NULL, 0, a, 3, 44);
    test_zdelta_roundtrip(a, 3, NULL, 0, 36);
    test_zdelta_roundtrip(a, 3, a, 2, 45);
    test_zdelta_roundtrip(a, 2, a, 3, 51);
    test_zdelta_roundtrip(a, 2, b, 4, 53);
    test_zdelta_roundtrip(base, 4096, base, 4096, 45);
    assert(patch[32] == 1 && patch[36] == ZDL_OP_COPY);
    target[23] = 7;
    target[4000] = 255;
    test_zdelta_roundtrip(base, 4096, target, 4096, 75);
    for (uint32_t i = 0; i < MIB; ++i)
        target[i] = i & 1;
    test_zdelta_roundtrip(base, MIB, target, MIB, sizeof patch);
}

static void test_zdelta_shifted_copy(void)
{
    uint8_t d[45], out[1];
    uint32_t n, x, y;
    assert(zdelta_compute(a, 3, a + 2, 1, d, sizeof d, &n) && n == 42);
    /* Replace the literal with a COPY from the last byte of the base. */
    const uint8_t op[] = { ZDL_OP_COPY, 2, 0, 0, 0, 1, 0, 0, 0 };
    memcpy(d + 36, op, sizeof op);
    assert(zdelta_validate(d, sizeof d, &x, &y) && x == 3 && y == 1);
    assert(zdelta_apply(a, 3, d, sizeof d, out, 1, &n) && n == 1 && out[0] == 'c');
}

static void test_zdelta_malformed(void)
{
    uint8_t d[G + 1] = { 0 };
    uint32_t x, y;
    for (uint32_t i = 0; i < G; ++i)
        assert(!zdelta_validate(golden, i, &x, &y));
    memcpy(d, golden, G);
    assert(!zdelta_validate(d, sizeof d, &x, &y));
    const unsigned fields[] = { 0, 4, 5, 6, 7, 8, 12, 32, 36, 41, 46 };
    for (unsigned i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        memcpy(d, golden, G);
        d[fields[i]] ^= 1;
        assert(!zdelta_validate(d, G, &x, &y));
    }
    const unsigned wide[] = { 32, 37, 41, 46 };
    for (unsigned i = 0; i < sizeof wide / sizeof wide[0]; ++i) {
        memcpy(d, golden, G);
        memset(d + wide[i], 255, 4);
        assert(!zdelta_validate(d, G, &x, &y));
    }
    memcpy(d, golden, G);
    memset(d + 8, 255, 8);
    memset(d + 41, 255, 4);
    assert(!zdelta_validate(d, G, &x, &y));
}

static void test_zdelta_atomic(void)
{
    uint8_t d[G], out[5] = "keep";
    uint32_t n = 42;
    memcpy(d, golden, G);
    assert(!zdelta_apply(a, 2, d, G, out, 4, &n));
    assert(!zdelta_apply(b, 3, d, G, out, 4, &n));
    assert(!zdelta_apply(a, 3, d, G, out, 3, &n));
    assert(!zdelta_apply(a, 3, d, G - 1, out, 4, &n));
    d[16] ^= 1;
    assert(!zdelta_apply(a, 3, d, G, out, 4, &n));
    assert(!memcmp(out, "keep", 4) && n == 42);
    d[16] ^= 1;
    d[24] ^= 1;
    out[4] = 99;
    assert(!zdelta_apply(a, 3, d, G, out, 5, &n));
    assert(!memcmp(out, (uint8_t[4]){ 0 }, 4) && out[4] == 99 && n == 42);
}

static void test_zdelta_overlap(void)
{
    uint8_t buf[128] = "abc";
    uint32_t n;
    assert(!zdelta_measure(NULL, 3, b, 4, &n));
    assert(!zdelta_measure(a, 3, b, 4, NULL));
    assert(!zdelta_validate(golden, G, &n, &n));
    assert(!zdelta_compute(buf, 3, b, 4, buf + 1, 80, &n));
    assert(!zdelta_apply(buf, 3, golden, G, buf + 2, 4, &n));
    memcpy(buf + 3, golden, G);
    assert(!zdelta_apply(a, 3, buf + 3, G, buf, 4, &n));
    assert(!zdelta_apply(a, 3, golden, G, (uint8_t *)&n, sizeof n, &n));
}

static void test_zdelta_compose(void)
{
    uint8_t d2[96], joined[96], direct[96], tmp[7], mid[4], seq[3], got[3];
    const uint8_t end[] = "aYZ";
    uint32_t n2, n, m;
    assert(zdelta_compute(b, 4, end, 3, d2, sizeof d2, &n2));
    assert(zdelta_apply(a, 3, golden, G, mid, 4, &m));
    assert(zdelta_apply(mid, m, d2, n2, seq, 3, &m) && m == 3);
    assert(!zdelta_compose(a, 3, golden, G, d2, n2, tmp, 6, joined, 96, &n));
    assert(!zdelta_compose(a, 3, golden, G, d2, n2, joined, 7, joined, 96, &n));
    assert(zdelta_compose(a, 3, golden, G, d2, n2, tmp, 7, joined, 96, &n));
    assert(zdelta_apply(a, 3, joined, n, got, 3, &m) && m == 3);
    assert(!memcmp(got, seq, 3) && !memcmp(got, end, 3));
    assert(zdelta_compute(a, 3, end, 3, direct, 96, &m));
    assert(n == m && !memcmp(joined, direct, n));
    d2[16] ^= 1;
    assert(!zdelta_compose(a, 3, golden, G, d2, n2, tmp, 7, joined, 96, &n));
    assert(!memcmp(joined, direct, m));
}

static void test_zdelta_empty_chain(void)
{
    uint8_t d[36], joined[36];
    uint32_t m, n;
    assert(zdelta_compute(NULL, 0, NULL, 0, d, 36, &m));
    assert(zdelta_compose(NULL, 0, d, m, d, m, NULL, 0, joined, 36, &n));
    assert(n == m && !memcmp(joined, d, n));
}

int main(void)
{
    test_zdelta_wire();
    test_zdelta_sizes();
    test_zdelta_shifted_copy();
    test_zdelta_malformed();
    test_zdelta_atomic();
    test_zdelta_overlap();
    test_zdelta_compose();
    test_zdelta_empty_chain();
    return 0;
}
