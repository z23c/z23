/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: zchk interoperability, failure handling and encrypted parity. */
#include "test/test_core.h"
#include "blobmerkle/zchk.h"
#include "platform/clock.h"
#include "sha3/sha3.h"
#include <stdio.h>
#include <string.h>

static uint8_t input[ZCHK_MAX_PAYLOAD], output[ZCHK_MAX_PAYLOAD];
static uint8_t a[ZCHK_BULK_BYTES], b[ZCHK_BULK_BYTES];
static const uint8_t salt[32] = {
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
};

static bool refused(const struct zchk_cap *cap, size_t bytes,
                    const uint8_t tag[32], size_t capacity)
{
    size_t n = SIZE_MAX;
    memset(output, 0xaa, sizeof(output));
    if (zchk_open(cap, a, bytes, tag, output, capacity, &n) || n) return false;
    for (size_t i = 0; i < capacity; ++i)
        if (output[i]) return false;
    return true;
}

static int private_chunks(void)
{
    int failures = 0;
    TEST("zchk: zero options, private salts and capability failures") {
        struct zchk_options opt = {0};
        struct zchk_cap x, y;
        uint8_t t[32], u[32];
        size_t n;
        ASSERT_EQ(opt.mode, ZCHK_MODE_PRIVATE);
        ASSERT_EQ(zchk_seal(&opt, input, 13, a, sizeof(a), t, &x), 4096);
        ASSERT_EQ(x.mode, ZCHK_MODE_PRIVATE);
        ASSERT_EQ(zchk_seal(NULL, input, 13, b, sizeof(b), u, &y), 4096);
        ASSERT(memcmp(x.salt, y.salt, 32));
        opt.salt = salt;
        ASSERT_EQ(zchk_seal(&opt, input, 13, a, sizeof(a), t, &x), 4096);
        opt.salt = (const uint8_t[32]){1};
        ASSERT_EQ(zchk_seal(&opt, input, 13, b, sizeof(b), u, &y), 4096);
        ASSERT(memcmp(a, b, 4096) && memcmp(x.h, y.h, 32));
        ASSERT(zchk_open(&x, a, 4096, t, output, 13, &n));
        ASSERT(n == 13 && !memcmp(input, output, n));
        ASSERT(zchk_open(&y, b, 4096, u, output, 13, &n));
        ASSERT(n == 13 && !memcmp(input, output, n));
        ASSERT(refused(&x, 4096, t, 12));
        ASSERT(refused(&x, 4095, t, sizeof(output)));
        y = x;
        y.salt[0] ^= 1;
        ASSERT(refused(&y, 4096, t, sizeof(output)));
        y = x;
        y.key[31] ^= 1;
        ASSERT(refused(&y, 4096, t, sizeof(output)));
        y = x;
        y.h[0] ^= 1;
        ASSERT(refused(&y, 4096, t, sizeof(output)));
        ASSERT(refused(NULL, 4096, t, sizeof(output)));
        PASS();
    } _test_next:;
    return failures;
}

static int buckets(void)
{
    int failures = 0;
    TEST("zchk: OpenSSL empty frame vector, exact tiers and boundaries") {
        static const uint8_t expected[32] = {
            0x07,0xbe,0xbe,0x52,0xb4,0xff,0x38,0xb8,0xe9,0x40,0x68,0x84,0xa9,0xe9,0x18,0xc2,
            0xb1,0xfd,0x8f,0x8a,0x55,0x41,0xc6,0x73,0x02,0xfd,0xb9,0x17,0x58,0xa1,0x65,0x4b
        };
        struct zchk_options opt = {.salt = salt};
        struct zchk_cap cap;
        uint8_t tag[32];
        static const size_t sizes[] = {0, 13, 3900, 4088, 4089, 65528};
        for (size_t i = 0; i < sizeof(sizes)/sizeof(sizes[0]); ++i) {
            size_t n, len = sizes[i];
            size_t bytes = zchk_seal(&opt, len ? input : NULL, len, a, sizeof(a), tag, &cap);
            ASSERT_EQ(bytes, len <= 4088 ? 4096u : 65536u);
            if (!len) ASSERT(!memcmp(cap.h, expected, 32));
            ASSERT(zchk_open(&cap, a, bytes, tag, output, len, &n));
            ASSERT(n == len && !memcmp(input, output, n));
        }
        ASSERT(!zchk_seal(&opt, input, 65529, a, sizeof(a), tag, &cap));
        ASSERT(!zchk_seal(&opt, input, 4089, a, 4096, tag, &cap));
        opt.salt = (const uint8_t[32]){0};
        ASSERT(!zchk_seal(&opt, input, 13, a, sizeof(a), tag, &cap));
        opt.mode = (enum zchk_mode)2;
        ASSERT(!zchk_seal(&opt, input, 13, a, sizeof(a), tag, &cap));
        PASS();
    } _test_next:;
    return failures;
}

/* Simulate someone who knows the capability authenticating a malformed frame. */
static void retag(struct zchk_cap *cap, uint8_t tag[32])
{
    static const uint8_t mac[] = "z23.zchk.mac.v1";
    static const uint8_t loc[] = "z23.zchk.loc.v1";
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, mac, sizeof(mac));
    sha3_256_write(&ctx, cap->key, 32);
    sha3_256_write(&ctx, (const uint8_t[]){1, 0}, 2);
    sha3_256_write(&ctx, a, 4096);
    sha3_256_finalize(&ctx, tag);
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, loc, sizeof(loc));
    sha3_256_write(&ctx, a, 4096);
    sha3_256_write(&ctx, tag, 32);
    sha3_256_finalize(&ctx, cap->h);
}

static int public_chunks(void)
{
    int failures = 0;
    TEST("zchk: public convergence, keyless integrity and malformed frames") {
        struct zchk_options opt = {.mode = ZCHK_MODE_PUBLIC_GAMING};
        struct zchk_cap x, y;
        uint8_t t[32], u[32];
        size_t n;
        ASSERT_EQ(zchk_seal(&opt, input, 13, a, sizeof(a), t, &x), 4096);
        opt.salt = salt;
        ASSERT_EQ(zchk_seal(&opt, input, 13, b, sizeof(b), u, &y), 4096);
        ASSERT(!memcmp(x.h, y.h, 32) && !memcmp(x.key, y.key, 32));
        ASSERT(!memcmp(a, b, 4096) && !memcmp(t, u, 32));
        ASSERT(zchk_open(&x, a, 4096, t, output, sizeof(output), &n));
        ASSERT(n == 13 && !memcmp(input, output, n));
        ASSERT(zchk_verify_stored(x.h, a, 4096, t));
        uint8_t *parts[] = {a, t, x.h};
        for (size_t i = 0; i < 3; ++i) {
            size_t bytes = i == 0 ? 4096 : 32;
            for (size_t j = 0; j < bytes * 8; ++j) {
                uint8_t bit = (uint8_t)(1u << (j % 8));
                parts[i][j/8] ^= bit;
                ASSERT(!zchk_verify_stored(x.h, a, 4096, t));
                parts[i][j/8] ^= bit;
            }
        }
        const size_t offsets[] = {3, 4, 5, 6, 7, 8, 4095};
        for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
            a[offsets[i]] ^= 1;
            retag(&x, t);
            ASSERT(zchk_verify_stored(x.h, a, 4096, t));
            ASSERT(refused(&x, 4096, t, sizeof(output)));
            a[offsets[i]] ^= 1;
        }
        PASS();
    } _test_next:;
    return failures;
}

static int recovery(void)
{
    int failures = 0;
    TEST("zchk: recover one missing ciphertext without a capability") {
        static uint8_t c[3][4096], parity[4096];
        const uint8_t *parts[] = {c[0], c[1], c[2]};
        uint8_t h[32], tag[32];
        for (size_t i = 0; i < 3; ++i) {
            struct zchk_cap cap;
            ASSERT_EQ(zchk_seal(NULL, input, 13+i, c[i], 4096, tag, &cap), 4096);
            memcpy(h, cap.h, 32);
        }
        ASSERT(zchk_parity_build(parts, 3, 4096, parity));
        ASSERT(!zchk_parity_recover(parts, 3, 4096, parity, a));
        memcpy(b, c[2], 4096);
        memset(c[2], 0, 4096);
        parts[2] = NULL;
        ASSERT(zchk_parity_recover(parts, 3, 4096, parity, c[2]));
        ASSERT(!memcmp(b, c[2], 4096));
        ASSERT(zchk_verify_stored(h, c[2], 4096, tag));
        ASSERT(!zchk_parity_build(parts, 3, 4096, parity));
        parts[1] = NULL;
        ASSERT(!zchk_parity_recover(parts, 3, 4096, parity, a));
        ASSERT(!zchk_parity_build(parts, 1, 4095, parity));
        PASS();
    } _test_next:;
    return failures;
}

static int throughput(void)
{
    int failures = 0;
    TEST("zchk: private 1 MiB round trip") {
        size_t total = 1024u * 1024u;
        int64_t enc = 0, dec = 0;
        for (size_t left = total; left; ) {
            size_t len = left < sizeof(input) ? left : sizeof(input);
            struct zchk_cap cap;
            uint8_t tag[32];
            size_t n;
            int64_t start = clock_now_monotonic_ns();
            size_t bytes = zchk_seal(NULL, input, len, a, sizeof(a), tag, &cap);
            int64_t mid = clock_now_monotonic_ns();
            bool ok = zchk_open(&cap, a, bytes, tag, output, len, &n);
            int64_t end = clock_now_monotonic_ns();
            ASSERT(ok && n == len && !memcmp(input, output, n));
            enc += mid - start;
            dec += end - mid;
            left -= len;
        }
        ASSERT(enc > 0 && dec > 0);
        printf("zchk private 1 MiB: encrypt %.2f MB/s, decrypt %.2f MB/s, combined %.2f MB/s\n",
               (double)total * 1000 / (double)enc, (double)total * 1000 / (double)dec,
               (double)total * 1000 / (double)(enc + dec));
        PASS();
    } _test_next:;
    return failures;
}

int test_zchk(void)
{
    for (size_t i = 0; i < sizeof(input); ++i) input[i] = (uint8_t)(i + 1);
    int failures = private_chunks();
    failures += buckets();
    failures += public_chunks();
    failures += recovery();
    failures += throughput();
    return failures;
}
