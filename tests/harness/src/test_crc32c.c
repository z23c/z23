/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "base/serialize_le.h"
#include "test/test_core.h"
#include "util/crc32c.h"

/* Independent bitwise oracle: deliberately no production lookup or helpers. */
static uint32_t crc32c_oracle(uint32_t seed, const uint8_t *data, size_t len)
{
    uint32_t crc = ~seed;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; bit++) {
            if (crc & 1u) crc = (crc >> 1) ^ 0x82f63b78u;
            else crc >>= 1;
        }
    }
    return ~crc;
}

static int crc32c_vectors(void)
{
    int failures = 0;
    /* RFC 3720 B.4; wire CRC octets are little endian. */
    static const uint8_t pdu[48] = {
        0x01,0xc0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0x14,0,0,0, 0,0,0x04,0, 0,0,0,0x14, 0,0,0,0x18,
        0x28,0,0,0, 0,0,0,0, 0x02,0,0,0, 0,0,0,0
    };
    uint8_t zeros[32] = {0}, ones[32], up[32], down[32];
    for (unsigned i = 0; i < 32; i++) {
        ones[i] = 0xff;
        up[i] = (uint8_t)i;
        down[i] = (uint8_t)(31 - i);
    }
    failures += zcl_crc32c(NULL, 0) != 0x00000000u;
    failures += zcl_crc32c((const uint8_t *)"123456789", 9) != 0xe3069283u;
    failures += zcl_crc32c(zeros, 32) != 0x8a9136aau;
    failures += zcl_crc32c(ones, 32) != 0x62a8ab43u;
    failures += zcl_crc32c(up, 32) != 0x46dd794eu;
    failures += zcl_crc32c(down, 32) != 0x113fdb5cu;
    failures += zcl_crc32c(pdu, 48) != 0xd9963a56u;
    failures += zcl_crc32c_sw(pdu, 48) != 0xd9963a56u;
    return failures;
}

static uint32_t crc32c_random(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return *state;
}

static int crc32c_streaming(void)
{
    int failures = 0;
    uint8_t data[512];
    uint32_t state = 194;
    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (uint8_t)(crc32c_random(&state) >> 24);
    for (size_t len = 0; len <= sizeof(data); len++) {
        uint32_t expected = crc32c_oracle(0, data, len);
        failures += zcl_crc32c(data, len) != expected;
        failures += zcl_crc32c_extend(0, data, len) != expected;
        zcl_crc32c_ctx_t ctx;
        zcl_crc32c_init(&ctx);
        for (size_t i = 0; i < len; i++) zcl_crc32c_update(&ctx, data + i, 1);
        failures += zcl_crc32c_final(&ctx) != expected;
        zcl_crc32c_init(&ctx);
        for (size_t pos = 0; pos < len;) {
            size_t n = crc32c_random(&state) % 31u + 1;
            if (n > len - pos) n = len - pos;
            zcl_crc32c_update(&ctx, data + pos, n);
            pos += n;
        }
        failures += zcl_crc32c_final(&ctx) != expected;
        zcl_crc32c_update(&ctx, NULL, 0);
        failures += zcl_crc32c_final(&ctx) != expected;
    }
    zcl_crc32c_init(NULL);
    zcl_crc32c_update(NULL, NULL, SIZE_MAX);
    failures += zcl_crc32c_final(NULL) != 0;
    failures += zcl_crc32c_extend(0x12345678u, NULL, 0) != 0x12345678u;
    return failures;
}

static int crc32c_stripe_streaming(void)
{
    static const size_t lengths[] = {767, 768, 769, 3071, 3072, 3073, 6144, 7001};
    alignas(8) uint8_t data[7001 + 7];
    uint32_t state = 194;
    for (size_t i = 0; i < sizeof(data); i += sizeof(state))
        zcl_write_u32_le(data + i, crc32c_random(&state));

    int failures = 0;
    for (size_t offset = 0; offset < 8; offset++) {
        const uint8_t *p = data + offset;
        for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
            size_t len = lengths[i];
            uint32_t seed = crc32c_random(&state) | 1u;
            uint32_t expected = crc32c_oracle(seed, p, len);
            zcl_crc32c_ctx_t ctx = { .crc = seed };
            zcl_crc32c_update(&ctx, p, len);
            failures += zcl_crc32c_final(&ctx) != expected;

            size_t prefix = 8 - offset;
            uint32_t first = zcl_crc32c_extend(seed, p, prefix);
            failures += zcl_crc32c_extend(first, p + prefix, len - prefix) != expected;
            uint32_t second = zcl_crc32c_sw(p + prefix, len - prefix);
            failures += zcl_crc32c_combine(first, second, len - prefix) != expected;
        }
    }
    return failures;
}

static int crc32c_masks(void)
{
    static const uint32_t boundary[] = {
        0, 1, UINT32_MAX, 0x80000000u, 0xa282ead8u
    };
    int failures = 0;
    uint32_t state = 194;
    for (size_t i = 0; i < 1005; i++) {
        uint32_t crc = i < 5 ? boundary[i] : crc32c_random(&state);
        uint32_t masked = zcl_crc32c_mask(crc);
        failures += zcl_crc32c_unmask(masked) != crc;
        failures += zcl_crc32c_mask(zcl_crc32c_unmask(crc)) != crc;
        failures += masked == crc;
        failures += masked != ((crc >> 15) | (crc << 17)) + 0xa282ead8u;
    }
    failures += zcl_crc32c_mask(0) != 0xa282ead8u;
    return failures;
}

static int crc32c_splits(void)
{
    uint8_t data[256];
    for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)i;
    int failures = 0;
    uint32_t whole = zcl_crc32c(data, sizeof(data));
    for (size_t k = 0; k <= sizeof(data); k++) {
        uint32_t a = zcl_crc32c(data, k);
        uint32_t b = zcl_crc32c(data + k, sizeof(data) - k);
        failures += zcl_crc32c_combine(a, b, sizeof(data) - k) != whole;
        failures += zcl_crc32c_combine(0, b, sizeof(data) - k) != b;
        failures += zcl_crc32c_combine(a, 0xdeadbeefu, 0) != a;
    }
    return failures;
}

static int crc32c_associative(void)
{
    uint8_t data[256];
    for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 31u);
    uint32_t a = zcl_crc32c(data, 17), b = zcl_crc32c(data + 17, 63);
    uint32_t c = zcl_crc32c(data + 80, 99), d = zcl_crc32c(data + 179, 77);
    uint32_t ab = zcl_crc32c_combine(a, b, 63);
    uint32_t bc = zcl_crc32c_combine(b, c, 99);
    uint32_t cd = zcl_crc32c_combine(c, d, 77);
    uint32_t abc = zcl_crc32c_combine(ab, c, 99);
    int failures = 0;
    failures += abc != zcl_crc32c_combine(a, bc, 162);
    failures += abc != zcl_crc32c(data, 179);
    uint32_t whole = zcl_crc32c(data, sizeof(data));
    failures += zcl_crc32c_combine(abc, d, 77) != whole;
    failures += zcl_crc32c_combine(ab, cd, 176) != whole;
    failures += zcl_crc32c_combine(a, zcl_crc32c_combine(b, cd, 176), 239) != whole;
    return failures;
}

static int crc32c_large(void)
{
    const uint8_t zero = 0;
    uint32_t zeros = 0, streamed = zcl_crc32c((const uint8_t *)"prefix", 6);
    for (size_t i = 0; i < 100000; i++) {
        zeros = zcl_crc32c_extend(zeros, &zero, 1);
        streamed = zcl_crc32c_extend(streamed, &zero, 1);
    }
    int failures = zcl_crc32c_combine(zcl_crc32c((const uint8_t *)"prefix", 6), zeros, 100000) != streamed;
    /* Exercise all 64 length bits using repeated doubling of zero strings.
     * Compare concatenation in two different orders beyond 32-bit lengths. */
    uint32_t power = zcl_crc32c(&zero, 1);
    for (unsigned bit = 0; bit < 63; bit++)
        power = zcl_crc32c_combine(power, power, UINT64_C(1) << bit);
    uint32_t huge_then_one = zcl_crc32c_combine(power, zcl_crc32c(&zero, 1), 1);
    failures += huge_then_one != zcl_crc32c_combine(zcl_crc32c(&zero, 1), power, UINT64_C(1) << 63);
    return failures;
}

int test_crc32c(void)
{
    int failures = crc32c_vectors() + crc32c_streaming() + crc32c_stripe_streaming();
    failures += crc32c_masks();
    failures += crc32c_splits() + crc32c_associative() + crc32c_large();
    printf("crc32c: vectors, oracle, streaming, masks, combine: %d failure(s)\n", failures);
    return failures;
}
