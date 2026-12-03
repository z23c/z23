/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Generic BIP173/BIP350 checksum vectors, strict bit conversion and bounded
 * codec contracts. Sources: bitcoin/bips bip-0173.mediawiki and
 * bip-0350.mediawiki (generic checksum vectors, not witness-address policy).
 */
#include "test/test_core.h"
#include "util/bech32m.h"
#include <string.h>

static const char *const valid_v1[] = {
    "A12UEL5L", "a12uel5l",
    "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
    "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
    "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
    "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", "?1ezyfcl"
};
static const char *const valid_m[] = {
    "A1LQFN3A", "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v", "?1v759aa"
};
static const char *const invalid[] = {
    " 1nwldj5", "\x7f" "1axkwrx", "\x80" "1eym55h",
    "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx",
    "pzry9x0s0muk", "1pzry9x0s0muk", "x1b4n0q5v", "li1dgmt3",
    "de1lg7wt\xff", "A1G7SGD8", "10a06t8", "1qzzfhee",
    " 1xj0phk", "\x7f" "1g6xzxy", "\x80" "1vctc34",
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m", "1qyrz8wqd2c9m", "y1b0jsk6g", "lt1igcx5c0",
    "in1muywd", "mm1crxm3i", "au1s5cgom", "M1VUXWEZ", "16plkw9",
    "1p2gdwpf", "a12UEL5L", "a1LQFN3A"
};

static char b32_lower(char c)
{
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static int b32_valid(const char *text, zcl_bech32_spec_t expected)
{
    int failures = 0;
    char hrp[256], encoded[257];
    uint8_t data[256];
    size_t h = 0, n = 0, len = 0;
    zcl_bech32_spec_t spec = 0;
    TEST_CASE("bech32m official valid checksum and canonical encode") {
        ASSERT_EQ(zcl_bech32_decode(text, strlen(text), 90, &spec, hrp,
                  sizeof hrp, &h, data, sizeof data, &n), 0);
        ASSERT_EQ(spec, expected);
        ASSERT_EQ(zcl_bech32_encode(spec, hrp, h, data, n, 90, encoded,
                  sizeof encoded, &len), 0);
        ASSERT_EQ(len, strlen(text));
        for (size_t i = 0; i < len; ++i)
            ASSERT_EQ(encoded[i], b32_lower(text[i]));
        ASSERT_EQ(encoded[len], '\0');
    } TEST_END;
    return failures;
}

static int b32_invalid(const char *text)
{
    int failures = 0;
    char hrp[256];
    uint8_t data[256];
    size_t h = 0, n = 0;
    zcl_bech32_spec_t spec = 0;
    TEST_CASE("bech32m official invalid checksum") {
        int rc = zcl_bech32_decode(text, strlen(text), 90, &spec, hrp,
                               sizeof hrp, &h, data, sizeof data, &n);
        ASSERT(rc == -2 || rc == -3);
    } TEST_END;
    return failures;
}

static int b32_convert(void)
{
    int failures = 0;
    uint8_t out[16], back[16];
    const uint8_t byte[] = {255}, groups[] = {31, 28};
    const uint8_t nonzero[] = {31, 29}, excess[] = {0}, range[] = {32};
    size_t n = 0, m = 0;
    TEST_CASE("bech32m bit conversion padding and ranges") {
        ASSERT_EQ(zcl_bech32_convert_bits(byte, 1, 8, 5, true, out, sizeof out, &n), 0);
        ASSERT_EQ(n, 2u);
        ASSERT_EQ(memcmp(out, groups, 2), 0);
        ASSERT_EQ(zcl_bech32_convert_bits(out, n, 5, 8, false, back, sizeof back, &m), 0);
        ASSERT_EQ(m, 1u);
        ASSERT_EQ(back[0], 255);
        ASSERT_EQ(zcl_bech32_convert_bits(nonzero, 2, 5, 8, false, out, sizeof out, &n), -5);
        ASSERT_EQ(zcl_bech32_convert_bits(excess, 1, 5, 8, false, out, sizeof out, &n), -5);
        ASSERT_EQ(zcl_bech32_convert_bits(range, 1, 5, 8, true, out, sizeof out, &n), -1);
        ASSERT_EQ(zcl_bech32_convert_bits(byte, 1, 8, 5, false, out, sizeof out, &n), -5);
        ASSERT_EQ(zcl_bech32_convert_bits(byte, 1, 8, 5, true, out, 1, &n), -4);
        ASSERT_EQ(zcl_bech32_convert_bits(byte, 1, 0, 5, true, out, sizeof out, &n), -1);
        ASSERT_EQ(zcl_bech32_convert_bits(byte, 1, 8, 9, true, out, sizeof out, &n), -1);
    } TEST_END;
    return failures;
}

static uint32_t b32_random(uint32_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static int b32_roundtrip(size_t payload_len, unsigned seed, zcl_bech32_spec_t spec,
                         const char *hrp)
{
    int failures = 0;
    uint8_t raw[128], groups[205], decoded[205], back[128];
    char text[257], upper[257], got_hrp[128];
    size_t n = 0, len = 0, h = 0, d = 0, b = 0;
    zcl_bech32_spec_t got = 0;
    uint32_t state = seed + 1u;
    for (size_t i = 0; i < payload_len; ++i)
        raw[i] = (uint8_t)b32_random(&state);
    TEST_CASE("bech32m deterministic payload roundtrip and uppercase") {
        ASSERT_EQ(zcl_bech32_convert_bits(raw, payload_len, 8, 5, true, groups, sizeof groups, &n), 0);
        ASSERT_EQ(zcl_bech32_encode(spec, hrp, strlen(hrp), groups, n, 256,
                  text, sizeof text, &len), 0);
        for (size_t i = 0; i <= len; ++i) {
            upper[i] = text[i];
            if (text[i] >= 'a' && text[i] <= 'z') upper[i] = (char)(text[i] - 32);
        }
        ASSERT_EQ(zcl_bech32_decode(upper, len, 256, &got, got_hrp, sizeof got_hrp,
                  &h, decoded, sizeof decoded, &d), 0);
        ASSERT_EQ(got, spec);
        ASSERT_EQ(h, strlen(hrp));
        ASSERT_STR_EQ(got_hrp, hrp);
        ASSERT_EQ(d, n);
        ASSERT_EQ(memcmp(groups, decoded, n), 0);
        ASSERT_EQ(zcl_bech32_convert_bits(decoded, d, 5, 8, false, back, sizeof back, &b), 0);
        ASSERT_EQ(b, payload_len);
        ASSERT_EQ(memcmp(raw, back, b), 0);
    } TEST_END;
    return failures;
}

static int b32_encode_edges(void)
{
    int failures = 0;
    char out[16];
    uint8_t data[] = {32};
    size_t n = 0;
    TEST_CASE("bech32m encoder buffers and explicit lengths") {
        ASSERT_EQ(zcl_bech32_encode(1, "a", 1, data, 0, 8, out, 9, &n), 0);
        ASSERT_EQ(n, 8u);
        ASSERT_STR_EQ(out, "a12uel5l");
        ASSERT_EQ(zcl_bech32_encode(1, "a", 1, data, 0, 8, out, 8, &n), -4);
        ASSERT_EQ(n, 8u);
        ASSERT_EQ(out[0], 0);
        ASSERT_EQ(zcl_bech32_encode(1, "a", 1, data, 0, 7, out, sizeof out, &n), -2);
        ASSERT_EQ(zcl_bech32_encode(0, "a", 1, data, 0, 90, out, sizeof out, &n), -1);
        ASSERT_EQ(zcl_bech32_encode(1, "", 0, data, 0, 90, out, sizeof out, &n), -2);
        ASSERT_EQ(zcl_bech32_encode(1, "a", 1, data, 1, 90, out, sizeof out, &n), -1);
        ASSERT_EQ(zcl_bech32_encode(1, NULL, 1, data, 0, 90, out, sizeof out, &n), -1);
        ASSERT_EQ(zcl_bech32_encode(1, "a", 1, NULL, 1, 90, out, sizeof out, &n), -1);
        ASSERT_EQ(zcl_bech32_encode(1, "a", 1, data, 0, 90, NULL, 9, &n), -1);
        ASSERT_EQ(zcl_bech32_encode(1, "a", 1, data, 0, 90, out, sizeof out, NULL), -1);
    } TEST_END;
    return failures;
}

static int b32_decode_edges(void)
{
    int failures = 0;
    char hrp[8];
    uint8_t data[8];
    size_t h = 0, n = 0;
    zcl_bech32_spec_t spec = 0;
    TEST_CASE("bech32m decoder buffers and null contracts") {
        ASSERT_EQ(zcl_bech32_decode("a12uel5l!", 8, 8, &spec, hrp, 2, &h, data, 0, &n), 0);
        ASSERT_EQ(h, 1u);
        ASSERT_EQ(n, 0u);
        ASSERT_EQ(zcl_bech32_decode("a12uel5l", 8, 8, &spec, hrp, 1, &h, data, 0, &n), -4);
        ASSERT_EQ(h, 1u);
        ASSERT_EQ(n, 0u);
        ASSERT_EQ(hrp[0], 0);
        ASSERT_EQ(zcl_bech32_decode(NULL, 8, 90, &spec, hrp, 8, &h, data, 8, &n), -1);
        ASSERT_EQ(zcl_bech32_decode("a12uel5l", 8, 90, NULL, hrp, 8, &h, data, 8, &n), -1);
        ASSERT_EQ(zcl_bech32_decode("a12uel5l", 8, 90, &spec, NULL, 8, &h, data, 8, &n), -1);
        ASSERT_EQ(zcl_bech32_decode("a12uel5l", 8, 90, &spec, hrp, 8, NULL, data, 8, &n), -1);
        ASSERT_EQ(zcl_bech32_decode("a12uel5l", 8, 90, &spec, hrp, 8, &h, data, 8, NULL), -1);
        ASSERT_EQ(zcl_bech32_decode(valid_v1[3], strlen(valid_v1[3]), 90,
                  &spec, hrp, 8, &h, data, 8, &n), -4);
    } TEST_END;
    return failures;
}

static int b32_convert_nulls(void)
{
    int failures = 0;
    uint8_t out[2], byte = 0;
    size_t n = 0;
    TEST_CASE("bech32m conversion null contracts") {
        ASSERT_EQ(zcl_bech32_convert_bits(NULL, 1, 8, 5, true, out, 2, &n), -1);
        ASSERT_EQ(zcl_bech32_convert_bits(&byte, 1, 8, 5, true, NULL, 2, &n), -1);
        ASSERT_EQ(zcl_bech32_convert_bits(&byte, 1, 8, 5, true, out, 2, NULL), -1);
        ASSERT_EQ(zcl_bech32_convert_bits(&byte, 0, 8, 5, true, out, 0, &n), 0);
        ASSERT_EQ(n, 0u);
    } TEST_END;
    return failures;
}

static int b32_mutations(zcl_bech32_spec_t spec)
{
    int failures = 0;
    char text[91], changed[91], hrp[16];
    uint8_t data[40] = {0}, decoded[40];
    size_t len = 0, h = 0, n = 0;
    zcl_bech32_spec_t got = 0;
    TEST_CASE("bech32m rejects every single character mutation") {
        ASSERT_EQ(zcl_bech32_encode(spec, "test", 4, data, 40, 90, text, sizeof text, &len), 0);
        for (size_t i = 0; i < len; ++i) {
            memcpy(changed, text, len + 1);
            changed[i] = text[i] == 'q' ? 'p' : 'q';
            int rc = zcl_bech32_decode(changed, len, 90, &got, hrp, sizeof hrp,
                                   &h, decoded, sizeof decoded, &n);
            ASSERT(rc == -2 || rc == -3);
        }
    } TEST_END;
    return failures;
}

static int b32_long_bound(void)
{
    int failures = 0;
    char text[257], hrp[40];
    uint8_t data[69] = {0}, decoded[69];
    size_t len = 0, h = 0, n = 0;
    zcl_bech32_spec_t spec = 0;
    const char *prefix = "zclassiclonghumanreadablepart";
    TEST_CASE("bech32m configurable long encoding and embedded NUL") {
        ASSERT_EQ(zcl_bech32_encode(2, prefix, strlen(prefix), data, 69,
                  256, text, sizeof text, &len), 0);
        ASSERT(len > 90);
        ASSERT_EQ(zcl_bech32_decode(text, len, 0, &spec, hrp, sizeof hrp,
                  &h, decoded, sizeof decoded, &n), -2);
        ASSERT_EQ(zcl_bech32_decode(text, len, 256, &spec, hrp, sizeof hrp,
                  &h, decoded, sizeof decoded, &n), 0);
        text[len - 1] ^= 1;
        int rc = zcl_bech32_decode(text, len, 256, &spec, hrp, sizeof hrp,
                                 &h, decoded, sizeof decoded, &n);
        ASSERT(rc == -2 || rc == -3);
        text[len - 1] ^= 1;
        text[4] = '\0';
        ASSERT_EQ(zcl_bech32_decode(text, len, 256, &spec, hrp, sizeof hrp,
                  &h, decoded, sizeof decoded, &n), -2);
        ASSERT_EQ(zcl_bech32_encode(2, prefix, strlen(prefix), data, 69,
                  0, text, sizeof text, &len), -2);
    } TEST_END;
    return failures;
}

int test_bech32m(void)
{
    int failures = b32_long_bound() + b32_convert() + b32_convert_nulls() + b32_encode_edges() + b32_decode_edges();
    for (size_t i = 0; i < sizeof valid_v1 / sizeof valid_v1[0]; ++i)
        failures += b32_valid(valid_v1[i], 1);
    for (size_t i = 0; i < sizeof valid_m / sizeof valid_m[0]; ++i)
        failures += b32_valid(valid_m[i], 2);
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
        failures += b32_invalid(invalid[i]);
    uint32_t state = 0x23be350u;
    for (unsigned i = 0; i < 400; ++i) {
        size_t len = i < 129 ? i : b32_random(&state) % 129u;
        unsigned seed = b32_random(&state);
        failures += b32_roundtrip(len, seed, 1, "ztest");
        failures += b32_roundtrip(len, seed, 2, "ztest");
    }
    failures += b32_roundtrip(43, 917, 2, "zclassiclonghumanreadablepart");
    failures += b32_mutations(1) + b32_mutations(2);
    return failures;
}
