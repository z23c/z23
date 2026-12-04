/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Pin SHAKE256 KDF/MAC framing, independent answers and fail-closed bounds. */
#include "test/test_core.h"
#include "util/shake_kdf.h"
#include "crypto/sha256.h"
#include "base/hex.h"

static bool kdf_hex(const uint8_t *bytes, size_t len, const char *want)
{
    char hex[601];
    if (len > 300) return false;
    zcl_hex_encode(bytes, len, hex);
    return !strcmp(hex, want);
}
static int kdf_domains(void)
{
    int failures = 0;
    char domain[66]; memset(domain, 'a', 65); domain[65] = 0;
    TEST_CASE("SHAKE KDF domains enforce exact ASCII grammar and 1..64 bounds") {
        ASSERT(!zcl_shake_kdf_domain_valid(NULL));
        ASSERT(!zcl_shake_kdf_domain_valid(""));
        ASSERT(!zcl_shake_kdf_domain_valid(domain));
        domain[64] = 0;
        ASSERT(zcl_shake_kdf_domain_valid(domain));
        ASSERT(zcl_shake_kdf_domain_valid("a"));
        ASSERT(zcl_shake_kdf_domain_valid("abcdefghijklmnopqrstuvwxyz0123456789._:-"));
        const char *invalid[] = {"A", "a b", "a/b", "a\\b", "a\n", "a\177", "a\200", "a+"};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
            ASSERT(!zcl_shake_kdf_domain_valid(invalid[i]));
    } TEST_END
    return failures;
}
/* Independent oracle: OpenSSL 3.0.13 `dgst -shake256 -xoflen N`, fed exact
 * binary frames by POSIX printf. Prefixes have 19 bytes plus one NUL.
 * The 300-byte output is pinned by its independent SHA256 digest. */
static int kdf_vectors(void)
{
    int failures = 0;
    uint8_t out[300], input[300], digest[32]; memset(input, 'a', sizeof(input));
    TEST_CASE("SHAKE KDF independent empty optional fields, framed and multi-rate-block answers") {
        ASSERT(zcl_shake_kdf_derive("test", (const uint8_t *)"ikm", 3,
            (const uint8_t *)"salt", 4, (const uint8_t *)"info", 4, out, 64));
        ASSERT(kdf_hex(out, 64, "46ad789345d3a7fd6e54183f55ceae9d3353af6aa59a428c484135b2eb9e9cc98"
            "c07985b4c7079ccb63e70815b040fe4b0b7176e0755384a441e62762456430a"));
        ASSERT(zcl_shake_kdf_derive("test", (const uint8_t *)"ikm", 3, NULL, 0, NULL, 0, out, 32));
        ASSERT(kdf_hex(out, 32, "9ab51e8529a4ccf10c44acab78d1df183e5bf0c075968daa23e2bb689b10818d"));
        ASSERT(zcl_shake_kdf_derive("test", input, sizeof(input), NULL, 0, NULL, 0, out, sizeof(out)));
        struct sha256_ctx hash; sha256_init(&hash); sha256_write(&hash, out, sizeof(out)); sha256_finalize(&hash, digest);
        ASSERT(kdf_hex(digest, 32, "42225e6f25ab4891ee98d808b7ed74f3db32cb3920bef16cca43748220fc36ac"));
    } TEST_END
    return failures;
}
static int kdf_separation(void)
{
    int failures = 0;
    uint8_t a[32], b[64];
    TEST_CASE("SHAKE KDF binds domain, span boundaries, field order and requested output length") {
        ASSERT(zcl_shake_kdf_derive("a", (const uint8_t *)"bc", 2, NULL, 0, NULL, 0, a, 32));
        ASSERT(zcl_shake_kdf_derive("ab", (const uint8_t *)"c", 1, NULL, 0, NULL, 0, b, 32));
        ASSERT(memcmp(a, b, 32));
        ASSERT(zcl_shake_kdf_derive("test", (const uint8_t *)"bc", 2, (const uint8_t *)"a", 1, NULL, 0, a, 32));
        ASSERT(zcl_shake_kdf_derive("test", (const uint8_t *)"c", 1, (const uint8_t *)"ab", 2, NULL, 0, b, 32));
        ASSERT(memcmp(a, b, 32));
        ASSERT(zcl_shake_kdf_derive("test", (const uint8_t *)"a", 1, (const uint8_t *)"bc", 2, NULL, 0, b, 32));
        ASSERT(memcmp(a, b, 32));
        ASSERT(zcl_shake_kdf_derive("test", (const uint8_t *)"bc", 2, (const uint8_t *)"a", 1, NULL, 0, b, 64));
        ASSERT(memcmp(a, b, 32));
        ASSERT(zcl_shake_kdf_derive("test", (const uint8_t *)"b", 1, (const uint8_t *)"a", 1, (const uint8_t *)"c", 1, b, 32));
        ASSERT(memcmp(a, b, 32));
    } TEST_END
    return failures;
}
struct kdf_bad_span { const uint8_t *ikm, *salt, *info; size_t ikm_len, salt_len, info_len; };
static int kdf_refusals(void)
{
    int failures = 0;
    uint8_t out[32], zero[32] = {0};
    const uint8_t *ikm = (const uint8_t *)"ikm";
    const struct kdf_bad_span cases[] = {{NULL, NULL, NULL, 1, 0, 0}, {NULL, NULL, NULL, 0, 0, 0},
        {ikm, NULL, NULL, 0, 0, 0}, {ikm, NULL, NULL, 3, 1, 0}, {ikm, NULL, NULL, 3, 0, 1}};
    TEST_CASE("SHAKE KDF invalid pointers and domains wipe caller output") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            const struct kdf_bad_span *c = &cases[i]; memset(out, 0xa5, sizeof(out));
            ASSERT(!zcl_shake_kdf_derive("test", c->ikm, c->ikm_len, c->salt, c->salt_len, c->info, c->info_len, out, sizeof(out)));
            ASSERT(!memcmp(out, zero, sizeof(out)));
        }
        const char *domains[] = {NULL, "", "UPPER"};
        for (size_t i = 0; i < sizeof(domains) / sizeof(domains[0]); ++i) {
            memset(out, 0xa5, sizeof(out));
            ASSERT(!zcl_shake_kdf_derive(domains[i], ikm, 3, NULL, 0, NULL, 0, out, sizeof(out)));
            ASSERT(!memcmp(out, zero, sizeof(out)));
        }
        ASSERT(!zcl_shake_kdf_derive("test", ikm, 3, NULL, 0, NULL, 0, NULL, 1));
        ASSERT(!zcl_shake_kdf_derive("test", ikm, 3, NULL, 0, NULL, 0, NULL, 0));
        ASSERT(!zcl_shake_kdf_derive("test", ikm, 3, NULL, 0, NULL, 0, out, 0));
    } TEST_END
    return failures;
}
static const uint8_t mac_key[] = "0123456789abcdef0123456789abcdef";
static int mac_vectors(void)
{
    int failures = 0;
    uint8_t tag[32], msg[300]; memset(msg, 'a', sizeof(msg));
    TEST_CASE("SHAKE MAC independent answers cover ordinary and multi-block input") {
        ASSERT(zcl_shake_mac_compute("test", mac_key, 32, (const uint8_t *)"message", 7, tag));
        ASSERT(kdf_hex(tag, 32, "0da38ce3a3885c95dcca6faf3eb81bfdbc8236986dd9f7926dd877bccb0c4a88"));
        ASSERT(zcl_shake_mac_verify("test", mac_key, 32, (const uint8_t *)"message", 7, tag));
        ASSERT(zcl_shake_mac_compute("test", mac_key, 32, msg, sizeof(msg), tag));
        ASSERT(kdf_hex(tag, 32, "4315b165eefd5026c03c69e5d0c205100f9131f04f10f69fac45de17e3ef0e9a"));
        ASSERT(zcl_shake_mac_compute("test", mac_key, 16, NULL, 0, tag));
        ASSERT(zcl_shake_mac_verify("test", mac_key, 16, NULL, 0, tag));
    } TEST_END
    return failures;
}
static int mac_authentication(void)
{
    int failures = 0;
    uint8_t key[32], msg[137], tag[32]; memcpy(key, mac_key, 32); memset(msg, 0x61, sizeof(msg));
    TEST_CASE("SHAKE MAC rejects every tag bit, modified key/message/domain and NULL expected tag") {
        ASSERT(zcl_shake_mac_compute("test", key, sizeof(key), msg, sizeof(msg), tag));
        for (size_t i = 0; i < 256; ++i) {
            tag[i / 8] ^= (uint8_t)(1u << (i % 8));
            ASSERT(!zcl_shake_mac_verify("test", key, sizeof(key), msg, sizeof(msg), tag));
            tag[i / 8] ^= (uint8_t)(1u << (i % 8));
        }
        key[31] ^= 1; ASSERT(!zcl_shake_mac_verify("test", key, sizeof(key), msg, sizeof(msg), tag)); key[31] ^= 1;
        msg[136] ^= 1; ASSERT(!zcl_shake_mac_verify("test", key, sizeof(key), msg, sizeof(msg), tag)); msg[136] ^= 1;
        ASSERT(!zcl_shake_mac_verify("uest", key, sizeof(key), msg, sizeof(msg), tag));
        ASSERT(!zcl_shake_mac_verify("test", key, sizeof(key), msg, sizeof(msg) - 1, tag));
        ASSERT(!zcl_shake_mac_verify("test", key, sizeof(key), msg, sizeof(msg), NULL));
        ASSERT(zcl_shake_mac_verify("test", key, sizeof(key), msg, sizeof(msg), tag));
    } TEST_END
    return failures;
}
static int mac_separation(void)
{
    int failures = 0;
    uint8_t first[32], second[32], derived[32];
    TEST_CASE("SHAKE MAC length framing separates ambiguous key/message splits and the KDF primitive") {
        ASSERT(zcl_shake_mac_compute("test", mac_key, 16, mac_key + 16, 16, first));
        ASSERT(zcl_shake_mac_compute("test", mac_key, 17, mac_key + 17, 15, second));
        ASSERT(memcmp(first, second, 32));
        ASSERT(zcl_shake_kdf_derive("test", mac_key, 16, NULL, 0, mac_key + 16, 16, derived, 32));
        ASSERT(memcmp(first, derived, 32));
    } TEST_END
    return failures;
}
struct mac_bad_input { const char *domain; const uint8_t *key, *msg; size_t key_len, msg_len; };
static int mac_refusals(void)
{
    int failures = 0;
    uint8_t tag[32], zero[32] = {0};
    const struct mac_bad_input cases[] = {{"test", mac_key, NULL, 15, 0}, {"test", NULL, NULL, 16, 0},
        {"test", NULL, NULL, 0, 0}, {"test", mac_key, NULL, 32, 1}, {NULL, mac_key, NULL, 32, 0},
        {"", mac_key, NULL, 32, 0}, {"BAD", mac_key, NULL, 32, 0}};
    TEST_CASE("SHAKE MAC key minimum and malformed arguments fail closed and wipe output") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            const struct mac_bad_input *c = &cases[i]; memset(tag, 0xa5, sizeof(tag));
            ASSERT(!zcl_shake_mac_compute(c->domain, c->key, c->key_len, c->msg, c->msg_len, tag));
            ASSERT(!memcmp(tag, zero, sizeof(tag)));
            ASSERT(!zcl_shake_mac_verify(c->domain, c->key, c->key_len, c->msg, c->msg_len, tag));
        }
        ASSERT(!zcl_shake_mac_compute("test", mac_key, 32, NULL, 0, NULL));
    } TEST_END
    return failures;
}
static int kdf_alias_bounds(void)
{
    int failures = 0;
    uint8_t input[32], expected[32], overlap[32];
    memset(input, 0x61, sizeof(input));
    memcpy(overlap, input, sizeof(input));
    TEST_CASE("SHAKE output aliasing preserves input and zero capacity is untouched") {
        ASSERT(zcl_shake_kdf_derive("test", input, 32, input, 32, input, 32, expected, 32));
        ASSERT(zcl_shake_kdf_derive("test", overlap, 32, overlap, 32, overlap, 32, overlap, 32));
        ASSERT(!memcmp(expected, overlap, sizeof(expected)));
        ASSERT(!zcl_shake_kdf_derive("test", input, 32, NULL, 0, NULL, 0, overlap, 0));
        ASSERT(!memcmp(expected, overlap, sizeof(expected)));
        ASSERT(zcl_shake_mac_compute("test", input, 32, input, 32, expected));
        memcpy(overlap, input, sizeof(input));
        ASSERT(zcl_shake_mac_compute("test", overlap, 32, overlap, 32, overlap));
        ASSERT(!memcmp(expected, overlap, sizeof(expected)));
    } TEST_END
    return failures;
}

int test_shake_kdf(void);
int test_shake_kdf(void)
{
    return kdf_alias_bounds() + kdf_domains() + kdf_vectors() + kdf_separation() + kdf_refusals() +
        mac_vectors() + mac_authentication() + mac_separation() + mac_refusals();
}
