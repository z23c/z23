/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "util/sponge_aead.h"

struct sponge_fixture {
    uint8_t key[32], nonce[24], aad[33], plain[1024], cipher[1056], tag[32];
};

static void sponge_init(struct sponge_fixture *f)
{
    memset(f, 0, sizeof(*f));
    for (size_t i = 0; i < sizeof(f->key); ++i) f->key[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof(f->nonce); ++i) f->nonce[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof(f->aad); ++i) f->aad[i] = (uint8_t)(i + 17);
    for (size_t i = 0; i < sizeof(f->plain); ++i) f->plain[i] = (uint8_t)i;
}

static bool sponge_zero(const uint8_t *p, size_t n)
{
    uint8_t bits = 0;
    for (size_t i = 0; i < n; ++i) bits |= p[i];
    return bits == 0;
}

static int sponge_roundtrip(size_t n)
{
    int failures = 0;
    struct sponge_fixture f;
    uint8_t out[1056];
    sponge_init(&f);
    TEST_CASE("sponge AEAD detached lengths and exact in-place") {
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, f.aad, 33,
                  f.plain, n, f.cipher, f.tag), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, f.aad, 33,
                  f.cipher, n, f.tag, out), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(out, f.plain, n) == 0);
        memcpy(out, f.plain, n);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, f.aad, 33,
                  out, n, out, f.tag), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(out, f.cipher, n) == 0);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, f.aad, 33,
                  out, n, f.tag, out), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(out, f.plain, n) == 0);
    } TEST_END
    return failures;
}

static int sponge_combined(size_t n)
{
    int failures = 0;
    struct sponge_fixture f;
    uint8_t out[1056];
    size_t written = SIZE_MAX, opened = SIZE_MAX;
    sponge_init(&f);
    TEST_CASE("sponge AEAD combined lengths and exact in-place") {
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0,
                  f.plain, n, f.cipher, n + 32, &written), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(written, n + 32);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0,
                  f.cipher, written, out, n, &opened), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(opened, n);
        ASSERT(memcmp(out, f.plain, n) == 0);
        memcpy(out, f.plain, n);
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0,
                  out, n, out, n + 32, &written), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(out, f.cipher, written) == 0);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0,
                  out, written, out, n, &opened), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(out, f.plain, n) == 0);
    } TEST_END
    return failures;
}

static int sponge_mutation(unsigned field, size_t bit)
{
    int failures = 0;
    struct sponge_fixture f;
    uint8_t out[33];
    uint8_t *fields[5];
    sponge_init(&f);
    fields[0] = f.cipher; fields[1] = f.aad; fields[2] = f.nonce;
    fields[3] = f.key; fields[4] = f.tag;
    TEST_CASE("sponge AEAD every input bit authenticates and wipes") {
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, f.aad, 33,
                  f.plain, 33, f.cipher, f.tag), ZCL_SPONGE_AEAD_OK);
        fields[field][bit / 8] ^= (uint8_t)(1u << (bit % 8));
        memset(out, 0xa5, sizeof(out));
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, f.aad, 33,
                  f.cipher, 33, f.tag, out), ZCL_SPONGE_AEAD_ERR_AUTH_FAILED);
        ASSERT(sponge_zero(out, sizeof(out)));
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, f.aad, 33,
                  f.cipher, 33, f.tag, f.cipher), ZCL_SPONGE_AEAD_ERR_AUTH_FAILED);
        ASSERT(sponge_zero(f.cipher, 33));
    } TEST_END
    return failures;
}

static int sponge_combined_failure(void)
{
    int failures = 0;
    struct sponge_fixture f;
    size_t n;
    sponge_init(&f);
    TEST_CASE("sponge AEAD combined in-place authentication wipe") {
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0,
                  f.plain, 33, f.cipher, sizeof(f.cipher), &n), ZCL_SPONGE_AEAD_OK);
        f.cipher[64] ^= 1;
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0,
                  f.cipher, n, f.cipher, 33, &n), ZCL_SPONGE_AEAD_ERR_AUTH_FAILED);
        ASSERT(sponge_zero(f.cipher, 33));
        ASSERT_EQ(n, 0u);
    } TEST_END
    return failures;
}

static int sponge_empty(void)
{
    int failures = 0;
    struct sponge_fixture f;
    size_t n;
    sponge_init(&f);
    TEST_CASE("sponge AEAD NULL means empty only") {
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0,
                  NULL, 0, NULL, f.tag), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, NULL, 0,
                  NULL, 0, f.tag, NULL), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0,
                  NULL, 0, f.cipher, 32, &n), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(n, 32u);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0,
                  f.cipher, n, NULL, 0, &n), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(n, 0u);
    } TEST_END
    return failures;
}

static int sponge_caps(void)
{
    int failures = 0;
    struct sponge_fixture f;
    size_t n = SIZE_MAX;
    sponge_init(&f);
    TEST_CASE("sponge AEAD capacities, overflow and short input") {
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0,
                  f.plain, 33, f.cipher, 64, &n), ZCL_SPONGE_AEAD_ERR_BUFFER_TOO_SMALL);
        ASSERT_EQ(n, 0u);
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0,
                  f.plain, SIZE_MAX, f.cipher, SIZE_MAX, &n), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0,
                  f.cipher, 31, f.plain, sizeof(f.plain), &n), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0,
                  f.plain, 33, f.cipher, 65, &n), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0,
                  f.cipher, 65, f.plain, 32, &n), ZCL_SPONGE_AEAD_ERR_BUFFER_TOO_SMALL);
        ASSERT_EQ(n, 0u);
    } TEST_END
    return failures;
}

static int sponge_nulls(void)
{
    int failures = 0;
    struct sponge_fixture f;
    sponge_init(&f);
    TEST_CASE("sponge AEAD detached invalid NULL arguments") {
        ASSERT_EQ(zcl_sponge_aead_seal(NULL, f.nonce, NULL, 0, f.plain, 1, f.cipher, f.tag), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, NULL, NULL, 0, f.plain, 1, f.cipher, f.tag), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 1, f.plain, 1, f.cipher, f.tag), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, NULL, 1, f.cipher, f.tag), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, f.plain, 1, NULL, f.tag), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, f.plain, 1, f.cipher, NULL), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, NULL, 0, NULL, 1, f.tag, f.plain), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, NULL, 0, f.cipher, 1, f.tag, NULL), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
    } TEST_END
    return failures;
}

static int sponge_overlap(void)
{
    int failures = 0;
    struct sponge_fixture f;
    size_t n;
    sponge_init(&f);
    TEST_CASE("sponge AEAD refuses partial overlap and missing lengths") {
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, f.plain, 33, f.plain + 1, f.tag), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, f.plain + 1, 33, f.plain, f.tag), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, NULL, 0, f.cipher, 33, f.tag, f.cipher + 1), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0, f.plain, 33, f.plain + 1, 65, &n), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0, f.cipher, 65, f.cipher + 1, 33, &n), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0, f.plain, 1, f.cipher, 33, NULL), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0, f.cipher, 33, f.plain, 1, NULL), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
    } TEST_END
    return failures;
}

static int sponge_framing(void)
{
    int failures = 0;
    struct sponge_fixture f;
    uint8_t first[2], second[3], tag[32], out[3];
    sponge_init(&f);
    TEST_CASE("sponge AEAD length framing prevents boundary substitution") {
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, (const uint8_t *)"ab", 2,
                  (const uint8_t *)"cd", 2, first, tag), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, (const uint8_t *)"a", 1,
                  (const uint8_t *)"bcd", 3, second, f.tag), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(tag, f.tag, 32) != 0);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, (const uint8_t *)"a", 1,
                  second, 3, tag, out), ZCL_SPONGE_AEAD_ERR_AUTH_FAILED);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, (const uint8_t *)"ab", 2,
                  first, 2, f.tag, out), ZCL_SPONGE_AEAD_ERR_AUTH_FAILED);
    } TEST_END
    return failures;
}

static int sponge_nonce(void)
{
    int failures = 0;
    struct sponge_fixture f;
    uint8_t ct[33], tag[32];
    sponge_init(&f);
    TEST_CASE("sponge AEAD nonce changes stream; reuse is deterministic, not misuse resistant") {
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, f.plain, 33, f.cipher, f.tag), ZCL_SPONGE_AEAD_OK);
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, f.plain, 33, ct, tag), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(ct, f.cipher, 33) == 0);
        ASSERT(memcmp(tag, f.tag, 32) == 0);
        f.nonce[0] ^= 1;
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, NULL, 0, f.plain, 33, ct, tag), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(ct, f.cipher, 33) != 0);
        ASSERT(memcmp(tag, f.tag, 32) != 0);
    } TEST_END
    return failures;
}

static int sponge_kat(void)
{
    int failures = 0;
    struct sponge_fixture f;
    /* Independent streaming-SHA3 C transcript oracle; no AEAD implementation used. */
    static const uint8_t ct[] = {0xb2,0x80,0xc9,0xbb,0x7f,0xb3,0x06,0xb9,0xc2};
    static const uint8_t tag[] = {
        0xe3,0xda,0xc9,0xda,0x75,0xa4,0xb8,0x94,0x47,0xac,0xb1,0x78,0x91,0x47,0xb7,0xab,
        0x20,0x8c,0x6a,0xda,0x26,0x8e,0xf5,0xfe,0xf7,0xe1,0x31,0x18,0x2f,0xa1,0x1f,0xd7};
    sponge_init(&f);
    TEST_CASE("sponge AEAD fixed transcript known answer") {
        ASSERT_EQ(zcl_sponge_aead_seal(f.key, f.nonce, (const uint8_t *)"aad", 3,
                  (const uint8_t *)"plaintext", 9, f.cipher, f.tag), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(f.cipher, ct, sizeof(ct)) == 0);
        ASSERT(memcmp(f.tag, tag, sizeof(tag)) == 0);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, (const uint8_t *)"aad", 3,
                  ct, sizeof(ct), tag, f.plain), ZCL_SPONGE_AEAD_OK);
        ASSERT(memcmp(f.plain, "plaintext", 9) == 0);
    } TEST_END
    return failures;
}

static int sponge_more_nulls(void)
{
    int failures = 0;
    struct sponge_fixture f;
    size_t n;
    sponge_init(&f);
    TEST_CASE("sponge AEAD open and combined reject NULL required arguments") {
        ASSERT_EQ(zcl_sponge_aead_open(NULL, f.nonce, NULL, 0, f.cipher, 1, f.tag, f.plain), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, NULL, NULL, 0, f.cipher, 1, f.tag, f.plain), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, NULL, 1, f.cipher, 1, f.tag, f.plain), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open(f.key, f.nonce, NULL, 0, f.cipher, 1, NULL, f.plain), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_seal_combined(f.key, f.nonce, NULL, 0, f.plain, 1, NULL, 33, &n), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0, NULL, 33, f.plain, 1, &n), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
        ASSERT_EQ(zcl_sponge_aead_open_combined(f.key, f.nonce, NULL, 0, f.cipher, 33, NULL, 1, &n), ZCL_SPONGE_AEAD_ERR_INVALID_ARG);
    } TEST_END
    return failures;
}

int test_sponge_aead(void)
{
    static const size_t lengths[] = {0,1,31,32,33,135,136,137,1024};
    static const size_t bits[] = {33*8,33*8,24*8,32*8,32*8};
    int failures = sponge_kat() + sponge_empty() + sponge_caps() + sponge_nulls();
    failures += sponge_overlap() + sponge_framing() + sponge_nonce() + sponge_combined_failure();
    failures += sponge_more_nulls();
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        failures += sponge_roundtrip(lengths[i]);
        failures += sponge_combined(lengths[i]);
    }
    for (unsigned field = 0; field < 5; ++field)
        for (size_t bit = 0; bit < bits[field]; ++bit)
            failures += sponge_mutation(field, bit);
    return failures;
}
