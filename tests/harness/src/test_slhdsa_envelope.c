/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical PQ envelope framing and fail-closed signature contract. */
#include "test/test_core.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"

static bool env_zero(const uint8_t *bytes, size_t n)
{
    for (size_t i = 0; i < n; ++i) if (bytes[i] != 0) return false;
    return true;
}

static int env_domains(void)
{
    int failures = 0;
    TEST("slhdsa envelope: domain alphabet and length boundaries") {
        char edge[66];
        memset(edge, 'a', 64); edge[64] = '\0';
        ASSERT(zcl_slhdsa_envelope_domain_valid(edge));
        edge[64] = 'a'; edge[65] = '\0';
        ASSERT(!zcl_slhdsa_envelope_domain_valid(edge));
        ASSERT(zcl_slhdsa_envelope_domain_valid("a0._:-z"));
        ASSERT(!zcl_slhdsa_envelope_domain_valid(nullptr));
        ASSERT(!zcl_slhdsa_envelope_domain_valid(""));
        ASSERT(!zcl_slhdsa_envelope_domain_valid("Upper"));
        ASSERT(!zcl_slhdsa_envelope_domain_valid("a/b"));
        ASSERT(!zcl_slhdsa_envelope_domain_valid("a b"));
        ASSERT(!zcl_slhdsa_envelope_domain_valid("\xff"));
        PASS();
    } _test_next:;
    return failures;
}

static int env_domain_controls(void)
{
    int failures = 0;
    TEST("slhdsa envelope: single-byte domain and ASCII controls") {
        ASSERT(zcl_slhdsa_envelope_domain_valid("a"));
        ASSERT(!zcl_slhdsa_envelope_domain_valid("a\n"));
        ASSERT(!zcl_slhdsa_envelope_domain_valid("a\x7f"));
        PASS();
    } _test_next:;
    return failures;
}

static int env_digest_kat(void)
{
    /* Independent OpenSSL SHA3-256 of the specified frame, including the
     * inner SHA3-256(payload). The prefix has 17 bytes followed by NUL. */
    static const uint8_t expected[32] = {
        0x3a,0x9f,0xe7,0xed,0xf5,0x4d,0x6a,0x13,0xa4,0x00,0x3b,0x3d,0x55,0x96,0xcb,0x8a,
        0x55,0x91,0x6d,0xb6,0xc5,0xb9,0xec,0xf0,0xe1,0x18,0xd4,0x81,0x60,0x5e,0x0b,0xf0 };
    static const uint8_t empty[32] = {
        0xff,0xa6,0x99,0x3e,0x4b,0x41,0x58,0x03,0xd0,0x6a,0x62,0x98,0x6e,0x68,0x74,0x7d,
        0x39,0xd4,0x7e,0x48,0x82,0x18,0x30,0x96,0x26,0x84,0x28,0x85,0x10,0x3c,0x97,0x04 };
    int failures = 0;
    TEST("slhdsa envelope: independent framing KATs") {
        uint8_t got[32];
        ASSERT(zcl_slhdsa_envelope_digest(1, "z23.kat", (const uint8_t *)"abc", 3, got));
        ASSERT(memcmp(got, expected, 32) == 0);
        ASSERT(zcl_slhdsa_envelope_digest(2, "z23.kat", nullptr, 0, got));
        ASSERT(memcmp(got, empty, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int env_digest_length_kat(void)
{
    /* OpenSSL SHA3-256 frame KAT: 256 zero bytes exercise le64's second byte. */
    static const uint8_t expected[32] = {
        0xd4,0x53,0xb8,0x9e,0x29,0x3b,0x34,0x94,0x6b,0xfc,0x15,0x6c,0xe5,0xa4,0x97,0x8f,
        0x15,0x5b,0x21,0x7d,0x33,0xa3,0xac,0x99,0x76,0x81,0xc2,0x84,0x1f,0x82,0x7b,0x05 };
    int failures = 0;
    TEST("slhdsa envelope: payload length uses little endian beyond one byte") {
        uint8_t payload[256] = {0}, got[32];
        ASSERT(zcl_slhdsa_envelope_digest(1, "a", payload, sizeof payload, got));
        ASSERT(memcmp(got, expected, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int env_digest_separation(void)
{
    int failures = 0;
    TEST("slhdsa envelope: algorithm, domain and payload boundaries bind") {
        uint8_t a[32], b[32];
        ASSERT(zcl_slhdsa_envelope_digest(1, "a", (const uint8_t *)"bc", 2, a));
        ASSERT(zcl_slhdsa_envelope_digest(1, "ab", (const uint8_t *)"c", 1, b));
        ASSERT(memcmp(a, b, 32) != 0);
        ASSERT(zcl_slhdsa_envelope_digest(2, "a", (const uint8_t *)"bc", 2, b));
        ASSERT(memcmp(a, b, 32) != 0);
        ASSERT(zcl_slhdsa_envelope_digest(1, "a", (const uint8_t *)"bc", 1, b));
        ASSERT(memcmp(a, b, 32) != 0);
        ASSERT(zcl_slhdsa_envelope_digest(1, "b", (const uint8_t *)"bc", 2, b));
        ASSERT(memcmp(a, b, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int env_digest_reject(void)
{
    int failures = 0;
    TEST("slhdsa envelope: digest failures clear output") {
        uint8_t out[32];
        memset(out, 0xa5, sizeof out);
        ASSERT(!zcl_slhdsa_envelope_digest(0, "a", nullptr, 0, out));
        ASSERT(env_zero(out, sizeof out));
        memset(out, 0xa5, sizeof out);
        ASSERT(!zcl_slhdsa_envelope_digest(1, "A", nullptr, 0, out));
        ASSERT(env_zero(out, sizeof out));
        memset(out, 0xa5, sizeof out);
        ASSERT(!zcl_slhdsa_envelope_digest(1, "a", nullptr, 1, out));
        ASSERT(env_zero(out, sizeof out));
        ASSERT(!zcl_slhdsa_envelope_digest(1, "a", nullptr, 0, nullptr));
        PASS();
    } _test_next:;
    return failures;
}

struct env_fixture {
    enum zcl_slhdsa_envelope_alg alg;
    uint8_t pk[64], sk[128], sig[29793];
    size_t pl, kl, sl;
};

static bool env_keygen(struct env_fixture *f, enum zcl_slhdsa_envelope_alg alg)
{
    uint8_t seed[96];
    for (size_t i = 0; i < sizeof seed; ++i) seed[i] = (uint8_t)i;
    f->alg = alg;
    f->pl = zcl_slhdsa_envelope_pk_len(alg);
    f->kl = zcl_slhdsa_envelope_sk_len(alg);
    f->sl = zcl_slhdsa_envelope_sig_len(alg);
    return zcl_slhdsa_keygen_internal((enum zcl_slhdsa_param)alg,
        seed, f->pl / 2 * 3, f->pk, f->pl, f->sk, f->kl) == ZCL_SLHDSA_OK;
}

static int env_verify_negatives(struct env_fixture *f)
{
    int failures = 0;
    TEST("slhdsa envelope: rejects altered signed inputs") {
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "b", nullptr, 0, f->pk, f->pl, f->sig, f->sl));
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", (const uint8_t *)"x", 1, f->pk, f->pl, f->sig, f->sl));
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", nullptr, 0, f->pk, f->pl - 1, f->sig, f->sl));
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", nullptr, 0, f->pk, f->pl, f->sig, f->sl - 1));
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", nullptr, 0, f->pk, f->pl, f->sig, f->sl + 1));
        f->pk[0] ^= 1;
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", nullptr, 0, f->pk, f->pl, f->sig, f->sl));
        f->pk[0] ^= 1; f->sig[f->sl / 2] ^= 1;
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", nullptr, 0, f->pk, f->pl, f->sig, f->sl));
        PASS();
    } _test_next:;
    return failures;
}

static int env_sign_reject(struct env_fixture *f)
{
    int failures = 0;
    TEST("slhdsa envelope: signing failure clears bounded output and length") {
        size_t n = 99;
        memset(f->sig, 0xa5, sizeof f->sig);
        ASSERT(!zcl_slhdsa_envelope_sign(f->alg, "a", nullptr, 0, f->sk, f->kl, f->sig, f->sl - 1, &n));
        ASSERT(n == 0);
        ASSERT(env_zero(f->sig, f->sl - 1));
        ASSERT(f->sig[f->sl - 1] == 0xa5);
        memset(f->sig, 0xa5, sizeof f->sig); n = 99;
        ASSERT(!zcl_slhdsa_envelope_sign(f->alg, "A", nullptr, 0, f->sk, f->kl, f->sig, sizeof f->sig, &n));
        ASSERT(n == 0);
        ASSERT(env_zero(f->sig, f->sl));
        ASSERT(f->sig[f->sl] == 0xa5);
        PASS();
    } _test_next:;
    return failures;
}

static int env_sign_arguments(struct env_fixture *f)
{
    int failures = 0;
    TEST("slhdsa envelope: rejects malformed signing arguments") {
        size_t n = 99;
        ASSERT(!zcl_slhdsa_envelope_sign(f->alg, "a", nullptr, 0, f->sk, f->kl, f->sig, f->sl, nullptr));
        ASSERT(!zcl_slhdsa_envelope_sign(f->alg, "a", nullptr, 0, f->sk, f->kl - 1, f->sig, f->sl, &n));
        ASSERT(n == 0);
        ASSERT(!zcl_slhdsa_envelope_sign(f->alg, "a", nullptr, 1, f->sk, f->kl, f->sig, f->sl, &n));
        ASSERT(!zcl_slhdsa_envelope_sign(f->alg, "a", nullptr, 0, nullptr, f->kl, f->sig, f->sl, &n));
        ASSERT(!zcl_slhdsa_envelope_sign(f->alg, "a", nullptr, 0, f->sk, f->kl, nullptr, f->sl, &n));
        ASSERT(!zcl_slhdsa_envelope_sign(0, "a", nullptr, 0, f->sk, f->kl, f->sig, f->sl, &n));
        ASSERT(!zcl_slhdsa_envelope_verify(0, "a", nullptr, 0, f->pk, f->pl, f->sig, f->sl));
        PASS();
    } _test_next:;
    return failures;
}

static int env_nonempty(struct env_fixture *f)
{
    int failures = 0;
    TEST("slhdsa envelope: binary payload roundtrip and one-bit rejection") {
        uint8_t payload[] = {0, 1, 0xff, 0x80};
        static uint8_t again[ZCL_SLHDSA_MAX_SIGNATURE_SIZE];
        size_t n = 0, again_len = 0;
        enum zcl_slhdsa_envelope_alg other = f->alg == 1 ? 2 : 1;
        ASSERT(zcl_slhdsa_envelope_sign(f->alg, "a", payload, sizeof payload,
            f->sk, f->kl, f->sig, sizeof f->sig, &n));
        ASSERT(n == f->sl);
        ASSERT(zcl_slhdsa_envelope_sign(f->alg, "a", payload, sizeof payload,
            f->sk, f->kl, again, sizeof again, &again_len));
        ASSERT(again_len == n);
        ASSERT(memcmp(again, f->sig, n) == 0);
        ASSERT(zcl_slhdsa_envelope_verify(f->alg, "a", payload, sizeof payload,
            f->pk, f->pl, f->sig, n));
        ASSERT(!zcl_slhdsa_envelope_verify(other, "a", payload, sizeof payload,
            f->pk, f->pl, f->sig, n));
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", nullptr, 1,
            f->pk, f->pl, f->sig, n));
        payload[1] ^= 1;
        ASSERT(!zcl_slhdsa_envelope_verify(f->alg, "a", payload, sizeof payload,
            f->pk, f->pl, f->sig, n));
        PASS();
    } _test_next:;
    return failures;
}

static int env_roundtrip(enum zcl_slhdsa_envelope_alg alg)
{
    static struct env_fixture f;
    int failures = 0;
    TEST("slhdsa envelope: deterministic seeded key and empty payload roundtrip") {
        size_t n = 0;
        uint8_t digest[32];
        ASSERT(env_keygen(&f, alg));
        ASSERT(zcl_slhdsa_envelope_sign(alg, "a", nullptr, 0, f.sk, f.kl, f.sig, sizeof f.sig, &n));
        ASSERT(n == f.sl);
        ASSERT(zcl_slhdsa_envelope_verify(alg, "a", nullptr, 0, f.pk, f.pl, f.sig, n));
        ASSERT(zcl_slhdsa_envelope_digest(alg, "a", nullptr, 0, digest));
        ASSERT(zcl_slhdsa_verify((enum zcl_slhdsa_param)alg, f.pk, f.pl,
            digest, sizeof digest, nullptr, 0, f.sig, n) == ZCL_SLHDSA_OK);
        failures += env_verify_negatives(&f);
        failures += env_sign_reject(&f);
        failures += env_sign_arguments(&f);
        failures += env_nonempty(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int env_sizes(void)
{
    int failures = 0;
    TEST("slhdsa envelope: only supported PQ parameter sizes") {
        ASSERT(zcl_slhdsa_envelope_pk_len(1) == 48);
        ASSERT(zcl_slhdsa_envelope_sk_len(1) == 96);
        ASSERT(zcl_slhdsa_envelope_sig_len(1) == 16224);
        ASSERT(zcl_slhdsa_envelope_pk_len(2) == 64);
        ASSERT(zcl_slhdsa_envelope_sk_len(2) == 128);
        ASSERT(zcl_slhdsa_envelope_sig_len(2) == 29792);
        ASSERT(zcl_slhdsa_envelope_pk_len(0) == 0);
        ASSERT(zcl_slhdsa_envelope_sk_len(0) == 0);
        ASSERT(zcl_slhdsa_envelope_sig_len(0) == 0);
        PASS();
    } _test_next:;
    return failures;
}

int test_slhdsa_envelope(void);
int test_slhdsa_envelope(void)
{
    return env_domains() + env_domain_controls() + env_digest_kat() + env_digest_length_kat() +
        env_digest_separation() +
        env_digest_reject() + env_sizes() +
        env_roundtrip(ZCL_SLHDSA_ENV_SHAKE_192S) +
        env_roundtrip(ZCL_SLHDSA_ENV_SHAKE_256S);
}
