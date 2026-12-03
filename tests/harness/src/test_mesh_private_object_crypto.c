/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Adversarial acceptance for private-object chunk encryption. */

#include "test/test_core.h"

#include "base/cleanse.h"
#include "crypto/curve25519.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "platform/rng.h"
#include "session/mesh_private_object_crypto.h"

#include <string.h>

static void chunk_test_fill(uint8_t out[32], uint8_t first)
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(first + i);
}

static bool chunk_test_offer(
    struct mesh_private_object_offer_v1 *offer, uint8_t source_secret[32],
    uint8_t target_secret[32], uint8_t online_seed[32],
    uint8_t grant_nonce[32])
{
    memset(offer, 0, sizeof(*offer));
    chunk_test_fill(source_secret, 0x11);
    chunk_test_fill(target_secret, 0x31);
    chunk_test_fill(online_seed, 0x51);
    chunk_test_fill(grant_nonce, 0x71);
    uint8_t ignored_secret[32];
    if (!curve25519_scalarmult_base(
            offer->ephemeral_x25519_pubkey, source_secret) ||
        !curve25519_scalarmult_base(
            offer->target_noise_static, target_secret))
        return false;
    offer->version = MESH_PRIVATE_OBJECT_PROTO_VERSION;
    chunk_test_fill(offer->network_genesis, 0x01);
    chunk_test_fill(offer->pairing_id, 0x21);
    chunk_test_fill(offer->grant_id, 0x41);
    chunk_test_fill(offer->source_master_pubkey, 0x61);
    chunk_test_fill(offer->source_noise_static, 0x81);
    ed25519_keypair(offer->source_online_pubkey, ignored_secret, online_seed);
    memset(ignored_secret, 0, sizeof(ignored_secret));
    chunk_test_fill(offer->target_master_pubkey, 0xa1);
    chunk_test_fill(offer->transcript_hash, 0xc1);
    offer->connection_generation = 9;
    offer->pairing_revocation_generation = 3;
    chunk_test_fill(offer->plaintext_root, 0xe1);
    offer->object_size_bytes =
        2u * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES;
    offer->chunk_size = MESH_PRIVATE_OBJECT_CHUNK_BYTES;
    offer->chunk_count = 2;
    offer->ciphertext_size_bytes =
        offer->object_size_bytes +
        offer->chunk_count * MESH_PRIVATE_OBJECT_TAG_BYTES;
    offer->issued_unix = UINT64_C(1800000000);
    offer->expires_unix = offer->issued_unix + 60;
    offer->deny_mask = MESH_PRIVATE_OBJECT_DENY_REQUIRED;
    return true;
}

static int chunk_roundtrip(void)
{
    int failures = 0;
    TEST_CASE("private object chunks round-trip with independent AEAD") {
        struct mesh_private_object_offer_v1 offer;
        uint8_t source_secret[32], target_secret[32], online_seed[32];
        uint8_t grant_nonce[32], context_before[32], context_after[32];
        ASSERT(chunk_test_offer(&offer, source_secret, target_secret,
                                online_seed, grant_nonce));
        ASSERT_EQ(mesh_private_object_offer_key_context_v1(
                      &offer, context_before),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        uint8_t plain[MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES];
        uint8_t opened[sizeof(plain)];
        uint8_t sealed[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        for (size_t i = 0; i < sizeof(plain); i++)
            plain[i] = (uint8_t)(i * 29u + 7u);
        size_t sealed_len = 0, opened_len = 0;
        ASSERT_EQ(mesh_private_object_chunk_seal_v1(
                      &offer, source_secret, 0, plain, sizeof(plain),
                      sealed, sizeof(sealed), &sealed_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(sealed_len, MESH_PRIVATE_OBJECT_CHUNK_BYTES);
        ASSERT(memcmp(sealed, plain, sizeof(plain)) != 0);
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, target_secret, 0, sealed, sealed_len,
                      opened, sizeof(opened), &opened_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(opened_len, sizeof(plain));
        ASSERT(memcmp(opened, plain, sizeof(plain)) == 0);

        sha3_256(sealed, sealed_len, offer.ciphertext_root);
        ASSERT_EQ(mesh_private_object_offer_request_id_v1_derive(
                      &offer, grant_nonce, offer.request_id),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT_EQ(mesh_private_object_offer_v1_sign(&offer, online_seed),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT_EQ(mesh_private_object_offer_key_context_v1(
                      &offer, context_after),
                  MESH_PRIVATE_OBJECT_PROTO_OK);
        ASSERT(memcmp(context_before, context_after, 32) == 0);
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, target_secret, 0, sealed, sealed_len,
                      opened, sizeof(opened), &opened_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
    } TEST_END
    return failures;
}

static int chunk_refusals(void)
{
    int failures = 0;
    TEST_CASE("private object chunks reject wrong key, index, size, and tag") {
        struct mesh_private_object_offer_v1 offer;
        uint8_t source_secret[32], target_secret[32], online_seed[32];
        uint8_t grant_nonce[32], wrong_secret[32];
        ASSERT(chunk_test_offer(&offer, source_secret, target_secret,
                                online_seed, grant_nonce));
        uint8_t plain[MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES] = {0};
        uint8_t opened[sizeof(plain)], sealed[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        size_t sealed_len = 0, opened_len = 0;
        ASSERT_EQ(mesh_private_object_chunk_seal_v1(
                      &offer, source_secret, 0, plain, sizeof(plain), sealed,
                      sizeof(sealed), &sealed_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        chunk_test_fill(wrong_secret, 0x91);
        ASSERT_EQ(mesh_private_object_chunk_seal_v1(
                      &offer, wrong_secret, 0, plain, sizeof(plain), sealed,
                      sizeof(sealed), &sealed_len),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, wrong_secret, 0, sealed, sizeof(sealed), opened,
                      sizeof(opened), &opened_len),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, target_secret, 2, sealed, sizeof(sealed), opened,
                      sizeof(opened), &opened_len),
                  MESH_PRIVATE_OBJECT_CHUNK_INDEX);
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, target_secret, 0, sealed, sizeof(sealed) - 1,
                      opened, sizeof(opened), &opened_len),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);

        ASSERT_EQ(mesh_private_object_chunk_seal_v1(
                      &offer, source_secret, 0, plain, sizeof(plain), sealed,
                      sizeof(sealed), &sealed_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        sealed[sealed_len - 1] ^= 1;
        memset(opened, 0xa5, sizeof(opened));
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, target_secret, 0, sealed, sealed_len, opened,
                      sizeof(opened), &opened_len),
                  MESH_PRIVATE_OBJECT_CHUNK_AUTH);
        ASSERT_EQ(opened_len, 0);
        for (size_t i = 0; i < sizeof(opened); i++)
            ASSERT_EQ(opened[i], 0);
    } TEST_END
    return failures;
}

static int chunk_geometry(void)
{
    int failures = 0;
    TEST_CASE("private object last-chunk geometry is canonical") {
        struct mesh_private_object_offer_v1 offer;
        uint8_t source_secret[32], target_secret[32], online_seed[32];
        uint8_t grant_nonce[32];
        ASSERT(chunk_test_offer(&offer, source_secret, target_secret,
                                online_seed, grant_nonce));
        offer.object_size_bytes =
            MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES + 7u;
        offer.chunk_count = 2;
        offer.ciphertext_size_bytes =
            offer.object_size_bytes + 2u * MESH_PRIVATE_OBJECT_TAG_BYTES;
        uint32_t plain_len = 0, sealed_len = 0;
        ASSERT_EQ(mesh_private_object_chunk_shape_v1(
                      &offer, 0, &plain_len, &sealed_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(plain_len, MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES);
        ASSERT_EQ(sealed_len, MESH_PRIVATE_OBJECT_CHUNK_BYTES);
        ASSERT_EQ(mesh_private_object_chunk_shape_v1(
                      &offer, 1, &plain_len, &sealed_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(plain_len, 7);
        ASSERT_EQ(sealed_len, 7 + MESH_PRIVATE_OBJECT_TAG_BYTES);
        offer.ciphertext_size_bytes--;
        ASSERT_EQ(mesh_private_object_chunk_shape_v1(
                      &offer, 0, &plain_len, &sealed_len),
                  MESH_PRIVATE_OBJECT_CHUNK_OFFER);
    } TEST_END
    return failures;
}

static bool hash_test_all_byte(const uint8_t *buf, size_t len, uint8_t val)
{
    for (size_t i = 0; i < len; i++)
        if (buf[i] != val)
            return false;
    return true;
}

static bool hash_test_fail_rng(void *self, uint8_t *out, size_t len)
{
    (void)self;
    (void)out;
    (void)len;
    return false;
}

static bool hash_test_zero_rng(void *self, uint8_t *out, size_t len)
{
    (void)self;
    memset(out, 0, len);
    return true;
}

static void hash_test_zero_ecc_offer(
    struct mesh_private_object_offer_v1 *offer, uint64_t object_size_bytes,
    uint32_t chunk_count)
{
    memset(offer, 0, sizeof(*offer));
    offer->version = MESH_PRIVATE_OBJECT_PROTO_VERSION;
    chunk_test_fill(offer->network_genesis, 0x05);
    chunk_test_fill(offer->pairing_id, 0x25);
    chunk_test_fill(offer->source_master_pubkey, 0x45);
    chunk_test_fill(offer->target_master_pubkey, 0x65);
    chunk_test_fill(offer->plaintext_root, 0x85);
    /* Deliberately leave all legacy ECC fields zeroed. */
    offer->connection_generation = 4;
    offer->object_size_bytes = object_size_bytes;
    offer->chunk_size = MESH_PRIVATE_OBJECT_CHUNK_BYTES;
    offer->chunk_count = chunk_count;
    offer->ciphertext_size_bytes =
        object_size_bytes + (uint64_t)chunk_count * MESH_PRIVATE_OBJECT_TAG_BYTES;
    offer->issued_unix = UINT64_C(1800000100);
    offer->expires_unix = offer->issued_unix + 120;
    offer->deny_mask = MESH_PRIVATE_OBJECT_DENY_REQUIRED;
}

static int chunk_hash_roundtrip_and_swap(void)
{
    int failures = 0;
    uint8_t psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES] = {0};
    uint8_t salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES] = {0};
    TEST_CASE("strong hash-PSK 512-bit chunks round-trip with zero ECC/lattice") {
        struct mesh_private_object_offer_v1 offer;
        hash_test_zero_ecc_offer(
            &offer, 2u * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES, 2);
        uint32_t p0 = 0, s0 = 0, lp = 0, ls = 0;
        ASSERT_EQ(mesh_private_object_chunk_shape_hash_v1(&offer, 0, &p0, &s0),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(p0, MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES);
        ASSERT_EQ(s0, MESH_PRIVATE_OBJECT_CHUNK_BYTES);
        /* Legacy X25519 shape refuses zeroed ephemeral key; hash shape accepts. */
        ASSERT_EQ(mesh_private_object_chunk_shape_v1(&offer, 0, &lp, &ls),
                  MESH_PRIVATE_OBJECT_CHUNK_OFFER);

        ASSERT_EQ(mesh_private_object_hash_psk_generate(psk),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(mesh_private_object_hash_salt_generate(salt),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);

        uint8_t plain[MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES];
        uint8_t sealed0[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        uint8_t sealed1[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        uint8_t opened[sizeof(plain)];
        for (size_t i = 0; i < sizeof(plain); i++)
            plain[i] = (uint8_t)(i * 19u + 5u);
        size_t slen0 = 0, slen1 = 0, olen = 0;

        mesh_private_object_crypto_policy_set(
            MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY);
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 0, plain, sizeof(plain),
                      sealed0, sizeof(sealed0), &slen0),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 1, plain, sizeof(plain),
                      sealed1, sizeof(sealed1), &slen1),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(slen0, MESH_PRIVATE_OBJECT_CHUNK_BYTES);
        ASSERT_EQ(slen1, MESH_PRIVATE_OBJECT_CHUNK_BYTES);
        ASSERT(memcmp(sealed0, plain, sizeof(plain)) != 0);
        ASSERT(memcmp(sealed0, sealed1, sizeof(sealed0)) != 0);

        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, salt, 0, sealed0, slen0,
                      opened, sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(olen, sizeof(plain));
        ASSERT(memcmp(opened, plain, sizeof(plain)) == 0);

        /* Swapping equal-sized chunks across indices must fail AUTH + cleanse. */
        memset(opened, 0xa5, sizeof(opened));
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, salt, 1, sealed0, slen0,
                      opened, sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_AUTH);
        ASSERT_EQ(olen, 0u);
        ASSERT(hash_test_all_byte(opened, sizeof(opened), 0));

        /* Trailing non-full chunk geometry + round-trip. */
        hash_test_zero_ecc_offer(
            &offer, MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES + 23u, 2);
        uint8_t tail_p[23], tail_s[23 + MESH_PRIVATE_OBJECT_TAG_BYTES], tail_o[23];
        memset(tail_p, 0x6b, sizeof(tail_p));
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 1, tail_p, sizeof(tail_p),
                      tail_s, sizeof(tail_s), &slen1),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(slen1, sizeof(tail_s));
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, salt, 1, tail_s, slen1,
                      tail_o, sizeof(tail_o), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(olen, sizeof(tail_p));
        ASSERT(memcmp(tail_o, tail_p, sizeof(tail_p)) == 0);
    } TEST_END
    mesh_private_object_crypto_policy_set(MESH_PRIVATE_OBJECT_CRYPTO_COMPAT);
    memory_cleanse(psk, sizeof(psk));
    memory_cleanse(salt, sizeof(salt));
    return failures;
}

static int chunk_hash_policy_enforcement(void)
{
    int failures = 0;
    TEST_CASE("HASH_PQ_ONLY blocks legacy X25519 and clamps unknown values") {
        struct mesh_private_object_offer_v1 offer;
        uint8_t src[32], dst[32], online[32], nonce[32];
        ASSERT(chunk_test_offer(&offer, src, dst, online, nonce));
        uint8_t plain[MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES] = {0x42};
        uint8_t sealed[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        uint8_t opened[sizeof(plain)];
        size_t slen = 0, olen = 0;

        ASSERT_EQ(mesh_private_object_crypto_policy_get(),
                  MESH_PRIVATE_OBJECT_CRYPTO_COMPAT);
        ASSERT_EQ(mesh_private_object_chunk_seal_v1(
                      &offer, src, 0, plain, sizeof(plain), sealed,
                      sizeof(sealed), &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);

        mesh_private_object_crypto_policy_set(
            MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY);
        ASSERT_EQ(mesh_private_object_crypto_policy_get(),
                  MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY);
        uint8_t sentinel[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        memset(sentinel, 0xa5, sizeof(sentinel));
        size_t out_n = 777;
        ASSERT_EQ(mesh_private_object_chunk_seal_v1(
                      &offer, src, 0, plain, sizeof(plain), sentinel,
                      sizeof(sentinel), &out_n),
                  MESH_PRIVATE_OBJECT_CHUNK_POLICY);
        ASSERT_EQ(out_n, 0u);
        ASSERT(hash_test_all_byte(sentinel, sizeof(sentinel), 0xa5));

        memset(opened, 0xa5, sizeof(opened));
        olen = 777;
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, dst, 0, sealed, slen, opened,
                      sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_POLICY);
        ASSERT_EQ(olen, 0u);
        ASSERT(hash_test_all_byte(opened, sizeof(opened), 0xa5));

        mesh_private_object_crypto_policy_set(
            (enum mesh_private_object_crypto_policy)77);
        ASSERT_EQ(mesh_private_object_crypto_policy_get(),
                  MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY);
        mesh_private_object_crypto_policy_set(
            (enum mesh_private_object_crypto_policy)-1);
        ASSERT_EQ(mesh_private_object_crypto_policy_get(),
                  MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY);
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, dst, 0, sealed, slen, opened,
                      sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_POLICY);

        mesh_private_object_crypto_policy_set(MESH_PRIVATE_OBJECT_CRYPTO_COMPAT);
        ASSERT_EQ(mesh_private_object_chunk_open_v1(
                      &offer, dst, 0, sealed, slen, opened,
                      sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT(memcmp(opened, plain, sizeof(plain)) == 0);
    } TEST_END
    mesh_private_object_crypto_policy_set(MESH_PRIVATE_OBJECT_CRYPTO_COMPAT);
    return failures;
}

static int chunk_hash_tamper_and_zero_keys(void)
{
    int failures = 0;
    uint8_t psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES] = {0};
    uint8_t bad_psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES] = {0};
    uint8_t zero_psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES] = {0};
    uint8_t salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES] = {0};
    uint8_t bad_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES] = {0};
    uint8_t zero_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES] = {0};
    TEST_CASE("strong hash-PSK rejects wrong/zero keys, salt, offer, and tag") {
        struct mesh_private_object_offer_v1 offer;
        hash_test_zero_ecc_offer(&offer, 64, 1);
        ASSERT_EQ(mesh_private_object_hash_psk_generate(psk),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(mesh_private_object_hash_salt_generate(salt),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        uint8_t plain[64], sealed[64 + MESH_PRIVATE_OBJECT_TAG_BYTES], opened[64];
        for (size_t i = 0; i < sizeof(plain); i++)
            plain[i] = (uint8_t)(0x20u + i);
        size_t slen = 0, olen = 0;

        /* All-zero PSK or salt refused fail-closed. */
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, zero_psk, salt, 0, plain, sizeof(plain),
                      sealed, sizeof(sealed), &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, zero_salt, 0, plain, sizeof(plain),
                      sealed, sizeof(sealed), &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);

        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 0, plain, sizeof(plain),
                      sealed, sizeof(sealed), &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);

        /* Wrong 512-bit PSK -> AUTH + cleanse. */
        memcpy(bad_psk, psk, sizeof(bad_psk));
        bad_psk[63] ^= 1u;
        memset(opened, 0xa5, sizeof(opened));
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, bad_psk, salt, 0, sealed, slen,
                      opened, sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_AUTH);
        ASSERT_EQ(olen, 0u);
        ASSERT(hash_test_all_byte(opened, sizeof(opened), 0));

        /* Wrong 256-bit salt -> AUTH + cleanse. */
        memcpy(bad_salt, salt, sizeof(bad_salt));
        bad_salt[31] ^= 1u;
        memset(opened, 0xa5, sizeof(opened));
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, bad_salt, 0, sealed, slen,
                      opened, sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_AUTH);
        ASSERT(hash_test_all_byte(opened, sizeof(opened), 0));

        /* Tampered offer context -> AUTH + cleanse. */
        struct mesh_private_object_offer_v1 bad_offer = offer;
        bad_offer.pairing_id[0] ^= 1u;
        memset(opened, 0xa5, sizeof(opened));
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &bad_offer, psk, salt, 0, sealed, slen,
                      opened, sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_AUTH);
        ASSERT(hash_test_all_byte(opened, sizeof(opened), 0));

        /* Tampered ciphertext/tag -> AUTH + cleanse. */
        sealed[slen - 1] ^= 1u;
        memset(opened, 0xa5, sizeof(opened));
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, salt, 0, sealed, slen,
                      opened, sizeof(opened), &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_AUTH);
        ASSERT(hash_test_all_byte(opened, sizeof(opened), 0));
    } TEST_END
    memory_cleanse(psk, sizeof(psk));
    memory_cleanse(bad_psk, sizeof(bad_psk));
    memory_cleanse(salt, sizeof(salt));
    memory_cleanse(bad_salt, sizeof(bad_salt));
    return failures;
}

static int chunk_hash_validation_overlap_and_rng(void)
{
    int failures = 0;
    uint8_t psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES];
    uint8_t salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES];
    TEST_CASE("strong hash-PSK checks NULL, overlap, length alias, and RNG fail") {
        struct mesh_private_object_offer_v1 offer;
        hash_test_zero_ecc_offer(&offer, 32, 1);
        uint32_t p = 0, s = 0;
        ASSERT_EQ(mesh_private_object_chunk_shape_hash_v1(NULL, 0, &p, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_NULL);
        ASSERT_EQ(mesh_private_object_chunk_shape_hash_v1(&offer, 0, &p, &p),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_shape_hash_v1(&offer, 1, &p, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_INDEX);
        ASSERT_EQ(mesh_private_object_hash_psk_generate(NULL),
                  MESH_PRIVATE_OBJECT_CHUNK_NULL);
        ASSERT_EQ(mesh_private_object_hash_salt_generate(NULL),
                  MESH_PRIVATE_OBJECT_CHUNK_NULL);

        ASSERT_EQ(mesh_private_object_hash_psk_generate(psk),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(mesh_private_object_hash_salt_generate(salt),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);

        alignas(size_t) uint8_t arena[32 + 32 + MESH_PRIVATE_OBJECT_TAG_BYTES];
        memset(arena, 0x5c, 32);
        size_t slen = 0, olen = 0;
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      NULL, psk, salt, 0, arena, 32, arena + 32, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_NULL);
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 0, arena, 31, arena + 32, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 0, arena, 32, arena + 31, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        /* Length-output aliasing input or output must be refused cleanly. */
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 0, arena, 32, arena + 32, 48,
                      (size_t *)(void *)arena),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        /* Adjacent non-overlapping plaintext[0..32) and sealed[32..80) succeed. */
        ASSERT_EQ(mesh_private_object_chunk_seal_hash_v1(
                      &offer, psk, salt, 0, arena, 32, arena + 32, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(slen, 48u);
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, salt, 0, arena + 32, 48, arena + 1, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, salt, 0, arena + 32, 48, arena, 32,
                      (size_t *)(void *)(arena + 32)),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_open_hash_v1(
                      &offer, psk, salt, 0, arena + 32, 48, arena, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(olen, 32u);
        ASSERT(hash_test_all_byte(arena, 32, 0x5c));

        /* Failing RNG and all-zero RNG both fail closed and cleanse outputs. */
        static const rng_iface_t fail_rng = { .fill = hash_test_fail_rng, .self = NULL };
        static const rng_iface_t zero_rng = { .fill = hash_test_zero_rng, .self = NULL };
        memset(psk, 0xa5, sizeof(psk));
        memset(salt, 0xa5, sizeof(salt));
        rng_set_default(&fail_rng);
        ASSERT_EQ(mesh_private_object_hash_psk_generate(psk),
                  MESH_PRIVATE_OBJECT_CHUNK_RNG);
        ASSERT(hash_test_all_byte(psk, sizeof(psk), 0));
        ASSERT_EQ(mesh_private_object_hash_salt_generate(salt),
                  MESH_PRIVATE_OBJECT_CHUNK_RNG);
        ASSERT(hash_test_all_byte(salt, sizeof(salt), 0));
        rng_set_default(&zero_rng);
        ASSERT_EQ(mesh_private_object_hash_psk_generate(psk),
                  MESH_PRIVATE_OBJECT_CHUNK_RNG);
        ASSERT_EQ(mesh_private_object_hash_salt_generate(salt),
                  MESH_PRIVATE_OBJECT_CHUNK_RNG);
    } TEST_END
    rng_reset_default();
    memory_cleanse(psk, sizeof(psk));
    memory_cleanse(salt, sizeof(salt));
    return failures;
}

static int chunk_v2_roundtrip(void)
{
    int failures = 0;
    TEST_CASE("v2 chunks accept 32 through 64 byte PSKs and canonical tails") {
        struct mesh_private_object_offer_v1 offer;
        hash_test_zero_ecc_offer(
            &offer, 2u * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES + 23u, 3);
        uint8_t psk[64], salt[32];
        memset(psk, 0x71, sizeof(psk));
        memset(salt, 0x39, sizeof(salt));
        uint8_t plain[MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES];
        uint8_t sealed[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        uint8_t opened[sizeof(plain)];
        memset(plain, 0x6b, sizeof(plain));
        mesh_private_object_crypto_policy_set(
            MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY);
        for (size_t key_len = 32; key_len <= sizeof(psk); key_len++) {
            for (uint32_t index = 0; index < 3; index++) {
                uint32_t p = 0, s = 0;
                size_t slen = 777, olen = 777;
                ASSERT_EQ(mesh_private_object_chunk_shape_v2(
                              &offer, index, &p, &s),
                          MESH_PRIVATE_OBJECT_CHUNK_OK);
                ASSERT_EQ(p, index == 2 ? 23u : sizeof(plain));
                ASSERT_EQ(s, p + MESH_PRIVATE_OBJECT_TAG_BYTES);
                ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                              &offer, psk, key_len, salt, index, plain, p,
                              sealed, sizeof(sealed), &slen),
                          MESH_PRIVATE_OBJECT_CHUNK_OK);
                ASSERT_EQ(slen, s);
                ASSERT(memcmp(sealed, plain, p) != 0);
                memset(opened, 0xa5, sizeof(opened));
                ASSERT_EQ(mesh_private_object_chunk_open_v2(
                              &offer, psk, key_len, salt, index, sealed, slen,
                              opened, sizeof(opened), &olen),
                          MESH_PRIVATE_OBJECT_CHUNK_OK);
                ASSERT_EQ(olen, p);
                ASSERT(memcmp(opened, plain, p) == 0);
                ASSERT(hash_test_all_byte(opened + p, sizeof(opened) - p, 0xa5));
            }
        }
    } TEST_END
    mesh_private_object_crypto_policy_set(MESH_PRIVATE_OBJECT_CRYPTO_COMPAT);
    return failures;
}

static int chunk_v2_tamper(void)
{
    int failures = 0;
    TEST_CASE("v2 authenticates ciphertext, tag, PSK length, index and metadata") {
        struct mesh_private_object_offer_v1 offer;
        hash_test_zero_ecc_offer(
            &offer, 2u * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES, 2);
        uint8_t psk[64], salt[32];
        memset(psk, 0x71, sizeof(psk));
        memset(salt, 0x39, sizeof(salt));
        uint8_t plain[MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES] = {0x42};
        uint8_t sealed[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
        uint8_t opened[sizeof(plain) + 8];
        size_t slen = 0, olen = 0;
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, sizeof(psk), salt, 0, plain, sizeof(plain),
                      sealed, sizeof(sealed), &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        /* Every mutation keeps valid geometry so refusal must authenticate. */
        const size_t offsets[] = {
            offsetof(struct mesh_private_object_offer_v1, network_genesis),
            offsetof(struct mesh_private_object_offer_v1, pairing_id),
            offsetof(struct mesh_private_object_offer_v1, source_master_pubkey),
            offsetof(struct mesh_private_object_offer_v1, target_master_pubkey),
            offsetof(struct mesh_private_object_offer_v1, plaintext_root),
            offsetof(struct mesh_private_object_offer_v1, grant_id),
            offsetof(struct mesh_private_object_offer_v1, connection_generation),
            offsetof(struct mesh_private_object_offer_v1, pairing_revocation_generation),
            offsetof(struct mesh_private_object_offer_v1, issued_unix),
            offsetof(struct mesh_private_object_offer_v1, expires_unix),
            offsetof(struct mesh_private_object_offer_v1, source_online_pubkey),
            offsetof(struct mesh_private_object_offer_v1, transcript_hash),
        };
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            struct mesh_private_object_offer_v1 changed = offer;
            ((uint8_t *)(void *)&changed)[offsets[i]] ^= 1u;
            memset(opened, 0xa5, sizeof(opened));
            olen = 777;
            ASSERT_EQ(mesh_private_object_chunk_open_v2(
                          &changed, psk, sizeof(psk), salt, 0, sealed, slen,
                          opened, sizeof(opened), &olen),
                      MESH_PRIVATE_OBJECT_CHUNK_AUTH);
            ASSERT_EQ(olen, 0u);
            ASSERT(hash_test_all_byte(opened, sizeof(plain), 0));
            ASSERT(hash_test_all_byte(opened + sizeof(plain), 8, 0xa5));
        }
        for (unsigned mutation = 0; mutation < 6; mutation++) {
            uint8_t changed_psk[64], changed_salt[32];
            uint8_t changed_sealed[sizeof(sealed)];
            memcpy(changed_psk, psk, sizeof(psk));
            memcpy(changed_salt, salt, sizeof(salt));
            memcpy(changed_sealed, sealed, sizeof(sealed));
            changed_psk[63] ^= mutation == 0;
            changed_salt[31] ^= mutation == 1;
            changed_sealed[0] ^= mutation == 2;
            changed_sealed[slen - 1] ^= mutation == 3;
            memset(opened, 0xa5, sizeof(opened));
            olen = 777;
            ASSERT_EQ(mesh_private_object_chunk_open_v2(
                          &offer, changed_psk, mutation == 5 ? 32u : 64u,
                          changed_salt, mutation == 4 ? 1u : 0u,
                          changed_sealed, slen, opened, sizeof(opened), &olen),
                      MESH_PRIVATE_OBJECT_CHUNK_AUTH);
            ASSERT_EQ(olen, 0u);
            ASSERT(hash_test_all_byte(opened, sizeof(plain), 0));
            ASSERT(hash_test_all_byte(opened + sizeof(plain), 8, 0xa5));
        }
    } TEST_END
    return failures;
}

static int chunk_v2_validation(void)
{
    int failures = 0;
    TEST_CASE("v2 refuses zero secrets, invalid lengths, geometry and capacities") {
        struct mesh_private_object_offer_v1 offer;
        hash_test_zero_ecc_offer(&offer, 32, 1);
        uint8_t psk[65], salt[32], zero[64] = {0};
        uint8_t plain[32] = {0x42}, sealed[48], opened[32];
        memset(psk, 0x71, sizeof(psk));
        memset(salt, 0x39, sizeof(salt));
        size_t slen = 777, olen = 777;
        const size_t bad_lengths[] = {0, 1, 31, 65, SIZE_MAX};
        for (size_t i = 0; i < sizeof(bad_lengths) / sizeof(bad_lengths[0]); i++) {
            ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                          &offer, psk, bad_lengths[i], salt, 0, plain, 32,
                          sealed, sizeof(sealed), &slen),
                      MESH_PRIVATE_OBJECT_CHUNK_SIZE);
            ASSERT_EQ(slen, 0u);
            ASSERT_EQ(mesh_private_object_chunk_open_v2(
                          &offer, psk, bad_lengths[i], salt, 0, sealed, 48,
                          opened, sizeof(opened), &olen),
                      MESH_PRIVATE_OBJECT_CHUNK_SIZE);
            ASSERT_EQ(olen, 0u);
        }
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, zero, 32, salt, 0, plain, 32, sealed, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, zero, 0, plain, 32, sealed, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, zero, 64, salt, 0, sealed, 48, opened, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, zero, 0, sealed, 48, opened, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, salt, 0, plain, 31, sealed, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, salt, 0, plain, 32, sealed, 47, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, salt, 0, sealed, 47, opened, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, salt, 0, sealed, 48, opened, 31, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, salt, 0, plain, 32, sealed, SIZE_MAX, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, salt, 0, sealed, 48, opened, SIZE_MAX, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_SIZE);
        uint32_t p = 777, s = 777;
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(&offer, 1, &p, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_INDEX);
        ASSERT_EQ(p, 0u);
        ASSERT_EQ(s, 0u);
        offer.ciphertext_size_bytes--;
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(&offer, 0, &p, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_OFFER);
        offer.ciphertext_size_bytes++;
        offer.object_size_bytes = 0;
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(&offer, 0, &p, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_OFFER);
    } TEST_END
    return failures;
}

static int chunk_v2_null_and_overlap(void)
{
    int failures = 0;
    TEST_CASE("v2 rejects NULL and overlapping input, secret and length buffers") {
        struct mesh_private_object_offer_v1 offer;
        hash_test_zero_ecc_offer(&offer, 32, 1);
        uint8_t psk[64], salt[32];
        memset(psk, 0x71, sizeof(psk));
        memset(salt, 0x39, sizeof(salt));
        alignas(size_t) uint8_t arena[80];
        memset(arena, 0x5c, sizeof(arena));
        size_t slen = 0, olen = 0;
        uint32_t p = 0, s = 0;
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(NULL, 0, &p, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_NULL);
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(&offer, 0, NULL, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_NULL);
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(&offer, 0, &p, NULL),
                  MESH_PRIVATE_OBJECT_CHUNK_NULL);
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(&offer, 0, &p, &p),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_shape_v2(
                      &offer, 0, &offer.chunk_count, &s),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        const struct {
            const struct mesh_private_object_offer_v1 *offer;
            const uint8_t *psk;
            const uint8_t *salt;
            uint8_t *input;
            uint8_t *output;
            size_t *length;
        } missing[] = {
            {NULL, psk, salt, arena, arena + 32, &slen},
            {&offer, NULL, salt, arena, arena + 32, &slen},
            {&offer, psk, NULL, arena, arena + 32, &slen},
            {&offer, psk, salt, NULL, arena + 32, &slen},
            {&offer, psk, salt, arena, NULL, &slen},
            {&offer, psk, salt, arena, arena + 32, NULL},
        };
        for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); i++) {
            ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                          missing[i].offer, missing[i].psk, 32,
                          missing[i].salt, 0, missing[i].input, 32,
                          missing[i].output, 48, missing[i].length),
                      MESH_PRIVATE_OBJECT_CHUNK_NULL);
            ASSERT_EQ(mesh_private_object_chunk_open_v2(
                          missing[i].offer, missing[i].psk, 32,
                          missing[i].salt, 0, missing[i].output, 48,
                          missing[i].input, 32, missing[i].length),
                      MESH_PRIVATE_OBJECT_CHUNK_NULL);
        }
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, salt, 0, arena, 32,
                      arena + 31, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 64, salt, 0, arena, 32, psk, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, salt, 0, arena, 32, arena + 32, 48,
                      (size_t *)(void *)arena),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, salt, 0, arena, 32, arena + 32, 48,
                      (size_t *)(void *)(arena + 32)),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_seal_v2(
                      &offer, psk, 32, salt, 0, arena, 32,
                      arena + 32, 48, &slen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, salt, 0, arena + 32, slen,
                      arena + 1, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, salt, 0, arena + 32, slen,
                      salt, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, salt, 0, arena + 32, slen, arena, 32,
                      (size_t *)(void *)(arena + 32)),
                  MESH_PRIVATE_OBJECT_CHUNK_OVERLAP);
        ASSERT_EQ(mesh_private_object_chunk_open_v2(
                      &offer, psk, 32, salt, 0, arena + 32, slen,
                      arena, 32, &olen),
                  MESH_PRIVATE_OBJECT_CHUNK_OK);
        ASSERT_EQ(olen, 32u);
        ASSERT(hash_test_all_byte(arena, 32, 0x5c));
    } TEST_END
    return failures;
}

int test_mesh_private_object_crypto(void)
{
    int failures = 0;
    failures += chunk_roundtrip();
    failures += chunk_refusals();
    failures += chunk_geometry();
    failures += chunk_hash_roundtrip_and_swap();
    failures += chunk_hash_policy_enforcement();
    failures += chunk_hash_tamper_and_zero_keys();
    failures += chunk_hash_validation_overlap_and_rng();
    failures += chunk_v2_roundtrip();
    failures += chunk_v2_tamper();
    failures += chunk_v2_validation();
    failures += chunk_v2_null_and_overlap();
    return failures;
}
