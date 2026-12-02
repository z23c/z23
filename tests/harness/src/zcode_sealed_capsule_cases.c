/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Unit and adversarial tests for hybrid post-quantum sealed P2P
 *          capsules (X25519 + ML-KEM-768 + HKDF-SHA3-256 + ChaCha20-Poly1305
 *          + outer Ed25519 signature + CAS blob persistence). */

#include "test/test_core.h"

#include "crypto/common.h"
#include "crypto/curve25519.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "vcs/package_store.h"
#include "vcs/zcode_sealed_capsule.h"

#include <stdio.h>
#include <string.h>

struct zsc_rng {
    uint8_t state[32];
    uint64_t ctr;
};

static bool zsc_rng_fill(void *ctx, uint8_t *out, size_t len)
{
    struct zsc_rng *r = ctx;
    size_t pos = 0;
    while (pos < len) {
        uint8_t ctr_le[8], block[32];
        WriteLE64(ctr_le, r->ctr++);
        struct sha3_256_ctx h;
        sha3_256_init(&h);
        sha3_256_write(&h, r->state, sizeof(r->state));
        sha3_256_write(&h, ctr_le, sizeof(ctr_le));
        sha3_256_finalize(&h, block);
        size_t take = len - pos < sizeof(block) ? len - pos : sizeof(block);
        memcpy(out + pos, block, take);
        pos += take;
    }
    return true;
}

static bool zsc_contains_bytes(const uint8_t *hay, size_t hay_len,
                               const char *needle, size_t nlen)
{
    if (nlen == 0 || hay_len < nlen)
        return false;
    for (size_t i = 0; i + nlen <= hay_len; i++)
        if (memcmp(hay + i, needle, nlen) == 0)
            return true;
    return false;
}

static bool zsc_make_recipient(struct zsc_rng *rng,
                               struct vcs_zcode_capsule_recipient_priv *priv,
                               struct vcs_zcode_capsule_recipient_pub *pub)
{
    memset(priv, 0, sizeof(*priv));
    memset(pub, 0, sizeof(*pub));
    if (!zsc_rng_fill(rng, priv->x25519_sec, 32u) ||
        !curve25519_scalarmult_base(priv->x25519_pub, priv->x25519_sec) ||
        zcl_mlkem768_keygen(zsc_rng_fill, rng, priv->mlkem_ek,
                            priv->mlkem_dk) != ZCL_MLKEM_OK)
        return false;
    memcpy(pub->x25519_pub, priv->x25519_pub, 32u);
    memcpy(pub->mlkem_ek, priv->mlkem_ek, sizeof(pub->mlkem_ek));
    return true;
}

static int zsc_case_roundtrip_and_cas(void)
{
    int failures = 0;
    TEST_CASE("zcode_sealed_capsule: hybrid X25519+ML-KEM-768 seal, relay-blind verify, CAS open") {
        struct zsc_rng rng = { .state = { 0x42, 0x19, 0x77 }, .ctr = 1 };
        uint8_t sender_seed[32], sender_sec[32], sender_pub[32];
        ASSERT(zsc_rng_fill(&rng, sender_seed, 32u));
        ed25519_keypair(sender_pub, sender_sec, sender_seed);

        struct vcs_zcode_capsule_recipient_priv bob_priv, carol_priv;
        struct vcs_zcode_capsule_recipient_pub bob_pub, carol_pub;
        ASSERT(zsc_make_recipient(&rng, &bob_priv, &bob_pub));
        ASSERT(zsc_make_recipient(&rng, &carol_priv, &carol_pub));

        static const char secret_patch[] =
            "--- a/contexts/commons/modules/vcs/src/zcode_tu_dag.c\n"
            "+++ b/contexts/commons/modules/vcs/src/zcode_tu_dag.c\n"
            "@@ -1 +1 @@\n-old\n+new-confidential-c23-patch\n";
        const size_t pt_len = sizeof(secret_patch) - 1u;
        const int64_t created = 1796200000;
        const int64_t expires = created + 3600;
        const int64_t now = created + 120;

        uint8_t wire[VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE];
        size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_sealed_capsule_seal(
                      zsc_rng_fill, &rng, VCS_ZCODE_CAPSULE_PATCH,
                      created, expires, sender_sec, sender_pub, &bob_pub,
                      (const uint8_t *)secret_patch, pt_len,
                      wire, sizeof(wire), &wire_len),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(wire_len,
                  VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES + pt_len);

        /* Ciphertext must not contain plaintext bytes. */
        ASSERT(!zsc_contains_bytes(wire, wire_len, "confidential-c23", 16));

        /* Relay-blind outer verification succeeds with zero decryption keys. */
        struct vcs_zcode_capsule_meta_v1 outer;
        ASSERT_EQ(vcs_zcode_sealed_capsule_verify_outer(wire, wire_len, now,
                                                        &outer),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(outer.payload_kind, VCS_ZCODE_CAPSULE_PATCH);
        ASSERT_EQ(outer.plaintext_len, (uint32_t)pt_len);
        ASSERT(memcmp(outer.sender_ed25519_pub, sender_pub, 32u) == 0);

        /* Store in CAS blob store and open as Bob. */
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "zcode_sealed_capsule", "cas");
        struct vcs_package_store *store = vcs_package_store_open(
            dir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
        ASSERT(store != NULL);
        uint8_t blob_root[32];
        struct vcs_zcode_capsule_meta_v1 put_meta, open_meta;
        ASSERT_EQ(vcs_zcode_sealed_capsule_put(store, wire, wire_len, now,
                                               blob_root, &put_meta),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT(memcmp(put_meta.capsule_root, outer.capsule_root, 32u) == 0);

        uint8_t opened[VCS_ZCODE_SEALED_CAPSULE_MAX_PLAINTEXT];
        size_t opened_len = 0;
        ASSERT_EQ(vcs_zcode_sealed_capsule_get_and_open(
                      store, blob_root, now, &bob_priv, sender_pub, &open_meta,
                      opened, sizeof(opened), &opened_len),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(opened_len, pt_len);
        ASSERT(memcmp(opened, secret_patch, pt_len) == 0);

        /* Carol (different X25519 + ML-KEM keys) is refused. */
        ASSERT_EQ(vcs_zcode_sealed_capsule_get_and_open(
                      store, blob_root, now, &carol_priv, sender_pub,
                      &open_meta, opened, sizeof(opened), &opened_len),
                  VCS_ZCODE_CAPSULE_RECIPIENT_MISMATCH);
        ASSERT_EQ(opened_len, 0u);

        vcs_package_store_close(store);
        test_rm_rf_recursive(dir);
    } TEST_END
    return failures;
}

static int zsc_case_adversarial_tamper_and_expiry(void)
{
    int failures = 0;
    TEST_CASE("zcode_sealed_capsule: forged sig, tampered ML-KEM/AEAD/AAD, expiry, wrong sender refused") {
        struct zsc_rng rng = { .state = { 0x99, 0xaa, 0xbb }, .ctr = 7 };
        uint8_t s_seed[32], s_sec[32], s_pub[32], o_seed[32], o_sec[32], o_pub[32];
        ASSERT(zsc_rng_fill(&rng, s_seed, 32u));
        ASSERT(zsc_rng_fill(&rng, o_seed, 32u));
        ed25519_keypair(s_pub, s_sec, s_seed);
        ed25519_keypair(o_pub, o_sec, o_seed);

        struct vcs_zcode_capsule_recipient_priv bob_priv;
        struct vcs_zcode_capsule_recipient_pub bob_pub;
        ASSERT(zsc_make_recipient(&rng, &bob_priv, &bob_pub));

        static const uint8_t msg[] = "private-review-finding-payload";
        const int64_t created = 1796200000;
        const int64_t expires = created + 300;
        uint8_t wire[VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE];
        size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_sealed_capsule_seal(
                      zsc_rng_fill, &rng, VCS_ZCODE_CAPSULE_REVIEW_FINDINGS,
                      created, expires, s_sec, s_pub, &bob_pub,
                      msg, sizeof(msg) - 1u, wire, sizeof(wire), &wire_len),
                  VCS_ZCODE_CAPSULE_OK);

        uint8_t out[128];
        size_t out_len = 0;

        /* Expired or not-yet-valid timestamp refuses. */
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      wire, wire_len, expires + 1, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_EXPIRED);
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      wire, wire_len, created - 1, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_EXPIRED);

        /* Wrong expected sender pubkey refuses. */
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      wire, wire_len, created + 10, &bob_priv, o_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_BAD_SIGNATURE);

        /* Flipping 1 bit in outer signature refuses before KEM/AEAD. */
        uint8_t bad[VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE];
        memcpy(bad, wire, wire_len);
        bad[wire_len - 1u] ^= 0x01u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_verify_outer(bad, wire_len,
                                                        created + 10, NULL),
                  VCS_ZCODE_CAPSULE_BAD_SIGNATURE);

        /* Re-signing after flipping 1 bit in ML-KEM-768 ciphertext triggers
         * implicit rejection -> different HKDF key -> AEAD AUTH_FAILED! */
        memcpy(bad, wire, wire_len);
        bad[200] ^= 0x80u; /* inside mlkem_ciphertext[160..1248] */
        size_t signed_len = wire_len - 64u;
        uint8_t sig_digest[32];
        struct sha3_256_ctx h;
        sha3_256_init(&h);
        sha3_256_write(&h, (const uint8_t *)"zcl.zcode.sealed_capsule.sig.v1",
                       31u);
        sha3_256_write(&h, bad, signed_len);
        sha3_256_finalize(&h, sig_digest);
        ed25519_sign(bad + signed_len, sig_digest, sizeof(sig_digest),
                     s_sec, s_pub);
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      bad, wire_len, created + 10, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_AUTH_FAILED);
        ASSERT_EQ(out_len, 0u);

        /* Low-order X25519 public key (0x01, 0x00...) rejected by x25519_safe. */
        struct vcs_zcode_capsule_recipient_pub low_order = bob_pub;
        memset(low_order.x25519_pub, 0, 32u);
        low_order.x25519_pub[0] = 0x01u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_seal(
                      zsc_rng_fill, &rng, VCS_ZCODE_CAPSULE_PATCH,
                      created, expires, s_sec, s_pub, &low_order,
                      msg, sizeof(msg) - 1u, bad, sizeof(bad), &out_len),
                  VCS_ZCODE_CAPSULE_CRYPTO_FAILED);
        ASSERT_STR_EQ(vcs_zcode_capsule_result_string(VCS_ZCODE_CAPSULE_OK),
                      "ok");
        ASSERT_STR_EQ(
            vcs_zcode_capsule_result_string(VCS_ZCODE_CAPSULE_AUTH_FAILED),
            "auth-failed");
        ASSERT_STR_EQ(
            vcs_zcode_capsule_result_string((enum vcs_zcode_capsule_result)99),
            "unknown");
    } TEST_END
    return failures;
}

static void zsc_resign_wire(uint8_t *wire, size_t wire_len,
                            const uint8_t s_sec[32], const uint8_t s_pub[32])
{
    size_t signed_len = wire_len - 64u;
    uint8_t sig_digest[32];
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    sha3_256_write(&h, (const uint8_t *)"zcl.zcode.sealed_capsule.sig.v1",
                   31u);
    sha3_256_write(&h, wire, signed_len);
    sha3_256_finalize(&h, sig_digest);
    ed25519_sign(wire + signed_len, sig_digest, sizeof(sig_digest),
                 s_sec, s_pub);
}

static int zsc_case_hardening_edges(void)
{
    int failures = 0;
    TEST_CASE("zcode_sealed_capsule: small-order key, AAD/tag tamper, 0/4096B, wipe") {
        struct zsc_rng rng = { .state = { 0x61, 0x71, 0x81 }, .ctr = 11 };
        uint8_t s_seed[32], s_pub[32], s_sec[32];
        ASSERT(zsc_rng_fill(&rng, s_seed, 32u));
        ed25519_keypair(s_pub, s_sec, s_seed);
        struct vcs_zcode_capsule_recipient_pub bob_pub;
        struct vcs_zcode_capsule_recipient_priv bob_priv;
        ASSERT(zsc_make_recipient(&rng, &bob_priv, &bob_pub));

        const int64_t created = 1796202000;
        const int64_t expires = created + 120;
        uint8_t wire[VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE];
        uint8_t bad[VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE];
        uint8_t max_msg[VCS_ZCODE_SEALED_CAPSULE_MAX_PLAINTEXT];
        uint8_t out[VCS_ZCODE_SEALED_CAPSULE_MAX_PLAINTEXT];
        for (size_t i = 0; i < sizeof(max_msg); i++)
            max_msg[i] = (uint8_t)(i * 13u + 7u);

        /* Zero-length and max-length (4096 B) round-trip. */
        size_t wire_len = 0, out_len = 99u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_seal(
                      zsc_rng_fill, &rng, VCS_ZCODE_CAPSULE_TU_RECEIPT,
                      created, expires, s_sec, s_pub, &bob_pub,
                      NULL, 0u, wire, sizeof(wire), &wire_len),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(wire_len, VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES);
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      wire, wire_len, created, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(out_len, 0u);

        ASSERT_EQ(vcs_zcode_sealed_capsule_seal(
                      zsc_rng_fill, &rng, VCS_ZCODE_CAPSULE_PATCH,
                      created, expires, s_sec, s_pub, &bob_pub,
                      max_msg, sizeof(max_msg), wire, sizeof(wire), &wire_len),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(wire_len, VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE);
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      wire, wire_len, expires, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(out_len, sizeof(max_msg));
        ASSERT(memcmp(out, max_msg, sizeof(max_msg)) == 0);

        /* Non-positive now_unix refused fail-closed, wiping prior output. */
        struct vcs_zcode_capsule_meta_v1 meta;
        memset(&meta, 0xEE, sizeof(meta));
        memset(out, 0xCC, 64u);
        out_len = 42u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      wire, wire_len, 0, &bob_priv, s_pub, &meta,
                      out, 64u, &out_len),
                  VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(out_len, 0u);
        ASSERT_EQ(out[0], 0u);
        ASSERT_EQ(meta.plaintext_len, 0u);
        ASSERT_EQ(vcs_zcode_sealed_capsule_verify_outer(wire, wire_len, -5, &meta),
                  VCS_ZCODE_CAPSULE_BAD_INPUT);

        /* Small-order Ed25519 identity pubkey (01 00..00) with R=identity, S=0
         * MUST be rejected at both verify_outer and seal boundaries. */
        memcpy(bad, wire, wire_len);
        memset(bad + 32, 0, 32u);
        bad[32] = 0x01u;
        memset(bad + wire_len - 64u, 0, 64u);
        bad[wire_len - 64u] = 0x01u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_verify_outer(
                      bad, wire_len, created + 1, NULL),
                  VCS_ZCODE_CAPSULE_BAD_WIRE);
        uint8_t id_pub[32] = {0x01u};
        ASSERT_EQ(vcs_zcode_sealed_capsule_seal(
                      zsc_rng_fill, &rng, VCS_ZCODE_CAPSULE_PATCH,
                      created, expires, s_sec, id_pub, &bob_pub,
                      max_msg, 16u, bad, sizeof(bad), &out_len),
                  VCS_ZCODE_CAPSULE_BAD_INPUT);

        /* Non-KEM AAD tamper (flip kind byte 6, re-sign) -> AUTH_FAILED. */
        memcpy(bad, wire, wire_len);
        bad[6] = (uint8_t)VCS_ZCODE_CAPSULE_REVIEW_FINDINGS;
        zsc_resign_wire(bad, wire_len, s_sec, s_pub);
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      bad, wire_len, created + 1, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_AUTH_FAILED);
        ASSERT_EQ(out_len, 0u);

        /* Ciphertext tamper (flip AEAD ciphertext byte, re-sign) -> AUTH_FAILED. */
        memcpy(bad, wire, wire_len);
        bad[VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES + 10u] ^= 0x04u;
        zsc_resign_wire(bad, wire_len, s_sec, s_pub);
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      bad, wire_len, created + 1, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_AUTH_FAILED);
        ASSERT_EQ(out_len, 0u);

        /* Poly1305 tag tamper (flip last tag byte, re-sign) -> AUTH_FAILED. */
        memcpy(bad, wire, wire_len);
        bad[wire_len - 65u] ^= 0x01u;
        zsc_resign_wire(bad, wire_len, s_sec, s_pub);
        ASSERT_EQ(vcs_zcode_sealed_capsule_open(
                      bad, wire_len, created + 1, &bob_priv, s_pub, NULL,
                      out, sizeof(out), &out_len),
                  VCS_ZCODE_CAPSULE_AUTH_FAILED);
        ASSERT_EQ(out_len, 0u);

        /* CAS miss wipes entire plaintext buffer, meta, and plaintext_len_out. */
        char store_dir[512];
        test_make_tmpdir(store_dir, sizeof(store_dir),
                         "zcode_sealed_capsule", "wipe");
        struct vcs_package_store *store = vcs_package_store_open(
            store_dir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
        ASSERT(store != NULL);
        uint8_t missing[32], zero64[64];
        struct vcs_zcode_capsule_meta_v1 zero_meta;
        memset(missing, 0xDE, sizeof(missing));
        memset(zero64, 0, sizeof(zero64));
        memset(&zero_meta, 0, sizeof(zero_meta));
        memset(out, 0xAA, 64u);
        memset(&meta, 0xBB, sizeof(meta));
        out_len = 55u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_get_and_open(
                      store, missing, created + 1, &bob_priv, s_pub, &meta,
                      out, 64u, &out_len),
                  VCS_ZCODE_CAPSULE_STORE_ERROR);
        ASSERT_EQ(out_len, 0u);
        ASSERT(memcmp(out, zero64, 64u) == 0);
        ASSERT(memcmp(&meta, &zero_meta, sizeof(meta)) == 0);
        vcs_package_store_close(store);
        test_rm_rf_recursive(store_dir);
    } TEST_END
    return failures;
}

int test_zcode_sealed_capsule_cases(void)
{
    int failures = 0;
    failures += zsc_case_roundtrip_and_cas();
    failures += zsc_case_adversarial_tamper_and_expiry();
    failures += zsc_case_hardening_edges();
    return failures;
}
