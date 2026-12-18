/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Unit and adversarial tests for hybrid post-quantum sealed P2P
 *          capsules (X25519 + ML-KEM-768 + HKDF-SHA3-256 + ChaCha20-Poly1305
 *          + outer Ed25519 signature + CAS blob persistence). */

#include "test/test_core.h"

#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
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

struct zsc_pq_fixture {
    struct vcs_zcode_sealed_capsule_pq capsule;
    uint8_t sk[96];
    uint8_t wire[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES + 1u];
};

static int zsc_pq_roundtrip(struct zsc_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("sealed PQ: deterministic FIPS 205 envelope and canonical ID") {
        uint8_t second[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES], id[32], got[32];
        size_t len = 71;
        struct vcs_zcode_sealed_capsule_pq parsed;
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            second, sizeof(second), &len), VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(len, sizeof(second));
        ASSERT(memcmp(second, f->wire, len) == 0);
        ASSERT(memcmp(second, "ZCSP\1\0\1\0", 8) == 0);
        ASSERT(memcmp(second + 8, f->capsule.source_root, 32) == 0);
        ASSERT(memcmp(second + 40, f->capsule.recipe_root, 32) == 0);
        ASSERT(memcmp(second + 72, f->capsule.policy_root, 32) == 0);
        ASSERT(memcmp(second + 104, f->capsule.artifact_root, 32) == 0);
        ASSERT_EQ(ReadLE64(second + 136), f->capsule.sealed_at_unix);
        ASSERT_EQ(ReadLE32(second + 144), f->capsule.flags);
        ASSERT(memcmp(second + 148, f->capsule.sealer_pk, 48) == 0);
        ASSERT(zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.zcode.sealed_capsule.pq.v1", second, 196,
            f->capsule.sealer_pk, 48, second + 196, 16224));
        ASSERT(!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.zcode.sealed_capsule.id.v1", second, 196,
            f->capsule.sealer_pk, 48, second + 196, 16224));
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(second, len,
            f->capsule.sealer_pk, &parsed), VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(second, len,
            NULL, NULL), VCS_ZCODE_CAPSULE_OK);
        ASSERT(vcs_zcode_sealed_capsule_pq_digest(&parsed, id));
        struct sha3_256_ctx h;
        static const char domain[] = "z23.zcode.sealed_capsule.id.v1";
        sha3_256_init(&h);
        sha3_256_write(&h, (const uint8_t *)domain, sizeof(domain) - 1u);
        sha3_256_write(&h, second, 196);
        sha3_256_finalize(&h, got);
        ASSERT(memcmp(id, got, 32) == 0);
        ASSERT(vcs_zcode_sealed_capsule_pq_digest(&f->capsule, got));
        ASSERT(memcmp(id, got, 32) == 0);
        parsed.sealed_at_unix ^= 1u;
        ASSERT(vcs_zcode_sealed_capsule_pq_digest(&parsed, got));
        ASSERT(memcmp(id, got, 32) != 0);
    } TEST_END
    return failures;
}

static int zsc_pq_tamper(struct zsc_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("sealed PQ: every field and signature region authenticated") {
        static const size_t offsets[] = {0, 4, 6, 8, 40, 72, 104, 136,
            144, 148, 195, 196, 220, 4096, 16419};
        struct vcs_zcode_sealed_capsule_pq parsed, before;
        uint8_t wire[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES + 1u];
        memset(&before, 0xa5, sizeof(before));
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
            memcpy(wire, f->wire, sizeof(wire));
            wire[offsets[i]] ^= 1u;
            parsed = before;
            ASSERT(vcs_zcode_sealed_capsule_pq_verify(wire,
                sizeof(wire) - 1u, NULL, &parsed) != VCS_ZCODE_CAPSULE_OK);
            ASSERT(memcmp(&parsed, &before, sizeof(parsed)) == 0);
        }
        const size_t lengths[] = {0, 195, 196, 16419, 16421, SIZE_MAX};
        for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
            parsed = before;
            ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(f->wire,
                lengths[i], NULL, &parsed), VCS_ZCODE_CAPSULE_BAD_WIRE);
            ASSERT(memcmp(&parsed, &before, sizeof(parsed)) == 0);
        }
        uint8_t wrong[48];
        memcpy(wrong, f->capsule.sealer_pk, 48);
        wrong[47] ^= 1u;
        parsed = before;
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(f->wire, 16420,
            wrong, &parsed), VCS_ZCODE_CAPSULE_BAD_SIGNATURE);
        ASSERT(memcmp(&parsed, &before, sizeof(parsed)) == 0);
    } TEST_END
    return failures;
}

static int zsc_pq_fields(struct zsc_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("sealed PQ: noncanonical fields leave all outputs untouched") {
        uint8_t out[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES], before[sizeof(out)];
        uint8_t id[32], sentinel[32];
        uint8_t malformed[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES];
        memset(before, 0x5a, sizeof(before));
        memset(sentinel, 0xc3, sizeof(sentinel));
        for (unsigned i = 0; i < 6; ++i) {
            struct vcs_zcode_sealed_capsule_pq bad = f->capsule;
            uint8_t *roots[] = {bad.source_root, bad.recipe_root,
                bad.policy_root, bad.artifact_root, bad.sealer_pk};
            if (i < 5) memset(roots[i], 0, i == 4 ? 48 : 32);
            else bad.flags |= 8u;
            memcpy(out, before, sizeof(out));
            memcpy(id, sentinel, sizeof(id));
            size_t len = 0x1234;
            ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&bad, f->sk,
                out, sizeof(out), &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
            ASSERT_EQ(len, 0x1234u);
            ASSERT(memcmp(out, before, sizeof(out)) == 0);
            ASSERT(!vcs_zcode_sealed_capsule_pq_digest(&bad, id));
            ASSERT(memcmp(id, sentinel, 32) == 0);
            memcpy(malformed, f->wire, sizeof(malformed));
            const size_t offsets[] = {8, 40, 72, 104, 148};
            if (i < 5) memset(malformed + offsets[i], 0, i == 4 ? 48 : 32);
            else WriteLE32(malformed + 144, 8u);
            ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(malformed,
                sizeof(malformed), NULL, NULL), VCS_ZCODE_CAPSULE_BAD_WIRE);
        }
        struct vcs_zcode_sealed_capsule_pq edge = f->capsule;
        edge.flags = 0;
        edge.sealed_at_unix = 0;
        ASSERT(vcs_zcode_sealed_capsule_pq_digest(&edge, id));
        edge.flags = VCS_ZCODE_CAPSULE_PQ_KNOWN_FLAGS;
        edge.sealed_at_unix = UINT64_MAX;
        ASSERT(vcs_zcode_sealed_capsule_pq_digest(&edge, id));
    } TEST_END
    return failures;
}

static int zsc_pq_bad_key(struct zsc_pq_fixture *f)
{
    uint8_t bad_sk[96];
    int failures = 0;
    TEST_CASE("sealed PQ: key binding and self verification precede publication") {
        uint8_t out[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES], before[sizeof(out)];
        memset(before, 0x91, sizeof(before));
        memcpy(out, before, sizeof(out));
        size_t len = 777;
        memcpy(bad_sk, f->sk, sizeof(bad_sk));
        bad_sk[95] ^= 1u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, bad_sk,
            out, sizeof(out), &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(len, 777u);
        ASSERT(memcmp(out, before, sizeof(out)) == 0);
        memcpy(bad_sk, f->sk, sizeof(bad_sk));
        bad_sk[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, bad_sk,
            out, sizeof(out), &len), VCS_ZCODE_CAPSULE_CRYPTO_FAILED);
        ASSERT_EQ(len, 777u);
        ASSERT(memcmp(out, before, sizeof(out)) == 0);
    } TEST_END
    memory_cleanse(bad_sk, sizeof(bad_sk));
    return failures;
}

static int zsc_pq_arguments(struct zsc_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("sealed PQ: null, capacity and alias refusal") {
        alignas(size_t) uint8_t out[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES];
        size_t len = 61;
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(NULL, f->sk,
            out, sizeof(out), &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, NULL,
            out, sizeof(out), &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            NULL, sizeof(out), &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            out, sizeof(out), NULL), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            out, sizeof(out) - 1u, &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            out, SIZE_MAX, &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            out, sizeof(out), (size_t *)(void *)out), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            (uint8_t *)&f->capsule, sizeof(out), &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            f->sk, sizeof(out), &len), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(NULL, 16420,
            NULL, NULL), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(f->wire, 16420,
            f->wire + 148, NULL), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(f->wire, 16420,
            NULL, (struct vcs_zcode_sealed_capsule_pq *)(void *)f->wire),
            VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_verify(f->wire, 16420,
            f->capsule.sealer_pk, &f->capsule), VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT(!vcs_zcode_sealed_capsule_pq_digest(NULL, out));
        ASSERT(!vcs_zcode_sealed_capsule_pq_digest(&f->capsule, NULL));
        ASSERT(!vcs_zcode_sealed_capsule_pq_digest(&f->capsule,
            f->capsule.source_root));
        ASSERT_EQ(len, 61u);
    } TEST_END
    return failures;
}

static int zsc_pq_input_aliases(struct zsc_pq_fixture *f)
{
    int failures = 0;
    TEST_CASE("sealed PQ: all signing input and length pairs are disjoint") {
        alignas(size_t) uint8_t out[VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES];
        size_t len = 13;
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule,
            (const uint8_t *)&f->capsule, out, sizeof(out), &len),
            VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            out, sizeof(out), (size_t *)(void *)&f->capsule),
            VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            out, sizeof(out), (size_t *)(void *)f->sk),
            VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f->capsule, f->sk,
            out, sizeof(out), (size_t *)(void *)(out + (sizeof(out) / alignof(size_t) - 1u) * alignof(size_t))),
            VCS_ZCODE_CAPSULE_BAD_INPUT);
        ASSERT_EQ(len, 13u);
    } TEST_END
    return failures;
}

static int zsc_pq_suite(void)
{
    int failures = 0;
    struct zsc_pq_fixture f = {0};
    TEST_CASE("sealed PQ: SHAKE-192s fixture generation and signing") {
        struct zsc_rng rng = {.state = {0x36, 0x64}, .ctr = 1};
        memset(f.capsule.source_root, 1, 32);
        memset(f.capsule.recipe_root, 2, 32);
        memset(f.capsule.policy_root, 3, 32);
        memset(f.capsule.artifact_root, 4, 32);
        f.capsule.sealed_at_unix = UINT64_C(0x0102030405060708);
        f.capsule.flags = VCS_ZCODE_CAPSULE_PQ_KNOWN_FLAGS;
        ASSERT_EQ(zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, zsc_rng_fill,
            &rng, f.capsule.sealer_pk, 48, f.sk, 96), ZCL_SLHDSA_OK);
        size_t len = 0;
        ASSERT_EQ(vcs_zcode_sealed_capsule_pq_sign(&f.capsule, f.sk,
            f.wire, sizeof(f.wire), &len), VCS_ZCODE_CAPSULE_OK);
        ASSERT_EQ(len, VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES);
        failures += zsc_pq_roundtrip(&f);
        failures += zsc_pq_tamper(&f);
        failures += zsc_pq_fields(&f);
        failures += zsc_pq_bad_key(&f);
        failures += zsc_pq_arguments(&f);
        failures += zsc_pq_input_aliases(&f);
    } TEST_END
    memory_cleanse(&f, sizeof(f));
    return failures;
}

int test_zcode_sealed_capsule_cases(void)
{
    int failures = 0;
    failures += zsc_case_roundtrip_and_cas();
    failures += zsc_case_adversarial_tamper_and_expiry();
    failures += zsc_case_hardening_edges();
    failures += zsc_pq_suite();
    return failures;
}
