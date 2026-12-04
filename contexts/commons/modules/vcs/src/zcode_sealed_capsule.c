/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Hybrid post-quantum end-to-end encrypted and Ed25519-signed P2P
 *          capsules (X25519 + FIPS 203 ML-KEM-768 + HKDF-SHA3-256 +
 *          ChaCha20-Poly1305 + outer Ed25519 signature). */

#include "vcs/zcode_sealed_capsule.h"

#include "zcode_factory_internal.h"

#include "base/bytes.h"

#include "base/cleanse.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/common.h"
#include "crypto/curve25519.h"
#include "crypto/ed25519.h"
#include "crypto/hkdf_sha3.h"
#include "crypto/sha3.h"
#include "crypto/x25519_safe.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/blob_store.h"
#include "vcs/package_store.h"

#include <string.h>

#define ZCSC_MAGIC "ZCSC"
#define ZCSC_MLKEM_FP_DOMAIN "zcl.zcode.mlkem768_ek_fp.v1"
#define ZCSC_SALT_DOMAIN "zcl.zcode.sealed_capsule.salt.v1"
#define ZCSC_AEAD_INFO "zcl.zcode.sealed_capsule.aead.v1"
#define ZCSC_SIG_DOMAIN "zcl.zcode.sealed_capsule.sig.v1"
#define ZCSC_ROOT_DOMAIN "zcl.zcode.sealed_capsule.root.v1"

const char *vcs_zcode_capsule_result_string(
    enum vcs_zcode_capsule_result result)
{
    static const struct {
        enum vcs_zcode_capsule_result code;
        const char *label;
    } k_table[] = {
        {VCS_ZCODE_CAPSULE_OK, "ok"},
        {VCS_ZCODE_CAPSULE_BAD_INPUT, "bad-input"},
        {VCS_ZCODE_CAPSULE_BAD_WIRE, "bad-wire"},
        {VCS_ZCODE_CAPSULE_BAD_KIND, "bad-kind"},
        {VCS_ZCODE_CAPSULE_BAD_SIGNATURE, "bad-signature"},
        {VCS_ZCODE_CAPSULE_EXPIRED, "expired"},
        {VCS_ZCODE_CAPSULE_RECIPIENT_MISMATCH, "recipient-mismatch"},
        {VCS_ZCODE_CAPSULE_CRYPTO_FAILED, "crypto-failed"},
        {VCS_ZCODE_CAPSULE_AUTH_FAILED, "auth-failed"},
        {VCS_ZCODE_CAPSULE_STORE_ERROR, "store-error"},
    };
    for (size_t i = 0; i < sizeof(k_table) / sizeof(k_table[0]); i++) {
        if (k_table[i].code == result)
            return k_table[i].label;
    }
    return "unknown";
}

static bool zcsc_kind_valid(uint16_t kind)
{
    return kind >= VCS_ZCODE_CAPSULE_PATCH &&
           kind <= VCS_ZCODE_CAPSULE_PRIVATE_BUNDLE;
}

bool vcs_zcode_capsule_mlkem_fingerprint(
    const uint8_t ek[ZCL_MLKEM768_ENCAPSULATION_KEY_SIZE],
    uint8_t out_fp[32])
{
    if (!ek || !out_fp)
        return false;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)ZCSC_MLKEM_FP_DOMAIN,
                   strlen(ZCSC_MLKEM_FP_DOMAIN));
    sha3_256_write(&ctx, ek, ZCL_MLKEM768_ENCAPSULATION_KEY_SIZE);
    sha3_256_finalize(&ctx, out_fp);
    return true;
}

static void zcsc_sig_digest(const uint8_t *signed_bytes, size_t signed_len,
                            uint8_t digest[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)ZCSC_SIG_DOMAIN,
                   strlen(ZCSC_SIG_DOMAIN));
    sha3_256_write(&ctx, signed_bytes, signed_len);
    sha3_256_finalize(&ctx, digest);
}

static void zcsc_capsule_root(const uint8_t *wire, size_t wire_len,
                              uint8_t root[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)ZCSC_ROOT_DOMAIN,
                   strlen(ZCSC_ROOT_DOMAIN));
    sha3_256_write(&ctx, wire, wire_len);
    sha3_256_finalize(&ctx, root);
}

static bool zcsc_derive_aead_keys(
    const uint8_t header[VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES],
    const uint8_t x25519_ss[32], const uint8_t mlkem_ss[32],
    uint8_t key_out[CHACHA20_KEY_SIZE],
    uint8_t nonce_out[CHACHA20_NONCE_SIZE])
{
    uint8_t salt[32], ikm[64], okm[CHACHA20_KEY_SIZE + CHACHA20_NONCE_SIZE];
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)ZCSC_SALT_DOMAIN,
                   strlen(ZCSC_SALT_DOMAIN));
    sha3_256_write(&ctx, header, VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES);
    sha3_256_finalize(&ctx, salt);
    memcpy(ikm, x25519_ss, 32u);
    memcpy(ikm + 32u, mlkem_ss, 32u);
    bool ok = hkdf_sha3_256(salt, sizeof(salt), ikm, sizeof(ikm),
                            (const uint8_t *)ZCSC_AEAD_INFO,
                            strlen(ZCSC_AEAD_INFO), okm, sizeof(okm));
    if (ok) {
        memcpy(key_out, okm, CHACHA20_KEY_SIZE);
        memcpy(nonce_out, okm + CHACHA20_KEY_SIZE, CHACHA20_NONCE_SIZE);
    }
    memory_cleanse(salt, sizeof(salt));
    memory_cleanse(ikm, sizeof(ikm));
    memory_cleanse(okm, sizeof(okm));
    return ok;
}

static bool zcsc_seal_ptrs_ok(
    zcl_mlkem_random_fn random_fn, const uint8_t sender_ed_sec[32],
    const uint8_t sender_ed_pub[32],
    const struct vcs_zcode_capsule_recipient_pub *recipient,
    const uint8_t *plaintext, size_t plaintext_len,
    const uint8_t *wire_out, const size_t *wire_len_out)
{
    if (!random_fn || !sender_ed_sec || !sender_ed_pub || !recipient ||
        !wire_out || !wire_len_out)
        return false;
    return plaintext_len == 0 || plaintext != NULL;
}

static bool zcsc_seal_args_ok(
    zcl_mlkem_random_fn random_fn, enum vcs_zcode_capsule_kind kind,
    int64_t created_unix, int64_t expires_unix,
    const uint8_t sender_ed_sec[32], const uint8_t sender_ed_pub[32],
    const struct vcs_zcode_capsule_recipient_pub *recipient,
    const uint8_t *plaintext, size_t plaintext_len,
    const uint8_t *wire_out, size_t wire_cap, const size_t *wire_len_out)
{
    if (!zcsc_seal_ptrs_ok(random_fn, sender_ed_sec, sender_ed_pub, recipient,
                           plaintext, plaintext_len, wire_out, wire_len_out))
        return false;
    if (!zcsc_kind_valid((uint16_t)kind) || created_unix <= 0 ||
        expires_unix < created_unix ||
        plaintext_len > VCS_ZCODE_SEALED_CAPSULE_MAX_PLAINTEXT ||
        wire_cap < VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES + plaintext_len)
        return false;
    return zcode_factory_pubkey_strong(sender_ed_pub) &&
           zcl_bytes_any_set(recipient->x25519_pub, 32u);
}

static void zcsc_write_header(
    uint8_t header[VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES],
    enum vcs_zcode_capsule_kind kind, int64_t created_unix,
    int64_t expires_unix, uint32_t plaintext_len,
    const uint8_t sender_ed_pub[32], const uint8_t recipient_x25519_pub[32],
    const uint8_t recipient_mlkem_fp[32], const uint8_t eph_pub[32],
    const uint8_t mlkem_ct[ZCL_MLKEM768_CIPHERTEXT_SIZE])
{
    memcpy(header, ZCSC_MAGIC, 4u);
    WriteLE16(header + 4, VCS_ZCODE_SEALED_CAPSULE_VERSION);
    WriteLE16(header + 6, (uint16_t)kind);
    WriteLE64(header + 8, (uint64_t)created_unix);
    WriteLE64(header + 16, (uint64_t)expires_unix);
    WriteLE32(header + 24, plaintext_len);
    WriteLE32(header + 28, 0u);
    memcpy(header + 32, sender_ed_pub, 32u);
    memcpy(header + 64, recipient_x25519_pub, 32u);
    memcpy(header + 96, recipient_mlkem_fp, 32u);
    memcpy(header + 128, eph_pub, 32u);
    memcpy(header + 160, mlkem_ct, ZCL_MLKEM768_CIPHERTEXT_SIZE);
}

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_seal(
    zcl_mlkem_random_fn random_fn, void *random_ctx,
    enum vcs_zcode_capsule_kind kind,
    int64_t created_unix, int64_t expires_unix,
    const uint8_t sender_ed_sec[32], const uint8_t sender_ed_pub[32],
    const struct vcs_zcode_capsule_recipient_pub *recipient,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *wire_out, size_t wire_cap, size_t *wire_len_out)
{
    if (!zcsc_seal_args_ok(random_fn, kind, created_unix, expires_unix,
                           sender_ed_sec, sender_ed_pub, recipient, plaintext,
                           plaintext_len, wire_out, wire_cap, wire_len_out))
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    uint8_t eph_sk[32], eph_pub[32], dh_ss[32], kem_ss[32];
    uint8_t mlkem_ct[ZCL_MLKEM768_CIPHERTEXT_SIZE], mlkem_fp[32];
    uint8_t key[CHACHA20_KEY_SIZE], nonce[CHACHA20_NONCE_SIZE];
    enum vcs_zcode_capsule_result rc = VCS_ZCODE_CAPSULE_CRYPTO_FAILED;
    if (random_fn(random_ctx, eph_sk, sizeof(eph_sk)) &&
        curve25519_scalarmult_base(eph_pub, eph_sk) &&
        x25519_safe(dh_ss, eph_sk, recipient->x25519_pub) &&
        zcl_mlkem768_encaps(random_fn, random_ctx, recipient->mlkem_ek,
                            sizeof(recipient->mlkem_ek), mlkem_ct,
                            kem_ss) == ZCL_MLKEM_OK &&
        vcs_zcode_capsule_mlkem_fingerprint(recipient->mlkem_ek, mlkem_fp)) {
        zcsc_write_header(wire_out, kind, created_unix, expires_unix,
                          (uint32_t)plaintext_len, sender_ed_pub,
                          recipient->x25519_pub, mlkem_fp, eph_pub, mlkem_ct);
        if (zcsc_derive_aead_keys(wire_out, dh_ss, kem_ss, key, nonce) &&
            chacha20poly1305_encrypt(
                plaintext, plaintext_len, wire_out,
                VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES, nonce, key,
                wire_out + VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES)) {
            size_t signed_len = VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES +
                                plaintext_len + POLY1305_TAG_SIZE;
            uint8_t sig_digest[32];
            zcsc_sig_digest(wire_out, signed_len, sig_digest);
            ed25519_sign(wire_out + signed_len, sig_digest, sizeof(sig_digest),
                         sender_ed_sec, sender_ed_pub);
            *wire_len_out = signed_len + 64u;
            rc = VCS_ZCODE_CAPSULE_OK;
        }
    }
    memory_cleanse(eph_sk, sizeof(eph_sk));
    memory_cleanse(dh_ss, sizeof(dh_ss));
    memory_cleanse(kem_ss, sizeof(kem_ss));
    memory_cleanse(key, sizeof(key));
    memory_cleanse(nonce, sizeof(nonce));
    if (rc != VCS_ZCODE_CAPSULE_OK)
        memory_cleanse(wire_out,
                       VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES + plaintext_len);
    return rc;
}

static bool zcsc_meta_keys_nonzero(const struct vcs_zcode_capsule_meta_v1 *m)
{
    return zcode_factory_pubkey_strong(m->sender_ed25519_pub) &&
           zcl_bytes_any_set(m->recipient_x25519_pub, 32u) &&
           zcl_bytes_any_set(m->recipient_mlkem_fp, 32u);
}

static enum vcs_zcode_capsule_result zcsc_parse_header(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_capsule_meta_v1 *meta)
{
    if (wire_len < VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES ||
        wire_len > VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE ||
        memcmp(wire, ZCSC_MAGIC, 4u) != 0)
        return VCS_ZCODE_CAPSULE_BAD_WIRE;
    uint16_t ver = ReadLE16(wire + 4);
    uint16_t kind = ReadLE16(wire + 6);
    int64_t created = (int64_t)ReadLE64(wire + 8);
    int64_t expires = (int64_t)ReadLE64(wire + 16);
    uint32_t plen = ReadLE32(wire + 24);
    uint32_t reserved = ReadLE32(wire + 28);
    if (ver != VCS_ZCODE_SEALED_CAPSULE_VERSION || reserved != 0 ||
        plen > VCS_ZCODE_SEALED_CAPSULE_MAX_PLAINTEXT ||
        wire_len != VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES + (size_t)plen ||
        created <= 0 || expires < created)
        return VCS_ZCODE_CAPSULE_BAD_WIRE;
    if (!zcsc_kind_valid(kind))
        return VCS_ZCODE_CAPSULE_BAD_KIND;
    memset(meta, 0, sizeof(*meta));
    meta->schema_version = ver;
    meta->payload_kind = kind;
    meta->created_unix = created;
    meta->expires_unix = expires;
    meta->plaintext_len = plen;
    memcpy(meta->sender_ed25519_pub, wire + 32, 32u);
    memcpy(meta->recipient_x25519_pub, wire + 64, 32u);
    memcpy(meta->recipient_mlkem_fp, wire + 96, 32u);
    return zcsc_meta_keys_nonzero(meta)
        ? VCS_ZCODE_CAPSULE_OK : VCS_ZCODE_CAPSULE_BAD_WIRE;
}

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_verify_outer(
    const uint8_t *wire, size_t wire_len, int64_t now_unix,
    struct vcs_zcode_capsule_meta_v1 *meta_out)
{
    if (meta_out)
        memset(meta_out, 0, sizeof(*meta_out));
    if (!wire || now_unix <= 0)
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    struct vcs_zcode_capsule_meta_v1 meta;
    enum vcs_zcode_capsule_result hr = zcsc_parse_header(wire, wire_len, &meta);
    if (hr != VCS_ZCODE_CAPSULE_OK)
        return hr;
    size_t signed_len = wire_len - 64u;
    uint8_t digest[32];
    zcsc_sig_digest(wire, signed_len, digest);
    if (!ed25519_verify(wire + signed_len, digest, sizeof(digest),
                        meta.sender_ed25519_pub))
        return VCS_ZCODE_CAPSULE_BAD_SIGNATURE;
    if (now_unix < meta.created_unix || now_unix > meta.expires_unix)
        return VCS_ZCODE_CAPSULE_EXPIRED;
    zcsc_capsule_root(wire, wire_len, meta.capsule_root);
    if (meta_out)
        *meta_out = meta;
    return VCS_ZCODE_CAPSULE_OK;
}

static enum vcs_zcode_capsule_result zcsc_check_recipient_and_sender(
    const struct vcs_zcode_capsule_meta_v1 *meta,
    const struct vcs_zcode_capsule_recipient_priv *recipient,
    const uint8_t *expected_sender_pub)
{
    if (expected_sender_pub &&
        memcmp(meta->sender_ed25519_pub, expected_sender_pub, 32u) != 0)
        return VCS_ZCODE_CAPSULE_BAD_SIGNATURE;
    uint8_t local_fp[32];
    if (!vcs_zcode_capsule_mlkem_fingerprint(recipient->mlkem_ek, local_fp))
        return VCS_ZCODE_CAPSULE_CRYPTO_FAILED;
    if (memcmp(meta->recipient_x25519_pub, recipient->x25519_pub, 32u) != 0 ||
        memcmp(meta->recipient_mlkem_fp, local_fp, 32u) != 0)
        return VCS_ZCODE_CAPSULE_RECIPIENT_MISMATCH;
    return VCS_ZCODE_CAPSULE_OK;
}

static enum vcs_zcode_capsule_result zcsc_hybrid_decrypt(
    const uint8_t *wire, const struct vcs_zcode_capsule_meta_v1 *meta,
    const struct vcs_zcode_capsule_recipient_priv *recipient,
    uint8_t *plaintext_out)
{
    uint8_t dh_ss[32], kem_ss[32];
    uint8_t key[CHACHA20_KEY_SIZE], nonce[CHACHA20_NONCE_SIZE];
    enum vcs_zcode_capsule_result rc = VCS_ZCODE_CAPSULE_CRYPTO_FAILED;
    if (x25519_safe(dh_ss, recipient->x25519_sec, wire + 128) &&
        zcl_mlkem768_decaps(recipient->mlkem_dk, sizeof(recipient->mlkem_dk),
                            wire + 160, ZCL_MLKEM768_CIPHERTEXT_SIZE,
                            kem_ss) == ZCL_MLKEM_OK &&
        zcsc_derive_aead_keys(wire, dh_ss, kem_ss, key, nonce)) {
        bool ok = chacha20poly1305_decrypt(
            wire + VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES,
            (size_t)meta->plaintext_len + POLY1305_TAG_SIZE,
            wire, VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES,
            nonce, key, plaintext_out);
        rc = ok ? VCS_ZCODE_CAPSULE_OK : VCS_ZCODE_CAPSULE_AUTH_FAILED;
    }
    memory_cleanse(dh_ss, sizeof(dh_ss));
    memory_cleanse(kem_ss, sizeof(kem_ss));
    memory_cleanse(key, sizeof(key));
    memory_cleanse(nonce, sizeof(nonce));
    if (rc != VCS_ZCODE_CAPSULE_OK && plaintext_out && meta->plaintext_len > 0)
        memory_cleanse(plaintext_out, meta->plaintext_len);
    return rc;
}

static void zcsc_clear_open_outputs(
    struct vcs_zcode_capsule_meta_v1 *meta_out,
    uint8_t *plaintext_out, size_t plaintext_cap, size_t *plaintext_len_out)
{
    if (meta_out)
        memset(meta_out, 0, sizeof(*meta_out));
    if (plaintext_len_out)
        *plaintext_len_out = 0u;
    if (plaintext_out && plaintext_cap > 0u)
        memory_cleanse(plaintext_out, plaintext_cap);
}

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_open(
    const uint8_t *wire, size_t wire_len, int64_t now_unix,
    const struct vcs_zcode_capsule_recipient_priv *recipient,
    const uint8_t *expected_sender_pub,
    struct vcs_zcode_capsule_meta_v1 *meta_out,
    uint8_t *plaintext_out, size_t plaintext_cap, size_t *plaintext_len_out)
{
    zcsc_clear_open_outputs(meta_out, plaintext_out, plaintext_cap,
                            plaintext_len_out);
    if (!wire || !recipient || !plaintext_len_out)
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    struct vcs_zcode_capsule_meta_v1 meta;
    enum vcs_zcode_capsule_result vr =
        vcs_zcode_sealed_capsule_verify_outer(wire, wire_len, now_unix, &meta);
    if (vr != VCS_ZCODE_CAPSULE_OK)
        return vr;
    if (meta.plaintext_len > plaintext_cap ||
        (meta.plaintext_len > 0 && !plaintext_out))
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    enum vcs_zcode_capsule_result rr = zcsc_check_recipient_and_sender(
        &meta, recipient, expected_sender_pub);
    if (rr != VCS_ZCODE_CAPSULE_OK)
        return rr;
    enum vcs_zcode_capsule_result rc =
        zcsc_hybrid_decrypt(wire, &meta, recipient, plaintext_out);
    if (rc != VCS_ZCODE_CAPSULE_OK)
        return rc;
    *plaintext_len_out = meta.plaintext_len;
    if (meta_out)
        *meta_out = meta;
    return VCS_ZCODE_CAPSULE_OK;
}

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_put(
    struct vcs_package_store *store,
    const uint8_t *wire, size_t wire_len, int64_t now_unix,
    uint8_t blob_root_out[32],
    struct vcs_zcode_capsule_meta_v1 *meta_out)
{
    if (blob_root_out)
        memset(blob_root_out, 0, 32u);
    if (meta_out)
        memset(meta_out, 0, sizeof(*meta_out));
    if (!store || !wire || !blob_root_out)
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    struct vcs_zcode_capsule_meta_v1 meta;
    enum vcs_zcode_capsule_result vr =
        vcs_zcode_sealed_capsule_verify_outer(wire, wire_len, now_unix, &meta);
    if (vr != VCS_ZCODE_CAPSULE_OK)
        return vr;
    if (vcs_blob_put_to(store, wire, wire_len, blob_root_out) != VCS_BLOB_OK) {
        memset(blob_root_out, 0, 32u);
        return VCS_ZCODE_CAPSULE_STORE_ERROR;
    }
    if (meta_out)
        *meta_out = meta;
    return VCS_ZCODE_CAPSULE_OK;
}

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_get_and_open(
    struct vcs_package_store *store,
    const uint8_t blob_root[32], int64_t now_unix,
    const struct vcs_zcode_capsule_recipient_priv *recipient,
    const uint8_t *expected_sender_pub,
    struct vcs_zcode_capsule_meta_v1 *meta_out,
    uint8_t *plaintext_out, size_t plaintext_cap, size_t *plaintext_len_out)
{
    zcsc_clear_open_outputs(meta_out, plaintext_out, plaintext_cap,
                            plaintext_len_out);
    if (!store || !blob_root || !recipient || !plaintext_len_out)
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    uint8_t wire[VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE];
    size_t wire_len = 0;
    if (vcs_blob_get_from(store, blob_root, wire, sizeof(wire), &wire_len) !=
        VCS_BLOB_OK)
        return VCS_ZCODE_CAPSULE_STORE_ERROR;
    return vcs_zcode_sealed_capsule_open(
        wire, wire_len, now_unix, recipient, expected_sender_pub, meta_out,
        plaintext_out, plaintext_cap, plaintext_len_out);
}

/* Hash-only, offline sealed-build attestations. No legacy capsule semantics
 * are shared with this canonical wire format. */
#define ZCSP_DOMAIN "z23.zcode.sealed_capsule.pq.v1"
#define ZCSP_ID_DOMAIN "z23.zcode.sealed_capsule.id.v1"
#define ZCSP_PAYLOAD VCS_ZCODE_SEALED_CAPSULE_PQ_PAYLOAD_BYTES
#define ZCSP_WIRE VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES
#define ZCSP_PK VCS_ZCODE_SEALED_CAPSULE_PQ_PK_BYTES
#define ZCSP_SK VCS_ZCODE_SEALED_CAPSULE_PQ_SK_BYTES
#define ZCSP_SIG VCS_ZCODE_SEALED_CAPSULE_PQ_SIG_BYTES

struct zcsp_range {
    const void *ptr;
    size_t len;
};

/* Validate endpoints before any subtraction or caller-memory access. NULL
 * marks an absent optional argument; callers enforce required arguments. */
static bool zcsp_ranges_valid(const struct zcsp_range *ranges, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t start = (uintptr_t)ranges[i].ptr;
        if (ranges[i].ptr && ranges[i].len > UINTPTR_MAX - start)
            return false;
    }
    return true;
}

static bool zcsp_ranges_disjoint(const struct zcsp_range *ranges, size_t count)
{
    if (!zcsp_ranges_valid(ranges, count))
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (!ranges[i].ptr)
            continue;
        for (size_t j = i + 1; j < count; ++j) {
            if (!ranges[j].ptr)
                continue;
            uintptr_t a = (uintptr_t)ranges[i].ptr;
            uintptr_t b = (uintptr_t)ranges[j].ptr;
            if (a < b + ranges[j].len && b < a + ranges[i].len)
                return false;
        }
    }
    return true;
}

static bool zcsp_fields_valid(const struct vcs_zcode_sealed_capsule_pq *c)
{
    return zcl_bytes_any_set(c->source_root, 32u) &&
           zcl_bytes_any_set(c->recipe_root, 32u) &&
           zcl_bytes_any_set(c->policy_root, 32u) &&
           zcl_bytes_any_set(c->artifact_root, 32u) &&
           zcl_bytes_any_set(c->sealer_pk, ZCSP_PK) &&
           (c->flags & ~VCS_ZCODE_CAPSULE_PQ_KNOWN_FLAGS) == 0;
}

static void zcsp_encode(const struct vcs_zcode_sealed_capsule_pq *c,
                        uint8_t payload[ZCSP_PAYLOAD])
{
    memcpy(payload, "ZCSP", 4u);
    WriteLE16(payload + 4, VCS_ZCODE_SEALED_CAPSULE_PQ_VERSION);
    WriteLE16(payload + 6, VCS_ZCODE_SEALED_CAPSULE_PQ_ALG_SHAKE_192S);
    memcpy(payload + 8, c->source_root, 32u);
    memcpy(payload + 40, c->recipe_root, 32u);
    memcpy(payload + 72, c->policy_root, 32u);
    memcpy(payload + 104, c->artifact_root, 32u);
    WriteLE64(payload + 136, c->sealed_at_unix);
    WriteLE32(payload + 144, c->flags);
    memcpy(payload + 148, c->sealer_pk, ZCSP_PK);
}

static bool zcsp_decode(const uint8_t *wire,
                        struct vcs_zcode_sealed_capsule_pq *c)
{
    if (memcmp(wire, "ZCSP", 4u) != 0 ||
        ReadLE16(wire + 4) != VCS_ZCODE_SEALED_CAPSULE_PQ_VERSION ||
        ReadLE16(wire + 6) != VCS_ZCODE_SEALED_CAPSULE_PQ_ALG_SHAKE_192S)
        return false;
    memset(c, 0, sizeof(*c));
    memcpy(c->source_root, wire + 8, 32u);
    memcpy(c->recipe_root, wire + 40, 32u);
    memcpy(c->policy_root, wire + 72, 32u);
    memcpy(c->artifact_root, wire + 104, 32u);
    c->sealed_at_unix = ReadLE64(wire + 136);
    c->flags = ReadLE32(wire + 144);
    memcpy(c->sealer_pk, wire + 148, ZCSP_PK);
    return zcsp_fields_valid(c);
}

static enum vcs_zcode_capsule_result zcsp_verify_payload(
    const uint8_t *wire, const uint8_t *expected_sealer_pk,
    struct vcs_zcode_sealed_capsule_pq *c)
{
    if (!zcsp_decode(wire, c))
        return VCS_ZCODE_CAPSULE_BAD_WIRE;
    if (expected_sealer_pk &&
        memcmp(expected_sealer_pk, c->sealer_pk, ZCSP_PK) != 0)
        return VCS_ZCODE_CAPSULE_BAD_SIGNATURE;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            ZCSP_DOMAIN, wire, ZCSP_PAYLOAD, c->sealer_pk, ZCSP_PK,
            wire + ZCSP_PAYLOAD, ZCSP_SIG))
        return VCS_ZCODE_CAPSULE_BAD_SIGNATURE;
    return VCS_ZCODE_CAPSULE_OK;
}

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *expected_sealer_pk,
    struct vcs_zcode_sealed_capsule_pq *capsule_out)
{
    const struct zcsp_range ranges[] = {
        {wire, wire_len}, {expected_sealer_pk, ZCSP_PK},
        {capsule_out, sizeof(*capsule_out)},
    };
    if (!wire)
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    if (wire_len != ZCSP_WIRE)
        return VCS_ZCODE_CAPSULE_BAD_WIRE;
    if (!zcsp_ranges_disjoint(ranges, 3u))
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    struct vcs_zcode_sealed_capsule_pq c = {0};
    enum vcs_zcode_capsule_result rc =
        zcsp_verify_payload(wire, expected_sealer_pk, &c);
    if (rc == VCS_ZCODE_CAPSULE_OK && capsule_out)
        *capsule_out = c;
    memory_cleanse(&c, sizeof(c));
    return rc;
}

static bool zcsp_sign_args_valid(
    const struct vcs_zcode_sealed_capsule_pq *c, const uint8_t *sk,
    uint8_t *wire, size_t cap, size_t *len)
{
    if (!c || !sk || !wire || !len || cap < ZCSP_WIRE)
        return false;
    const struct zcsp_range ranges[] = {
        {c, sizeof(*c)}, {sk, ZCSP_SK}, {wire, cap}, {len, sizeof(*len)},
    };
    if (!zcsp_ranges_disjoint(ranges, 4u))
        return false;
    return zcsp_fields_valid(c) && memcmp(c->sealer_pk, sk + 48, ZCSP_PK) == 0;
}

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_pq_sign(
    const struct vcs_zcode_sealed_capsule_pq *capsule,
    const uint8_t sealer_sk[VCS_ZCODE_SEALED_CAPSULE_PQ_SK_BYTES],
    uint8_t *wire_out, size_t wire_cap, size_t *wire_len_out)
{
    if (!zcsp_sign_args_valid(capsule, sealer_sk, wire_out, wire_cap,
                              wire_len_out))
        return VCS_ZCODE_CAPSULE_BAD_INPUT;
    uint8_t wire[ZCSP_WIRE];
    size_t sig_len = 0;
    zcsp_encode(capsule, wire);
    enum vcs_zcode_capsule_result rc = VCS_ZCODE_CAPSULE_CRYPTO_FAILED;
    bool signed_ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        ZCSP_DOMAIN, wire, ZCSP_PAYLOAD, sealer_sk, ZCSP_SK,
        wire + ZCSP_PAYLOAD, ZCSP_SIG, &sig_len);
    if (signed_ok && sig_len == ZCSP_SIG &&
        vcs_zcode_sealed_capsule_pq_verify(wire, sizeof(wire),
            capsule->sealer_pk, NULL) == VCS_ZCODE_CAPSULE_OK) {
        memcpy(wire_out, wire, sizeof(wire));
        *wire_len_out = sizeof(wire);
        rc = VCS_ZCODE_CAPSULE_OK;
    }
    memory_cleanse(wire, sizeof(wire));
    memory_cleanse(&sig_len, sizeof(sig_len));
    return rc;
}

bool vcs_zcode_sealed_capsule_pq_digest(
    const struct vcs_zcode_sealed_capsule_pq *capsule, uint8_t out_id[32])
{
    const struct zcsp_range ranges[] = {
        {capsule, sizeof(*capsule)}, {out_id, 32u},
    };
    if (!capsule || !out_id || !zcsp_ranges_disjoint(ranges, 2u))
        return false;
    if (!zcsp_fields_valid(capsule))
        return false;
    uint8_t payload[ZCSP_PAYLOAD], digest[32];
    struct sha3_256_ctx ctx;
    zcsp_encode(capsule, payload);
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)ZCSP_ID_DOMAIN,
                   sizeof(ZCSP_ID_DOMAIN) - 1u);
    sha3_256_write(&ctx, payload, sizeof(payload));
    sha3_256_finalize(&ctx, digest);
    memcpy(out_id, digest, sizeof(digest));
    memory_cleanse(&ctx, sizeof(ctx));
    memory_cleanse(payload, sizeof(payload));
    memory_cleanse(digest, sizeof(digest));
    return true;
}
