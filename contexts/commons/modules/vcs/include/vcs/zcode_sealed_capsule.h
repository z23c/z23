/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Hybrid post-quantum end-to-end encrypted and Ed25519-signed P2P
 *          capsules (X25519 + FIPS 203 ML-KEM-768 + HKDF-SHA3-256 +
 *          ChaCha20-Poly1305 + outer Ed25519 signature) for relay-blind
 *          private C23 build/review artifacts over Z23 CAS/swarm. */

#ifndef ZCL_VCS_ZCODE_SEALED_CAPSULE_H
#define ZCL_VCS_ZCODE_SEALED_CAPSULE_H

#include "mlkem/mlkem.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct vcs_package_store;

#define VCS_ZCODE_SEALED_CAPSULE_VERSION 1u
#define VCS_ZCODE_SEALED_CAPSULE_HEADER_BYTES 1248u
#define VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES 1328u /* 1248 + 16 tag + 64 sig */
#define VCS_ZCODE_SEALED_CAPSULE_MAX_PLAINTEXT 4096u
#define VCS_ZCODE_SEALED_CAPSULE_MAX_WIRE \
    (VCS_ZCODE_SEALED_CAPSULE_OVERHEAD_BYTES + \
     VCS_ZCODE_SEALED_CAPSULE_MAX_PLAINTEXT)

enum vcs_zcode_capsule_kind {
    VCS_ZCODE_CAPSULE_PATCH           = 1,
    VCS_ZCODE_CAPSULE_WORK_CONTEXT    = 2,
    VCS_ZCODE_CAPSULE_SCOPE_GRANT     = 3,
    VCS_ZCODE_CAPSULE_REVIEW_FINDINGS = 4,
    VCS_ZCODE_CAPSULE_TU_RECEIPT      = 5,
    VCS_ZCODE_CAPSULE_PRIVATE_BUNDLE  = 6,
};

enum vcs_zcode_capsule_result {
    VCS_ZCODE_CAPSULE_OK = 0,
    VCS_ZCODE_CAPSULE_BAD_INPUT,
    VCS_ZCODE_CAPSULE_BAD_WIRE,
    VCS_ZCODE_CAPSULE_BAD_KIND,
    VCS_ZCODE_CAPSULE_BAD_SIGNATURE,
    VCS_ZCODE_CAPSULE_EXPIRED,
    VCS_ZCODE_CAPSULE_RECIPIENT_MISMATCH,
    VCS_ZCODE_CAPSULE_CRYPTO_FAILED,
    VCS_ZCODE_CAPSULE_AUTH_FAILED,
    VCS_ZCODE_CAPSULE_STORE_ERROR,
};

/* Publicly verifiable outer header parsed without holding decryption keys. */
struct vcs_zcode_capsule_meta_v1 {
    uint16_t schema_version;
    uint16_t payload_kind;
    int64_t created_unix;
    int64_t expires_unix;
    uint32_t plaintext_len;
    uint8_t sender_ed25519_pub[32];
    uint8_t recipient_x25519_pub[32];
    uint8_t recipient_mlkem_fp[32];
    uint8_t capsule_root[32];
};

struct vcs_zcode_capsule_recipient_pub {
    uint8_t x25519_pub[32];
    uint8_t mlkem_ek[ZCL_MLKEM768_ENCAPSULATION_KEY_SIZE];
};

struct vcs_zcode_capsule_recipient_priv {
    uint8_t x25519_sec[32];
    uint8_t x25519_pub[32];
    uint8_t mlkem_ek[ZCL_MLKEM768_ENCAPSULATION_KEY_SIZE];
    uint8_t mlkem_dk[ZCL_MLKEM768_DECAPSULATION_KEY_SIZE];
};

const char *vcs_zcode_capsule_result_string(
    enum vcs_zcode_capsule_result result);

/* Canonical SHA3-256 fingerprint of a recipient's ML-KEM-768 encapsulation key. */
bool vcs_zcode_capsule_mlkem_fingerprint(
    const uint8_t ek[ZCL_MLKEM768_ENCAPSULATION_KEY_SIZE],
    uint8_t out_fp[32]);

/* Encrypt plaintext for recipient (X25519 + ML-KEM-768 -> HKDF-SHA3-256 ->
 * ChaCha20-Poly1305 with full 1248-byte header AAD) and sign the complete
 * capsule with sender's Ed25519 key (Encrypt-then-Sign). */
enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_seal(
    zcl_mlkem_random_fn random_fn, void *random_ctx,
    enum vcs_zcode_capsule_kind kind,
    int64_t created_unix, int64_t expires_unix,
    const uint8_t sender_ed_sec[32], const uint8_t sender_ed_pub[32],
    const struct vcs_zcode_capsule_recipient_pub *recipient,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *wire_out, size_t wire_cap, size_t *wire_len_out);

/* Relay-blind outer verification: checks wire grammar, payload_kind, non-weak
 * sender key, fail-closed expiry window at `now_unix > 0`, and sender Ed25519
 * signature over the full header and ciphertext WITHOUT any decryption key.
 * Consumers applying side effects must deduplicate `capsule_root` within the
 * validity window. */
enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_verify_outer(
    const uint8_t *wire, size_t wire_len, int64_t now_unix,
    struct vcs_zcode_capsule_meta_v1 *meta_out);

/* Full authenticated decryption: verifies outer Ed25519 signature & expiry
 * first, checks recipient X25519 + ML-KEM key binding, decapsulates ML-KEM-768
 * + X25519, derives ChaCha20-Poly1305 key/nonce via HKDF-SHA3-256, verifies
 * AEAD tag with header AAD, and outputs plaintext. Zeroes outputs on failure. */
enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_open(
    const uint8_t *wire, size_t wire_len, int64_t now_unix,
    const struct vcs_zcode_capsule_recipient_priv *recipient,
    const uint8_t *expected_sender_pub, /* optional: NULL allows any valid sender */
    struct vcs_zcode_capsule_meta_v1 *meta_out,
    uint8_t *plaintext_out, size_t plaintext_cap, size_t *plaintext_len_out);

/* Persist and fetch verified sealed capsules via vcs_package_store CAS blobs
 * (fits inside VCS_BLOB_MAX_BYTES = 8192; zero new P2P message types). */
enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_put(
    struct vcs_package_store *store,
    const uint8_t *wire, size_t wire_len, int64_t now_unix,
    uint8_t blob_root_out[32],
    struct vcs_zcode_capsule_meta_v1 *meta_out);

enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_get_and_open(
    struct vcs_package_store *store,
    const uint8_t blob_root[32], int64_t now_unix,
    const struct vcs_zcode_capsule_recipient_priv *recipient,
    const uint8_t *expected_sender_pub,
    struct vcs_zcode_capsule_meta_v1 *meta_out,
    uint8_t *plaintext_out, size_t plaintext_cap, size_t *plaintext_len_out);

#endif /* ZCL_VCS_ZCODE_SEALED_CAPSULE_H */
