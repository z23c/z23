/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Hybrid post-quantum end-to-end encrypted and Ed25519-signed P2P
 *          capsules (X25519 + FIPS 203 ML-KEM-768 + HKDF-SHA3-256 +
 *          ChaCha20-Poly1305 + outer Ed25519 signature) for relay-blind
 *          private C23 build/review artifacts over Z23 CAS/swarm, plus the
 *          FIPS 205 SLH-DSA signed sealed build capsule. */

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

/* ---- Signed sealed build capsule (hash-based signatures only) ----
 *
 * Binds the exact source tree root, toolchain/recipe root, sandbox policy
 * hash and sealed output artifact root of one build into an offline,
 * content-addressed capsule. It is authenticated with FIPS 205
 * SLH-DSA-SHAKE-192s alone: no elliptic-curve and no lattice primitive.
 *
 * Canonical wire, VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES, integers
 * little-endian:
 *   "ZCSP" | version u16 | alg u16 | source_root[32] | recipe_root[32]
 *   | policy_root[32] | artifact_root[32] | sealed_at_unix u64 | flags u32
 *   | sealer_pk[48] | signature[16224]
 * The first VCS_ZCODE_SEALED_CAPSULE_PQ_PAYLOAD_BYTES are the signed
 * payload; the signature is an slhdsa_envelope over domain
 * "z23.zcode.sealed_capsule.pq.v1". The capsule ID is SHA3-256 of
 * "z23.zcode.sealed_capsule.id.v1" followed by the canonical payload, so it
 * addresses the sealed fields. Signing is deterministic: the same fields and
 * key always give the same wire and the same capsule ID.
 *
 * sealed_at_unix is the sealer's claim; nothing here reads a clock, so
 * freshness and replay belong to the caller that stores capsules by ID.
 * Every function allocates nothing and keeps no state. */

#define VCS_ZCODE_SEALED_CAPSULE_PQ_VERSION 1u
#define VCS_ZCODE_SEALED_CAPSULE_PQ_ALG_SHAKE_192S 1u
#define VCS_ZCODE_SEALED_CAPSULE_PQ_ROOT_BYTES 32u
#define VCS_ZCODE_SEALED_CAPSULE_PQ_PK_BYTES 48u
#define VCS_ZCODE_SEALED_CAPSULE_PQ_SK_BYTES 96u
#define VCS_ZCODE_SEALED_CAPSULE_PQ_SIG_BYTES 16224u
#define VCS_ZCODE_SEALED_CAPSULE_PQ_PAYLOAD_BYTES 196u
#define VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES 16420u

/* Claims a sealer makes about one build. A flag bit outside
 * VCS_ZCODE_CAPSULE_PQ_KNOWN_FLAGS makes a capsule non-canonical. */
enum vcs_zcode_capsule_pq_flag {
    VCS_ZCODE_CAPSULE_PQ_DETERMINISTIC  = 1u << 0,
    VCS_ZCODE_CAPSULE_PQ_NETWORK_OFF    = 1u << 1,
    VCS_ZCODE_CAPSULE_PQ_REPRO_VERIFIED = 1u << 2,
};

#define VCS_ZCODE_CAPSULE_PQ_KNOWN_FLAGS 0x7u

/* The signed fields of one capsule, as signed and as verified. Every root
 * and the sealer key must be non-zero. The signature travels only on the
 * wire. */
struct vcs_zcode_sealed_capsule_pq {
    uint8_t source_root[VCS_ZCODE_SEALED_CAPSULE_PQ_ROOT_BYTES];
    uint8_t recipe_root[VCS_ZCODE_SEALED_CAPSULE_PQ_ROOT_BYTES];
    uint8_t policy_root[VCS_ZCODE_SEALED_CAPSULE_PQ_ROOT_BYTES];
    uint8_t artifact_root[VCS_ZCODE_SEALED_CAPSULE_PQ_ROOT_BYTES];
    uint64_t sealed_at_unix;
    uint32_t flags;
    uint8_t sealer_pk[VCS_ZCODE_SEALED_CAPSULE_PQ_PK_BYTES];
};

/* Writes the canonical capsule signed with sealer_sk, whose last
 * VCS_ZCODE_SEALED_CAPSULE_PQ_PK_BYTES must equal capsule->sealer_pk.
 * wire_cap must cover the whole wire. The capsule, the key, the whole
 * wire_out capacity and wire_len_out must not overlap. The signature is
 * verified through vcs_zcode_sealed_capsule_pq_verify before a byte is
 * written. BAD_INPUT names a refused argument or field, CRYPTO_FAILED a
 * signature that did not verify; either leaves wire_out and wire_len_out
 * untouched. The caller owns sealer_sk and wipes it. */
[[nodiscard]] enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_pq_sign(
    const struct vcs_zcode_sealed_capsule_pq *capsule,
    const uint8_t sealer_sk[VCS_ZCODE_SEALED_CAPSULE_PQ_SK_BYTES],
    uint8_t *wire_out, size_t wire_cap, size_t *wire_len_out);

/* Checks that wire holds exactly one canonical capsule
 * (VCS_ZCODE_SEALED_CAPSULE_PQ_WIRE_BYTES: no truncation, no trailing
 * bytes), then verifies the signature under
 * "z23.zcode.sealed_capsule.pq.v1". expected_sealer_pk (optional: NULL
 * allows any sealer) pins the 48-byte sealer key and is compared before the
 * costly signature check. capsule_out (optional) receives the verified
 * fields. All present buffers (wire, expected_sealer_pk and capsule_out)
 * must be pairwise disjoint, including the two read-only inputs; wrapping
 * address ranges are refused with BAD_INPUT. Malformed wire returns
 * BAD_WIRE; a pin mismatch or failed signature returns BAD_SIGNATURE. Nothing is
 * written unless VCS_ZCODE_CAPSULE_OK is returned. Consumers applying side
 * effects must deduplicate by capsule ID. */
[[nodiscard]] enum vcs_zcode_capsule_result vcs_zcode_sealed_capsule_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *expected_sealer_pk,
    struct vcs_zcode_sealed_capsule_pq *capsule_out);

/* SHA3-256 capsule ID of canonical fields, the content address of what was
 * sealed: the same for the signed and for the verified fields. Returns
 * false, writing nothing, for NULL or overlapping arguments or for a field
 * that is not canonical (zero root, unknown flag bit, zero sealer key). */
[[nodiscard]] bool vcs_zcode_sealed_capsule_pq_digest(
    const struct vcs_zcode_sealed_capsule_pq *capsule, uint8_t out_id[32]);

#endif /* ZCL_VCS_ZCODE_SEALED_CAPSULE_H */
