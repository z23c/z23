/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Allocation-free independently authenticated private-object chunks. */

#ifndef ZCL_SESSION_MESH_PRIVATE_OBJECT_CRYPTO_H
#define ZCL_SESSION_MESH_PRIVATE_OBJECT_CRYPTO_H

#include "session/mesh_private_object_proto.h"

#include <stddef.h>
#include <stdint.h>

/* Conservative hash-only post-quantum sizes (zero lattice, zero ECC):
 * 512-bit paired root secret and 256-bit per-object ephemeral salt. */
#define MESH_PRIVATE_OBJECT_HASH_PSK_BYTES 64u
#define MESH_PRIVATE_OBJECT_HASH_SALT_BYTES 32u

enum mesh_private_object_chunk_error {
    MESH_PRIVATE_OBJECT_CHUNK_OK = 0,
    MESH_PRIVATE_OBJECT_CHUNK_NULL,
    MESH_PRIVATE_OBJECT_CHUNK_OFFER,
    MESH_PRIVATE_OBJECT_CHUNK_INDEX,
    MESH_PRIVATE_OBJECT_CHUNK_SIZE,
    MESH_PRIVATE_OBJECT_CHUNK_KEY_MISMATCH,
    MESH_PRIVATE_OBJECT_CHUNK_DH,
    MESH_PRIVATE_OBJECT_CHUNK_KDF,
    MESH_PRIVATE_OBJECT_CHUNK_AUTH,
    MESH_PRIVATE_OBJECT_CHUNK_POLICY,
    MESH_PRIVATE_OBJECT_CHUNK_RNG,
    MESH_PRIVATE_OBJECT_CHUNK_OVERLAP,
};

/* Process-wide crypto policy for private-object chunk confidentiality.
 * COMPAT (default) allows legacy X25519 and strong hash-only PQ paths.
 * HASH_PQ_ONLY refuses legacy X25519 seal/open with
 * MESH_PRIVATE_OBJECT_CHUNK_POLICY before any ECC work while permitting
 * pure strong hash-only (SHA3-512 + HKDF-SHA3-256 + ChaCha20-Poly1305)
 * operations. Unknown enum values clamp fail-closed to HASH_PQ_ONLY. */
enum mesh_private_object_crypto_policy {
    MESH_PRIVATE_OBJECT_CRYPTO_COMPAT = 0,
    MESH_PRIVATE_OBJECT_CRYPTO_HASH_PQ_ONLY = 1,
};

void mesh_private_object_crypto_policy_set(
    enum mesh_private_object_crypto_policy policy);
enum mesh_private_object_crypto_policy
mesh_private_object_crypto_policy_get(void);

/* Return the exact plaintext and sealed lengths for one canonical chunk. */
enum mesh_private_object_chunk_error mesh_private_object_chunk_shape_v1(
    const struct mesh_private_object_offer_v1 *offer, uint32_t chunk_index,
    uint32_t *plaintext_bytes, uint32_t *sealed_bytes);

/* Pure hash-PQ chunk geometry validation without invoking X25519 or requiring
 * legacy ECC pubkey fields in `offer`. */
enum mesh_private_object_chunk_error mesh_private_object_chunk_shape_hash_v1(
    const struct mesh_private_object_offer_v1 *offer, uint32_t chunk_index,
    uint32_t *plaintext_bytes, uint32_t *sealed_bytes);

/* Derive the sender's ephemeral public key through the existing v1 key path. */
enum mesh_private_object_chunk_error mesh_private_object_ephemeral_public_v1(
    const uint8_t source_ephemeral_secret[32], uint8_t public_out[32]);

/* Bind the ephemeral public key into an offer through the existing v1 path. */
enum mesh_private_object_chunk_error mesh_private_object_ephemeral_offer_v1(
    struct mesh_private_object_offer_v1 *offer,
    const uint8_t source_ephemeral_secret[32]);

/* The sender's ephemeral secret and receiver's persistent Noise static secret
 * are accepted only at these narrow boundaries and cleansed from temporaries.
 * Caller buffers may alias neither input nor each other. */
enum mesh_private_object_chunk_error mesh_private_object_chunk_seal_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t source_ephemeral_secret[32], uint32_t chunk_index,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *sealed, size_t sealed_cap, size_t *sealed_len);

enum mesh_private_object_chunk_error mesh_private_object_chunk_open_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t target_noise_static_secret[32], uint32_t chunk_index,
    const uint8_t *sealed, size_t sealed_len,
    uint8_t *plaintext, size_t plaintext_cap, size_t *plaintext_len);

/* Generate a 512-bit paired hash-PSK or 256-bit per-object salt using
 * rng_fill. Cleanses the output buffer on RNG failure; refuses all-zero
 * output. Caller must cleanse `psk` when no longer needed. */
enum mesh_private_object_chunk_error mesh_private_object_hash_psk_generate(
    uint8_t psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES]);
enum mesh_private_object_chunk_error mesh_private_object_hash_salt_generate(
    uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES]);

/* Seal one private-object chunk using strong hash-only post-quantum crypto:
 * 512-bit paired PSK + 256-bit per-object salt + SHA3-512 + HKDF-SHA3-256 +
 * ChaCha20-Poly1305 (zero lattice, zero ECC). Rejects all-zero PSK or salt.
 * Output buffers must not overlap inputs or each other. */
enum mesh_private_object_chunk_error mesh_private_object_chunk_seal_hash_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t paired_psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES],
    const uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES],
    uint32_t chunk_index, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *sealed, size_t sealed_cap, size_t *sealed_len);

/* Open one strong hash-only sealed chunk (zero lattice, zero ECC). Cleanses
 * all derived secrets and, on authentication failure, cleanses
 * `plaintext[0..expected_plain)`. Output buffers must not overlap inputs. */
enum mesh_private_object_chunk_error mesh_private_object_chunk_open_hash_v1(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t paired_psk[MESH_PRIVATE_OBJECT_HASH_PSK_BYTES],
    const uint8_t object_salt[MESH_PRIVATE_OBJECT_HASH_SALT_BYTES],
    uint32_t chunk_index, const uint8_t *sealed, size_t sealed_len,
    uint8_t *plaintext, size_t plaintext_cap, size_t *plaintext_len);

/* V2: allocation-free SHA3-512 domain-separated per-chunk key and nonce.
 * PSKs contain 32..64 bytes; PSK and salt must be nonzero. Caller supplies a
 * fresh random offer salt and never reseals different bytes with that salt.
 * Binds pre-encryption metadata, root, index, count and length. Post-encryption
 * ciphertext root, request id and signature are authenticated by the offer.
 * The unused legacy ephemeral public-key slot is ignored.
 * Output buffers (including length) must not overlap any input or each other.
 * Authentication failure clears the expected plaintext; length is zero on
 * failure except NULL/overlap or oversized-capacity refusals, which leave
 * caller storage untouched.
 * Output capacity may exceed the chunk's size up to CHUNK_BYTES; input
 * lengths must be exact. Larger capacities are rejected. */
enum mesh_private_object_chunk_error mesh_private_object_chunk_shape_v2(
    const struct mesh_private_object_offer_v1 *offer, uint32_t chunk_index,
    uint32_t *plaintext_bytes, uint32_t *sealed_bytes);
enum mesh_private_object_chunk_error mesh_private_object_chunk_seal_v2(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t *psk, size_t psk_len, const uint8_t offer_salt[32],
    uint32_t chunk_index, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *sealed, size_t sealed_cap, size_t *sealed_len);
enum mesh_private_object_chunk_error mesh_private_object_chunk_open_v2(
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t *psk, size_t psk_len, const uint8_t offer_salt[32],
    uint32_t chunk_index, const uint8_t *sealed, size_t sealed_len,
    uint8_t *plaintext, size_t plaintext_cap, size_t *plaintext_len);

#endif /* ZCL_SESSION_MESH_PRIVATE_OBJECT_CRYPTO_H */
