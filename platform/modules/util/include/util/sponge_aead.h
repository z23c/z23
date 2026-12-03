/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * SHA3-256 sponge AEAD: detached and combined authenticated encryption API. */
#ifndef ZCL_UTIL_SPONGE_AEAD_H
#define ZCL_UTIL_SPONGE_AEAD_H

#include <stddef.h>
#include <stdint.h>

#define ZCL_SPONGE_AEAD_KEY_LEN 32
#define ZCL_SPONGE_AEAD_NONCE_LEN 24
#define ZCL_SPONGE_AEAD_TAG_LEN 32

/* Custom encrypt-then-MAC construction using FIPS 202 SHA3-256 primitives;
 * this AEAD itself is not a standardized FIPS construction. A key/nonce pair
 * MUST be unique: nonce reuse reveals the XOR of plaintexts. Key is 32 bytes,
 * nonce is 24 bytes and tag is 32 bytes. Combined encoding is ciphertext||tag.
 * NULL is accepted for zero-length AAD/data. Data buffers may be identical or
 * disjoint, never partially overlapping. Writable data/tag must not overlap
 * key, nonce or AAD; detached tag must be disjoint from data. On authentication
 * failure open wipes the entire requested plaintext range, including in-place
 * ciphertext. Other errors leave data untouched. Combined result-length
 * pointers must be separate from all buffers; their value is zero on error.
 *
 * With D = "z23-sponge-aead-v1/", H = SHA3-256, and each quoted domain
 * including one terminal NUL:
 * enc = H(D||"enc\0"||key||nonce), mac = H(D||"mac\0"||key||nonce).
 * Stream block i = H(D||"ks\0"||enc||nonce||LE64(i)), starting at i=0.
 * Ciphertext is plaintext XOR stream. Tag = H(D||"tag\0"||mac||nonce||
 * LE64(aad_len)||aad||LE64(ct_len)||ciphertext). */
typedef enum zcl_sponge_aead_status {
    ZCL_SPONGE_AEAD_OK = 0,
    ZCL_SPONGE_AEAD_ERR_INVALID_ARG,
    ZCL_SPONGE_AEAD_ERR_AUTH_FAILED,
    ZCL_SPONGE_AEAD_ERR_BUFFER_TOO_SMALL
} zcl_sponge_aead_status_t;

zcl_sponge_aead_status_t zcl_sponge_aead_seal(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t tag[32]);
zcl_sponge_aead_status_t zcl_sponge_aead_open(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
    const uint8_t tag[32], uint8_t *pt);
zcl_sponge_aead_status_t zcl_sponge_aead_seal_combined(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
    uint8_t *out, size_t out_cap, size_t *out_len);
zcl_sponge_aead_status_t zcl_sponge_aead_open_combined(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len,
    uint8_t *pt, size_t pt_cap, size_t *pt_len);

#endif
