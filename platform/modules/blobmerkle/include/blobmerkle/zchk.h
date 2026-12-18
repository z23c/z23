/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: allocation-free encrypted chunks for opaque blob storage. */
#ifndef BMERK_ZCHK_H
#define BMERK_ZCHK_H

#include "blobmerkle/blobmerkle.h"

#define ZCHK_SMALL_BYTES 4096u
#define ZCHK_BULK_BYTES 65536u
#define ZCHK_HEADER_BYTES 8u
#define ZCHK_MAX_PAYLOAD (ZCHK_BULK_BYTES - ZCHK_HEADER_BYTES)

enum zchk_mode {
    ZCHK_MODE_PRIVATE = 0,
    ZCHK_MODE_PUBLIC_GAMING = 1
};

struct zchk_options {
    enum zchk_mode mode;
    /* NULL selects fresh OS randomness in private mode. An explicit salt
     * must point to 32 fresh, unpredictable, secret bytes. Reuse exposes
     * equality. Public mode ignores this field and allows guessing content. */
    const uint8_t *salt;
};

/* Keep this capability secret. Only h, the ciphertext and tag go to storage.
 * Tier 0 is small, tier 1 is bulk. Ciphertext length reveals the tier. */
struct zchk_cap {
    uint8_t h[32], key[32], salt[32];
    enum zchk_mode mode;
};

/* All writable buffers must be disjoint from each other and all inputs.
 * Zero-initialized options (or NULL) select private mode. Empty input is
 * valid. Returns the smallest fitting bucket size, or zero on failure. */
size_t zchk_seal(const struct zchk_options *options,
                 const uint8_t *plain, size_t len,
                 uint8_t *cipher, size_t capacity,
                 uint8_t tag[32], struct zchk_cap *cap);

/* The expected locator must come from a trusted source. */
bool zchk_verify_stored(const uint8_t h[32], const uint8_t *cipher,
                        size_t bytes, const uint8_t tag[32]);

/* Authenticates before release. Clears all capacity bytes and *len on
 * failure. Requires one bulk bucket of stack for the private frame. */
bool zchk_open(const struct zchk_cap *cap, const uint8_t *cipher,
               size_t bytes, const uint8_t tag[32],
               uint8_t *plain, size_t capacity, size_t *len);

/* 1..BLOBMERKLE_MAX_CHUNKS ciphertexts of the same bucket size. Recovery
 * takes the original count with exactly one NULL slot. Verify the result
 * against the original locator and separately retained tag before use. */
bool zchk_parity_build(const uint8_t *const chunks[], size_t count,
                       size_t bytes, uint8_t *parity);
bool zchk_parity_recover(const uint8_t *const chunks[], size_t count,
                         size_t bytes, const uint8_t *parity, uint8_t *out);

#endif
