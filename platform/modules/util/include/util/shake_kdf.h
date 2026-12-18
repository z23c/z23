/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * purpose: HASH_PQ_ONLY domain-separated SHAKE256 key derivation and MAC. */
#ifndef ZCL_SHA3_SHAKE_KDF_H
#define ZCL_SHA3_SHAKE_KDF_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Domains are NUL-terminated ASCII [a-z0-9._:-], 1..64 bytes. All nonempty
 * spans must designate valid objects. Output is caller-owned; all inputs are
 * consumed before output is written. Failures wipe the supplied output span.
 * Lengths are public. No allocation, OpenSSL, ECC or lattice dependency.
 * Uses FIPS 202 SHAKE256 with the Z23 v1 framing, not NIST SP 800-185 KMAC.
 * Protocol callers own key entropy, domain choice and replay protection. */
bool zcl_shake_kdf_domain_valid(const char *domain);
bool zcl_shake_kdf_derive(const char *domain,
    const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
    const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
bool zcl_shake_mac_compute(const char *domain,
    const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
    uint8_t out_tag[32]);
bool zcl_shake_mac_verify(const char *domain,
    const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
    const uint8_t expected_tag[32]);
#endif
