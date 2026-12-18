/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical HASH_PQ_ONLY artifact envelopes, without allocation. */
#ifndef ZCL_SLHDSA_ENVELOPE_H
#define ZCL_SLHDSA_ENVELOPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zcl_slhdsa_envelope_alg {
    ZCL_SLHDSA_ENV_SHAKE_192S = 1,
    ZCL_SLHDSA_ENV_SHAKE_256S = 2,
};

/* Domains contain 1..64 lowercase ASCII letters, digits or . _ : -.
 * Framing: "z23.slhdsa.env.v1" || NUL || alg || domain_len || domain
 * || le64(payload_len) || SHA3-256(payload), hashed with SHA3-256.
 * Signatures use deterministic pure FIPS 205 with an empty context.
 * This binds artifact type and bytes; callers enforce freshness/uniqueness
 * inside their payload when replay within the same domain matters.
 * Buffers must not overlap inputs or each other. NULL payload is valid only
 * with length zero. A NULL sig_len_out is rejected. On failure, a non-NULL
 * digest is cleared; signatures clear min(capacity, expected size) bytes and
 * a non-NULL length output is set to zero (unknown algorithms have size 0). */
[[nodiscard]] bool zcl_slhdsa_envelope_domain_valid(const char *domain);
[[nodiscard]] bool zcl_slhdsa_envelope_digest(enum zcl_slhdsa_envelope_alg alg,
    const char *domain, const uint8_t *payload, size_t payload_len,
    uint8_t out_digest[32]);
[[nodiscard]] size_t zcl_slhdsa_envelope_pk_len(enum zcl_slhdsa_envelope_alg alg);
[[nodiscard]] size_t zcl_slhdsa_envelope_sk_len(enum zcl_slhdsa_envelope_alg alg);
[[nodiscard]] size_t zcl_slhdsa_envelope_sig_len(enum zcl_slhdsa_envelope_alg alg);
[[nodiscard]] bool zcl_slhdsa_envelope_sign(enum zcl_slhdsa_envelope_alg alg,
    const char *domain, const uint8_t *payload, size_t payload_len,
    const uint8_t *sk, size_t sk_len, uint8_t *sig_out, size_t sig_cap,
    size_t *sig_len_out);
[[nodiscard]] bool zcl_slhdsa_envelope_verify(enum zcl_slhdsa_envelope_alg alg,
    const char *domain, const uint8_t *payload, size_t payload_len,
    const uint8_t *pk, size_t pk_len, const uint8_t *sig, size_t sig_len);
#endif
