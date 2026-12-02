/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Stateless domain-rooted signatures shared by VCS evidence codecs. */

#ifndef ZCLASSIC23_VCS_SIGNED_EVIDENCE_H
#define ZCLASSIC23_VCS_SIGNED_EVIDENCE_H

#include "slhdsa/slhdsa.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Process-wide crypto policy for VCS signed evidence.
 * - COMPAT: legacy Ed25519 and pure-PQ FIPS 205 SLH-DSA paths both active.
 * - PQ_ONLY: legacy Ed25519 seal/verify paths fail closed; only pure-PQ
 *   SLH-DSA paths operate (zero ECC dependency). Any unknown enum value
 *   clamps fail-closed to PQ_ONLY. */
enum vcs_signed_evidence_policy {
    VCS_SIGNED_EVIDENCE_POLICY_COMPAT = 0,
    VCS_SIGNED_EVIDENCE_POLICY_PQ_ONLY = 1,
};

void vcs_signed_evidence_policy_set(enum vcs_signed_evidence_policy policy);
enum vcs_signed_evidence_policy vcs_signed_evidence_policy_get(void);

/* These primitives define no wire format and own no state.  Domain length is
 * explicit because existing versioned codecs deliberately differ on whether
 * their terminating NUL is committed. */
bool vcs_signed_evidence_root(const char *domain, size_t domain_len,
                              const uint8_t *body, size_t body_len,
                              uint8_t out[32]);

bool vcs_signed_evidence_seal_root(const uint8_t root[32],
                                   const uint8_t secret[32],
                                   const uint8_t pubkey[32],
                                   uint8_t signature[64]);

bool vcs_signed_evidence_verify_root(const uint8_t root[32],
                                     const uint8_t signature[64],
                                     const uint8_t signer_pubkey[32],
                                     const uint8_t expected_signer[32]);

/* Pure-PQ FIPS 205 SLH-DSA keygen, hedged signing, and verification for
 * 32-byte domain-rooted evidence digests (zero ECC dependency). Output buffers
 * must match exact parameter lengths and must not overlap any input buffer. */
bool vcs_signed_evidence_keygen_slhdsa(enum zcl_slhdsa_param param,
                                       uint8_t *pubkey, size_t pubkey_len,
                                       uint8_t *secret, size_t secret_len);

bool vcs_signed_evidence_seal_root_slhdsa(enum zcl_slhdsa_param param,
                                          const uint8_t root[32],
                                          const uint8_t *ctx, size_t ctx_len,
                                          const uint8_t *secret,
                                          size_t secret_len,
                                          uint8_t *signature,
                                          size_t signature_len);

bool vcs_signed_evidence_verify_root_slhdsa(enum zcl_slhdsa_param param,
                                            const uint8_t root[32],
                                            const uint8_t *ctx, size_t ctx_len,
                                            const uint8_t *signature,
                                            size_t signature_len,
                                            const uint8_t *signer_pubkey,
                                            const uint8_t *expected_signer,
                                            size_t pubkey_len);

#endif
