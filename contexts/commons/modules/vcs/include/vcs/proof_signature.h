/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Ed25519 checks for proof tickets and checkpoints, with a
 *          process-local memo of signatures this process already verified.
 *
 * Rebuilding proof history checks each ticket signature in three passes
 * (checkpoint ancestry, delta selection, receiver sync) and admission
 * checks it once more. Each check is a full Ed25519 verification of the
 * same bytes. This memo keeps the checks and removes the repeated work.
 *
 * The memo holds only a true verdict that ed25519_verify returned in this
 * process. Its key is a salted SHA3-256 over the public key, signature and
 * signed message, so a hit means these exact bytes verified here before. A
 * miss, a refused signature, a missing salt or a failed allocation runs the
 * full verification. A refusal is never remembered. Nothing is written to
 * disk: a restarted process verifies every signature again.
 *
 * The table is bounded (2^17 keys, 4 MiB, allocated on first use). At
 * three-quarters full it is cleared, so behavior is exact below that load
 * and never worse than one verification per check above it. */

#ifndef ZCL_VCS_PROOF_SIGNATURE_H
#define ZCL_VCS_PROOF_SIGNATURE_H

#include "slhdsa/slhdsa.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Platform verification policy for proof signatures:
 * - VCS_CRYPTO_POLICY_COMPAT: accept both legacy Ed25519 and post-quantum
 *   FIPS 205 SLH-DSA (migration default).
 * - VCS_CRYPTO_POLICY_PQ_ONLY: refuse ECC (Ed25519) fail-closed even for
 *   valid or previously memoized signatures; accept only hash-based SLH-DSA. */
enum vcs_crypto_policy {
    VCS_CRYPTO_POLICY_COMPAT = 0,
    VCS_CRYPTO_POLICY_PQ_ONLY = 1
};

void vcs_proof_signature_policy_set(enum vcs_crypto_policy policy);
enum vcs_crypto_policy vcs_proof_signature_policy_get(void);

/* Same verdict as ed25519_verify(sig, msg, msg_len, pubkey) under COMPAT;
 * always returns false (refused) under VCS_CRYPTO_POLICY_PQ_ONLY. */
bool vcs_proof_signature_verify(const uint8_t sig[64], const uint8_t *msg,
                                size_t msg_len, const uint8_t pubkey[32]);

/* Pure FIPS 205 SLH-DSA (SHAKE-128s / SHAKE-192s) keygen, hedged sign, and
 * memoized verify with zero ECC dependency. Permitted under both COMPAT and
 * VCS_CRYPTO_POLICY_PQ_ONLY. */
bool vcs_proof_signature_keygen_slhdsa(enum zcl_slhdsa_param param,
                                       uint8_t *pk, size_t pk_len,
                                       uint8_t *sk, size_t sk_len);

bool vcs_proof_signature_sign_slhdsa(enum zcl_slhdsa_param param,
                                     const uint8_t *sk, size_t sk_len,
                                     const uint8_t *ctx, size_t ctx_len,
                                     const uint8_t *msg, size_t msg_len,
                                     uint8_t *sig, size_t sig_len);

bool vcs_proof_signature_verify_slhdsa(enum zcl_slhdsa_param param,
                                       const uint8_t *sig, size_t sig_len,
                                       const uint8_t *ctx, size_t ctx_len,
                                       const uint8_t *msg, size_t msg_len,
                                       const uint8_t *pk, size_t pk_len);

/* Process-lifetime counts. `verified` and `refused` are full verifications
 * (or policy refusals); `reused` are checks answered by the memo. */
struct vcs_proof_signature_stats {
    uint64_t verified;
    uint64_t refused;
    uint64_t reused;
};

void vcs_proof_signature_stats(struct vcs_proof_signature_stats *out);

/* Drop every remembered verdict, leaving the state a new process starts
 * with. Counts are kept. */
void vcs_proof_signature_forget(void);

#endif
