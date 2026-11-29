/* purpose: Encode and encrypt prepared public Ironwood V3 recipient-note fixtures. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_PUBLIC_RECIPIENT_H
#define ZCL_IRONWOOD_PUBLIC_RECIPIENT_H
#include "base/result.h"
#include <stdint.h>

struct ironwood_public_recipient_note {
    uint8_t diversifier[11], rseed[32], memo[512];
    uint64_t value;
};

/* The caller supplies the agreed point encoding and the corresponding ephemeral
 * public key for one output. A fresh encryption context is required per output.
 * This public-vector primitive performs no Pallas agreement or validation.
 * On failure the caller's ciphertext is unchanged. */
struct zcl_result ironwood_public_recipient_encrypt(
    const struct ironwood_public_recipient_note *note, const uint8_t shared[32],
    const uint8_t epk[32], uint8_t ciphertext[580]);

struct ironwood_public_recipient_output {
    uint8_t cmx[32], epk[32], enc_ciphertext[580];
};

/* Reconstruct the three recipient output fields from public V3 fixture data.
 * rho is the action's canonical prior nullifier. The caller supplies the
 * public receiver (note diversifier and pk_d), value, seed and memo. This
 * research API is not qualified for wallet secrets. On failure out is unchanged. */
struct zcl_result ironwood_public_recipient_output_build(
    const struct ironwood_public_recipient_note *note, const uint8_t pk_d[32],
    const uint8_t rho[32], struct ironwood_public_recipient_output *out);

/* Recover a public V3 test note with its fixture IVK. Bind the opened note
 * to the supplied action nullifier, commitment and ephemeral key. Failure
 * preserves out. Qualification is limited to public fixtures. */
struct zcl_result ironwood_public_recipient_recover(
    const struct ironwood_public_recipient_output *output, const uint8_t ivk[32],
    const uint8_t rho[32], struct ironwood_public_recipient_note *out);
#endif
