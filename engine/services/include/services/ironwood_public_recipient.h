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
#endif
