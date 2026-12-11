/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * purpose: Define ordered TurboSHAKE256-Wrap record protection. */
#ifndef ZCL_SHA3_TURBOSHAKE_WRAP_H
#define ZCL_SHA3_TURBOSHAKE_WRAP_H

#include "sha3/shake_wrap.h"

/* TurboSHAKE256-Wrap (Daemen et al., EuroS&P 2025). Uses the
 * shake_wrap.h limits and ownership, nonce and failure contracts.
 * Derive separate keys for each suite and direction.
 * The OD trailer ends in 0x80 and the permutation uses the last 12 rounds. */
struct turboshake_wrap_state { struct shake_wrap_state wrap; };

bool turboshake_wrap_init(struct turboshake_wrap_state *state, const uint8_t key[SHAKE_WRAP_KEY_SIZE]);
bool turboshake_wrap_seal(struct turboshake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity);
bool turboshake_wrap_open(struct turboshake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity);
void turboshake_wrap_destroy(struct turboshake_wrap_state *state);


bool turboshake_wrap_seal_x4(struct turboshake_wrap_state *const states[4],
    const struct shake_wrap_seal_job jobs[4], size_t ad_len, size_t plaintext_len);
bool turboshake_wrap_seal_x8(struct turboshake_wrap_state *const states[8],
    const struct shake_wrap_seal_job jobs[8], size_t ad_len, size_t plaintext_len);

#endif
