/* purpose: Expose the TurboSHAKE256-Wrap ordered record profile. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT */
#include "sha3/sha3.h"
#include "sha3/turboshake_wrap.h"
#include "shake_wrap_internal.h"

/* Published OD domains, rho=128, c=512 and 64-byte tags as in SHAKE256-Wrap.
 * XKCP KeccakOD uses DOM_SEP=0x00 for TurboSHAKE and 0x1f for SHAKE.
 * The high padding bit therefore makes the Turbo trailer end in 0x80. */
const struct wrap_profile wrap_turbo_profile = {
    keccak_p1600_12, WRAP_TURBOSHAKE_TRAILER, UINT32_C(0x54575250)
};

bool turboshake_wrap_init(struct turboshake_wrap_state *state, const uint8_t key[SHAKE_WRAP_KEY_SIZE])
{
    return wrap_init(&wrap_turbo_profile, state ? &state->wrap : NULL, key);
}

bool turboshake_wrap_seal(struct turboshake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity)
{
    return wrap_seal(&wrap_turbo_profile, state ? &state->wrap : NULL,
        ad, ad_len, plaintext, plaintext_len, ciphertext, capacity);
}

bool turboshake_wrap_open(struct turboshake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity)
{
    return wrap_open(&wrap_turbo_profile, state ? &state->wrap : NULL,
        ad, ad_len, ciphertext, ciphertext_len, plaintext, capacity);
}

void turboshake_wrap_destroy(struct turboshake_wrap_state *state)
{
    if (state) shake_wrap_destroy(&state->wrap);
}
