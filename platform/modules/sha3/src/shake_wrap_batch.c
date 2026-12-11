/* purpose: Seal groups of independent, equal-length SHAKE and TurboSHAKE Wrap records. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT */
#include "sha3/turboshake_wrap.h"
#include "shake_wrap_internal.h"

bool shake_wrap_seal_x4(struct shake_wrap_state *const states[4],
    const struct shake_wrap_seal_job jobs[4], size_t ad_len, size_t plaintext_len)
{
    return wrap_seal_batch(&wrap_shake_profile, states, states, jobs, ad_len, plaintext_len, 4, keccak_p1600_batch_x4, 0);
}

bool shake_wrap_seal_x8(struct shake_wrap_state *const states[8],
    const struct shake_wrap_seal_job jobs[8], size_t ad_len, size_t plaintext_len)
{
    return wrap_seal_batch(&wrap_shake_profile, states, states, jobs, ad_len, plaintext_len, 8, keccak_p1600_batch_x8, 0);
}

static bool turbo_seal_batch(struct turboshake_wrap_state *const *states,
    const struct shake_wrap_seal_job *jobs, size_t ad_len, size_t len,
    unsigned width, keccak_batch_kernel kernel)
{
    if (!states) return false;
    struct shake_wrap_state *shared[WRAP_MAX_BATCH];
    for (unsigned i = 0; i < width; ++i) shared[i] = states[i] ? &states[i]->wrap : NULL;
    return wrap_seal_batch(&wrap_turbo_profile, shared, states, jobs, ad_len, len, width, kernel, 12);
}

bool turboshake_wrap_seal_x4(struct turboshake_wrap_state *const states[4],
    const struct shake_wrap_seal_job jobs[4], size_t ad_len, size_t plaintext_len)
{
    return turbo_seal_batch(states, jobs, ad_len, plaintext_len, 4, keccak_p1600_batch_x4);
}

bool turboshake_wrap_seal_x8(struct turboshake_wrap_state *const states[8],
    const struct shake_wrap_seal_job jobs[8], size_t ad_len, size_t plaintext_len)
{
    return turbo_seal_batch(states, jobs, ad_len, plaintext_len, 8, keccak_p1600_batch_x8);
}
