/* purpose: Pure C23 Halo2 0.4.0 PostNu6_3 prover for Ironwood action bundles. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_HALO2_PROVER_H
#define ZCL_IRONWOOD_HALO2_PROVER_H

#include "ironwood_halo2_open.h"
#include "base/result.h"
#include <stddef.h>
#include <stdint.h>

enum {
    IRONWOOD_HALO2_NUM_FIXED = 29u,
    IRONWOOD_HALO2_NUM_SIGMA = 15u,
    IRONWOOD_HALO2_NUM_ADVICE = 10u,
    IRONWOOD_HALO2_NUM_LOOKUPS = 3u,
    IRONWOOD_HALO2_NUM_PERM_SETS = 3u,
    IRONWOOD_HALO2_QUOTIENT_CHUNKS = 8u
};

struct ironwood_proving_key;

/* Allocate and precompute a PostNu6_3 proving key from Lagrange-basis fixed
 * (29 x 2048) and permutation sigma (15 x 2048) columns. */
struct zcl_result ironwood_proving_key_create(
    const struct pallas_fp fixed_lagrange[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N],
    const struct pallas_fp sigma_lagrange[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N],
    struct ironwood_proving_key **out);

void ironwood_proving_key_destroy(struct ironwood_proving_key *pk);

/* Verify all 44 VK commitments (15 sigma + 29 fixed) match the pinned
 * PostNu6_3 verification key byte-for-byte. */
struct zcl_result ironwood_proving_key_verify_vk(const struct ironwood_proving_key *pk);

/* Per-action witness and public-input columns for PostNu6_3 proving.
 * `instances[10]` holds the 10 public instance rows (rows 10..2047 are zero).
 * `advice[10][2048]` holds the synthesized advice witness in rows 0..2041;
 * rows 2042..2047 are overwritten with random blinding scalars internally. */
struct ironwood_action_witness {
    struct pallas_fp instances[10];
    struct pallas_fp advice[IRONWOOD_HALO2_NUM_ADVICE][IRONWOOD_HALO2_DOMAIN_N];
};

/* Generate a canonical PostNu6_3 Halo2 proof of length (2720 + 2272 * actions).
 * If `deterministic_seed32` is NULL, cryptographic randomness is used. */
struct zcl_result ironwood_halo2_prove(const struct ironwood_proving_key *pk,
                                       const struct ironwood_action_witness *actions,
                                       size_t action_count,
                                       const uint8_t *deterministic_seed32,
                                       uint8_t *proof_out,
                                       size_t proof_size);

#endif

