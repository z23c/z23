/* purpose: Pure C23 Orchard PostNu6_3 action witness synthesis and Halo2 bundle prover. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_SERVICES_IRONWOOD_CIRCUIT_H
#define ZCL_SERVICES_IRONWOOD_CIRCUIT_H

#include "base/result.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* All private/public inputs for one PostNu6_3 Orchard/Ironwood Action proof. */
struct ironwood_action_witness_input {
    uint8_t path[32][32];       /* 32 Merkle siblings (Pallas Fp LE bytes, leaf-to-root) */
    uint32_t pos;               /* 32-bit leaf position in note commitment tree */
    uint8_t g_d_old_x[32];      /* Non-identity Pallas affine point g_d_old (Fp LE) */
    uint8_t g_d_old_y[32];
    uint8_t pk_d_old_x[32];     /* Non-identity Pallas affine point pk_d_old (Fp LE) */
    uint8_t pk_d_old_y[32];
    uint64_t v_old;
    uint8_t rho_old[32];        /* Pallas Fp LE */
    uint8_t psi_old[32];        /* Pallas Fp LE */
    uint8_t rcm_old[32];        /* Pallas Fq LE */
    uint8_t cm_old_x[32];       /* Pallas affine point cm_old (Fp LE) */
    uint8_t cm_old_y[32];
    uint8_t alpha[32];          /* Spend-auth randomizer (Pallas Fq LE) */
    uint8_t ak_x[32];           /* Spend validating key point ak_P (Fp LE) */
    uint8_t ak_y[32];
    uint8_t nk[32];             /* Nullifier deriving key (Pallas Fp LE) */
    uint8_t rivk[32];           /* CommitIvk randomness (Pallas Fq LE) */
    uint8_t g_d_new_x[32];      /* Non-identity Pallas affine point g_d_new (Fp LE) */
    uint8_t g_d_new_y[32];
    uint8_t pk_d_new_x[32];     /* Non-identity Pallas affine point pk_d_new (Fp LE) */
    uint8_t pk_d_new_y[32];
    uint64_t v_new;
    uint8_t psi_new[32];        /* Pallas Fp LE */
    uint8_t rcm_new[32];        /* Pallas Fq LE */
    uint8_t rcv[32];            /* Value commitment trapdoor (Pallas Fq LE) */
    uint8_t anchor[32];         /* Bundle Merkle root public input (Pallas Fp LE) */
    bool enable_spends;
    bool enable_outputs;
    bool disable_cross_address;
};

/* Synthesize one action's 10 public inputs (32B LE each) and 10 x 2048 advice matrix. */
struct zcl_result ironwood_circuit_synthesize_action_bytes(
    const struct ironwood_action_witness_input *in,
    uint8_t instances_out[10][32],
    uint8_t *advice_out /* optional: 10 * 2048 * 32 bytes */);

/* Prove an N-action PostNu6_3 bundle purely in C23.
 * proof_out must have capacity >= 2720 + 2272 * n_actions bytes. */
struct zcl_result ironwood_circuit_prove_bundle(
    const struct ironwood_action_witness_input *actions,
    size_t n_actions,
    uint8_t *proof_out,
    size_t proof_cap,
    size_t *proof_len_out);

#endif
