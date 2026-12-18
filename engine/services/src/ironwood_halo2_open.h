/* purpose: Pure C23 Vesta basis cache, Halo2 transcript writer, and 5-set multiopen + IPA prover. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_HALO2_OPEN_H
#define ZCL_IRONWOOD_HALO2_OPEN_H

#include "ironwood_vesta_point.h"
#include "services/ironwood_halo2_transcript.h"
#include "services/ironwood_multiopen.h"
#include "services/ironwood_opening_equation.h"
#include "base/result.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    IRONWOOD_HALO2_DOMAIN_K = 11u,
    IRONWOOD_HALO2_DOMAIN_N = 2048u,
    IRONWOOD_HALO2_EXT_K = 14u,
    IRONWOOD_HALO2_EXT_N = 16384u,
    IRONWOOD_HALO2_BLINDING = 5u,
    IRONWOOD_HALO2_USABLE_ROWS = 2042u
};

struct ironwood_halo2_basis {
    struct vesta_affine g[IRONWOOD_HALO2_DOMAIN_N];
    struct vesta_affine u;
    struct vesta_affine w;
    /* Precomputed Montgomery-form resident basis for accelerated MSM / IPA. */
    struct vesta_affine_m g_m[IRONWOOD_HALO2_DOMAIN_N];
    struct vesta_affine_m u_m;
    struct vesta_affine_m w_m;
};

struct ironwood_halo2_rng {
    uint8_t key[32];
    uint64_t counter;
};

struct ironwood_proof_writer {
    uint8_t *buf;
    size_t cap;
    size_t pos;
};

struct zcl_result ironwood_halo2_basis_get(const struct ironwood_halo2_basis **out);
struct zcl_result ironwood_halo2_rng_init(struct ironwood_halo2_rng *rng,
                                          const uint8_t *deterministic_seed32);
struct zcl_result ironwood_halo2_rng_fp(struct ironwood_halo2_rng *rng, struct pallas_fp *out);

struct zcl_result ironwood_halo2_commit_coeff(const struct pallas_fp poly[IRONWOOD_HALO2_DOMAIN_N],
                                              const struct pallas_fp *blind,
                                              uint8_t out_wire[32],
                                              uint8_t out_affine[64]);

struct zcl_result ironwood_halo2_commit_nonidentity(
    const struct pallas_fp poly[IRONWOOD_HALO2_DOMAIN_N],
    struct ironwood_halo2_rng *rng,
    struct pallas_fp *blind_out,
    uint8_t out_wire[32],
    uint8_t out_affine[64]);

/* Split commitment helpers so prover batches can run MSMs across cores in parallel
 * while keeping blinding RNG sampling and transcript writes strictly deterministic. */
struct zcl_result ironwood_halo2_msm_basis(const struct pallas_fp poly[IRONWOOD_HALO2_DOMAIN_N],
                                           bool parallel,
                                           struct vesta_point_m *base_out);

struct zcl_result ironwood_halo2_blind_nonidentity(const struct vesta_point_m *base_pt,
                                                   struct ironwood_halo2_rng *rng,
                                                   struct pallas_fp *blind_out,
                                                   uint8_t out_wire[32],
                                                   uint8_t out_affine[64]);

struct zcl_result ironwood_halo2_write_point(struct ironwood_halo2_transcript *t,
                                             struct ironwood_proof_writer *w,
                                             const uint8_t wire[32],
                                             const uint8_t affine[64]);

struct zcl_result ironwood_halo2_write_scalar(struct ironwood_halo2_transcript *t,
                                              struct ironwood_proof_writer *w,
                                              const struct pallas_fp *val);

struct zcl_result ironwood_halo2_squeeze_scalar(struct ironwood_halo2_transcript *t,
                                                struct pallas_fp *out);

/* Emit the 992-byte PostNu6_3 5-set multiopen + 11-round IPA opening tail.
 * Transcript must be positioned immediately after squeezing x1. */
struct zcl_result ironwood_halo2_multiopen_ipa_prove(
    struct ironwood_halo2_transcript *t,
    struct ironwood_proof_writer *w,
    struct ironwood_halo2_rng *rng,
    const struct pallas_fp *x,
    const struct pallas_fp q_polys[IRONWOOD_MULTIOPEN_SETS][IRONWOOD_HALO2_DOMAIN_N],
    const struct pallas_fp q_blinds[IRONWOOD_MULTIOPEN_SETS]);

#endif
