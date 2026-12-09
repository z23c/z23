/* purpose: Pure C23 Pallas affine math, Tonelli-Shanks sqrt, and Orchard fixed-base tables. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_CIRCUIT_MATH_H
#define ZCL_IRONWOOD_CIRCUIT_MATH_H

#include "ironwood_fq.h"
#include "ironwood_pallas_field.h"
#include "ironwood_pallas_point.h"
#include "base/result.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    IW_FIXED_H = 8u,
    IW_FIXED_WINDOWS_FULL = 85u,
    IW_FIXED_WINDOWS_SHORT = 22u,
    IW_SINSEMILLA_K = 10u,
    IW_SINSEMILLA_N = 1024u
};

enum ironwood_fixed_base_id {
    IW_BASE_NULLIFIER_K = 0,
    IW_BASE_COMMIT_IVK_R = 1,
    IW_BASE_VALUE_COMMIT_R = 2,
    IW_BASE_NOTE_COMMIT_R = 3,
    IW_BASE_SPEND_AUTH_G = 4,
    IW_BASE_VALUE_COMMIT_V = 5,
    IW_BASE_COUNT = 6
};

struct pallas_affine {
    struct pallas_fp x, y;
    bool infinity;
};

struct ironwood_fixed_base_table {
    size_t num_windows;
    struct pallas_affine generator;
    struct pallas_affine pts[IW_FIXED_WINDOWS_FULL][IW_FIXED_H];
    struct pallas_fp lagrange[IW_FIXED_WINDOWS_FULL][IW_FIXED_H];
    struct pallas_fp u[IW_FIXED_WINDOWS_FULL][IW_FIXED_H];
    uint32_t z[IW_FIXED_WINDOWS_FULL];
};

struct ironwood_sinsemilla_generators {
    struct pallas_affine q_merkle;
    struct pallas_affine s[IW_SINSEMILLA_N];
};

/* Tonelli-Shanks square root in Pallas Fp. Returns error if non-residue. */
struct zcl_result pallas_fp_sqrt(struct pallas_fp *out, const struct pallas_fp *a);

/* Pallas affine conversions and curve arithmetic (identity represented as infinity=true). */
struct zcl_result pallas_point_to_affine(const struct pallas_point *p, struct pallas_affine *out);
struct zcl_result pallas_point_decode_affine(const uint8_t enc[32], struct pallas_affine *out);
void pallas_point_from_affine(struct pallas_point *out, const struct pallas_affine *a);
void pallas_affine_add_complete(const struct pallas_affine *p, const struct pallas_affine *q,
                                struct pallas_affine *out);
struct zcl_result pallas_affine_mul_fq(const struct pallas_affine *base,
                                       const struct pallas_fq *scalar,
                                       struct pallas_affine *out);

/* Precomputed Orchard fixed-base tables (cached via pthread_once). */
struct zcl_result ironwood_fixed_base_get(enum ironwood_fixed_base_id id,
                                          const struct ironwood_fixed_base_table **out);

/* Decoded 1024 Sinsemilla generators from resident Merkle parameters (cached). */
struct zcl_result ironwood_sinsemilla_table_get(const struct ironwood_sinsemilla_generators **out);

/* Pallas P128Pow5T3 Poseidon round constants (64 x 3) and MDS matrix (3 x 3). */
void ironwood_poseidon_p128_params(struct pallas_fp rc[64][3], struct pallas_fp mds[3][3]);

#endif

