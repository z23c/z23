/* purpose: Pure C23 PostNu6_3 Halo2 circuit witness gadgets (range, curve, Sinsemilla, Poseidon). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_CIRCUIT_GADGETS_H
#define ZCL_IRONWOOD_CIRCUIT_GADGETS_H

#include "ironwood_circuit_math.h"
#include "ironwood_fq.h"
#include "ironwood_pallas_field.h"
#include "base/result.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    IW_CIRCUIT_COLS = 10u,
    IW_CIRCUIT_ROWS = 2048u,
    IW_CIRCUIT_REGIONS = 395u
};

struct iw_grid {
    struct pallas_fp (*adv)[IW_CIRCUIT_ROWS]; /* [10][2048] */
    uint16_t reg;
    const struct ironwood_sinsemilla_generators *sins;
};

struct iw_piece {
    struct pallas_fp val;
    size_t num_words;
};

static inline bool iw_fp_is_zero(const struct pallas_fp *a) {
    return (a->limb[0] | a->limb[1] | a->limb[2] | a->limb[3]) == 0u;
}
static inline bool iw_fp_eq(const struct pallas_fp *a, const struct pallas_fp *b) {
    return memcmp(a, b, sizeof(*a)) == 0;
}
static inline void iw_fp_zero(struct pallas_fp *a) {
    memset(a, 0, sizeof(*a));
}
static inline void iw_fp_neg(struct pallas_fp *out, const struct pallas_fp *a) {
    struct pallas_fp z = {0};
    pallas_fp_sub(out, &z, a);
}
static inline void iw_fp_sq(struct pallas_fp *out, const struct pallas_fp *a) {
    pallas_fp_mul(out, a, a);
}

/* Field and bit helpers */
struct pallas_fp iw_fp_u64(uint64_t v);
struct pallas_fp iw_fp_pow2(unsigned n);
struct pallas_fp iw_fp_tp(void);
struct pallas_fp iw_fp_inv0(const struct pallas_fp *a);
struct pallas_fp iw_fp_bitrange(const struct pallas_fp *v, size_t lo, size_t hi);
void iw_fp_to_bits(const struct pallas_fp *v, uint8_t bits[256]);
void iw_fq_to_bits(const struct pallas_fq *v, uint8_t bits[256]);

/* Grid cursor & basic region writers */
uint16_t iw_next_reg(struct iw_grid *g);
void iw_assign_free(struct iw_grid *g, size_t col, struct pallas_fp val);
void iw_witness_pt(struct iw_grid *g, struct pallas_affine pt);
void iw_constrain_eq(struct iw_grid *g);
void iw_add_cell(struct iw_grid *g, struct pallas_fp a, struct pallas_fp b,
                 struct pallas_fp *out);
void iw_cond_swap(struct iw_grid *g, size_t chip, struct pallas_fp a, struct pallas_fp b,
                  bool swap, struct pallas_fp *out_a, struct pallas_fp *out_b);

/* Range checks (10-bit running sum and short <10-bit shift check) in adv[9] */
void iw_range_check(struct iw_grid *g, struct pallas_fp val, size_t num_words,
                    struct pallas_fp *zs_out);
void iw_short_check(struct iw_grid *g, struct pallas_fp val, size_t num_bits);

/* Curve point additions and fixed/variable-base scalar multiplications */
void iw_add_complete_at(struct iw_grid *g, size_t r, struct pallas_affine p,
                        struct pallas_affine q, struct pallas_affine *out);
void iw_add_complete(struct iw_grid *g, struct pallas_affine p, struct pallas_affine q,
                     struct pallas_affine *out);
struct zcl_result iw_mul_fixed_full(struct iw_grid *g, enum ironwood_fixed_base_id id,
                                    const struct pallas_fq *scalar, struct pallas_affine *out);
struct zcl_result iw_mul_fixed_base(struct iw_grid *g, enum ironwood_fixed_base_id id,
                                    struct pallas_fp scalar, struct pallas_affine *out);
struct zcl_result iw_mul_fixed_short(struct iw_grid *g, enum ironwood_fixed_base_id id,
                                     struct pallas_fp mag, struct pallas_fp sign,
                                     struct pallas_affine *out);
struct zcl_result iw_mul_var_base(struct iw_grid *g, struct pallas_fp scalar,
                                  struct pallas_affine base, struct pallas_affine *out);

/* Sinsemilla & Poseidon gadgets */
void iw_witness_piece(struct iw_grid *g, size_t chip, struct pallas_fp val);
struct zcl_result iw_sinsemilla_hash(struct iw_grid *g, size_t chip, struct pallas_affine q_pt,
                                     const struct iw_piece *pieces, size_t n_pieces,
                                     struct pallas_affine *out_pt,
                                     struct pallas_fp *z1_out, struct pallas_fp *z13_out);
void iw_poseidon_hash2(struct iw_grid *g, struct pallas_fp in0, struct pallas_fp in1,
                       struct pallas_fp *out);

#endif
