/* purpose: Pure C23 radix-2 NTT, coset evaluation, and polynomial ops over Pallas Fp. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_NTT_H
#define ZCL_IRONWOOD_NTT_H
#include "ironwood_pallas_field.h"
#include "base/result.h"
#include <stddef.h>
#include <stdint.h>

enum { IRONWOOD_NTT_MAX_K = 14u };

/* Primitive 2^k-th root of unity in Pallas Fp (5^{(p-1)/2^k} mod p). */
struct zcl_result pallas_fp_omega(unsigned k, struct pallas_fp *out);
void pallas_fp_pow_u64(struct pallas_fp *out, const struct pallas_fp *base, uint64_t exp);
void pallas_fp_neg(struct pallas_fp *out, const struct pallas_fp *a);
static inline bool pallas_fp_is_zero(const struct pallas_fp *a) { return (a->limb[0] | a->limb[1] | a->limb[2] | a->limb[3]) == 0; }

/* In-place radix-2 Cooley-Tukey forward and inverse NTT of length 2^k (k <= 14). */
struct zcl_result pallas_ntt_forward(struct pallas_fp *a, unsigned k);
struct zcl_result pallas_ntt_inverse(struct pallas_fp *a, unsigned k);

/* Montgomery-form variants (inputs and outputs stay in Mont256 representation). */
struct zcl_result pallas_ntt_forward_m(struct pallas_fp *a, unsigned k);
struct zcl_result pallas_ntt_inverse_m(struct pallas_fp *a, unsigned k);

/* Evaluate coeff polynomial of length n <= 2^k_ext on coset g * <omega_{k_ext}> (g = 5). */
struct zcl_result pallas_ntt_coset_eval(const struct pallas_fp *coeffs, size_t n,
                                        unsigned k_ext, struct pallas_fp *evals_out);
struct zcl_result pallas_ntt_coset_eval_m(const struct pallas_fp *coeffs_m, size_t n,
                                          unsigned k_ext, struct pallas_fp *evals_m_out);

/* Convert coset evaluations on g * <omega_{k_ext}> back to monomial coefficients in-place. */
struct zcl_result pallas_ntt_coset_to_coeffs(struct pallas_fp *evals, unsigned k_ext);
struct zcl_result pallas_ntt_coset_to_coeffs_m(struct pallas_fp *evals_m, unsigned k_ext);

/* Evaluate monomial polynomial at x using Horner's rule. */
void pallas_poly_eval(const struct pallas_fp *coeffs, size_t n,
                      const struct pallas_fp *x, struct pallas_fp *out);
void pallas_poly_eval_m(const struct pallas_fp *coeffs_m, size_t n,
                        const struct pallas_fp *x_m, struct pallas_fp *out_m);

/* Compute q(X) = (f(X) - f(z)) / (X - z) of degree < n (q_out[n-1] = 0). */
void pallas_poly_div_x_minus_z(const struct pallas_fp *coeffs, size_t n,
                               const struct pallas_fp *z, struct pallas_fp *q_out);

/* Montgomery batch inversion: inverts all nonzero elements in place (zeros stay zero). */
struct zcl_result pallas_fp_batch_invert(struct pallas_fp *vals, size_t n);
struct zcl_result pallas_fp_batch_invert_m(struct pallas_fp *vals_m, size_t n);
#endif
