/* purpose: Pure C23 radix-2 NTT, coset evaluation, and polynomial ops over Pallas Fp. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_ntt.h"
#include "base/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

static void fp_pow_limbs(struct pallas_fp *out, const struct pallas_fp *base,
                         const uint64_t exp[4])
{
    struct pallas_fp res = {{1, 0, 0, 0}}, acc = *base;
    for (int w = 0; w < 4; ++w) {
        uint64_t bits = exp[w];
        for (int b = 0; b < 64; ++b) {
            if ((bits >> b) & 1u) pallas_fp_mul(&res, &res, &acc);
            pallas_fp_mul(&acc, &acc, &acc);
        }
    }
    *out = res;
}

void pallas_fp_pow_u64(struct pallas_fp *out, const struct pallas_fp *base, uint64_t exp)
{
    uint64_t limbs[4] = {exp, 0, 0, 0};
    fp_pow_limbs(out, base, limbs);
}

void pallas_fp_neg(struct pallas_fp *out, const struct pallas_fp *a)
{
    static const struct pallas_fp zero = {{0, 0, 0, 0}};
    pallas_fp_sub(out, &zero, a);
}


struct zcl_result pallas_fp_omega(unsigned k, struct pallas_fp *out)
{
    if (!out || k > 32u) return ZCL_ERR(-1, "pallas_fp_omega: invalid k");
    /* p - 1 = 2^32 * T_p, generator = 5 => root_2^32 = 5^{T_p} mod p */
    static const uint64_t tp[4] = {
        0x094cf91b992d30edULL, 0x00000000224698fcULL,
        0x0000000000000000ULL, 0x0000000040000000ULL
    };
    struct pallas_fp five = {{5, 0, 0, 0}}, w;
    fp_pow_limbs(&w, &five, tp);
    for (unsigned s = 32u; s > k; --s) pallas_fp_mul(&w, &w, &w);
    *out = w;
    return ZCL_OK;
}

static size_t bit_reverse(size_t x, unsigned k)
{
    size_t r = 0;
    for (unsigned i = 0; i < k; ++i) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

static struct zcl_result ntt_core(struct pallas_fp *a, unsigned k, const struct pallas_fp *root)
{
    size_t n = (size_t)1u << k;
    for (size_t i = 0; i < n; ++i) {
        size_t j = bit_reverse(i, k);
        if (i < j) {
            struct pallas_fp tmp = a[i];
            a[i] = a[j];
            a[j] = tmp;
        }
    }
    for (unsigned s = 1; s <= k; ++s) {
        size_t m = (size_t)1u << s;
        size_t half = m >> 1;
        struct pallas_fp wm = *root;
        for (unsigned d = s; d < k; ++d) pallas_fp_mul(&wm, &wm, &wm);
        for (size_t start = 0; start < n; start += m) {
            struct pallas_fp w = {{1, 0, 0, 0}};
            for (size_t j = 0; j < half; ++j) {
                struct pallas_fp u = a[start + j];
                struct pallas_fp v;
                pallas_fp_mul(&v, &a[start + j + half], &w);
                pallas_fp_add(&a[start + j], &u, &v);
                pallas_fp_sub(&a[start + j + half], &u, &v);
                pallas_fp_mul(&w, &w, &wm);
            }
        }
    }
    return ZCL_OK;
}

struct zcl_result pallas_ntt_forward(struct pallas_fp *a, unsigned k)
{
    if (!a || k > IRONWOOD_NTT_MAX_K) return ZCL_ERR(-1, "pallas_ntt_forward: invalid args");
    if (k == 0) return ZCL_OK;
    struct pallas_fp w;
    struct zcl_result r = pallas_fp_omega(k, &w);
    if (!r.ok) return r;
    return ntt_core(a, k, &w);
}

struct zcl_result pallas_ntt_inverse(struct pallas_fp *a, unsigned k)
{
    if (!a || k > IRONWOOD_NTT_MAX_K) return ZCL_ERR(-1, "pallas_ntt_inverse: invalid args");
    if (k == 0) return ZCL_OK;
    struct pallas_fp w, w_inv, n_fp = {{(uint64_t)1u << k, 0, 0, 0}}, n_inv;
    struct zcl_result r = pallas_fp_omega(k, &w);
    if (r.ok) r = pallas_fp_invert(&w_inv, &w);
    if (r.ok) r = pallas_fp_invert(&n_inv, &n_fp);
    if (r.ok) r = ntt_core(a, k, &w_inv);
    if (!r.ok) return r;
    size_t n = (size_t)1u << k;
    for (size_t i = 0; i < n; ++i) pallas_fp_mul(&a[i], &a[i], &n_inv);
    return ZCL_OK;
}

struct zcl_result pallas_ntt_coset_eval(const struct pallas_fp *coeffs, size_t n,
                                        unsigned k_ext, struct pallas_fp *evals_out)
{
    if (!coeffs || !evals_out || k_ext > IRONWOOD_NTT_MAX_K)
        return ZCL_ERR(-1, "pallas_ntt_coset_eval: invalid args");
    size_t n_ext = (size_t)1u << k_ext;
    if (n > n_ext) return ZCL_ERR(-1, "pallas_ntt_coset_eval: degree exceeds domain");
    memset(evals_out, 0, n_ext * sizeof *evals_out);
    struct pallas_fp g = {{5, 0, 0, 0}}, gp = {{1, 0, 0, 0}};
    for (size_t i = 0; i < n; ++i) {
        pallas_fp_mul(&evals_out[i], &coeffs[i], &gp);
        pallas_fp_mul(&gp, &gp, &g);
    }
    return pallas_ntt_forward(evals_out, k_ext);
}

struct zcl_result pallas_ntt_coset_to_coeffs(struct pallas_fp *evals, unsigned k_ext)
{
    if (!evals || k_ext > IRONWOOD_NTT_MAX_K)
        return ZCL_ERR(-1, "pallas_ntt_coset_to_coeffs: invalid args");
    struct zcl_result r = pallas_ntt_inverse(evals, k_ext);
    if (!r.ok) return r;
    struct pallas_fp g = {{5, 0, 0, 0}}, g_inv, gp = {{1, 0, 0, 0}};
    r = pallas_fp_invert(&g_inv, &g);
    if (!r.ok) return r;
    size_t n_ext = (size_t)1u << k_ext;
    for (size_t i = 0; i < n_ext; ++i) {
        pallas_fp_mul(&evals[i], &evals[i], &gp);
        pallas_fp_mul(&gp, &gp, &g_inv);
    }
    return ZCL_OK;
}

void pallas_poly_eval(const struct pallas_fp *coeffs, size_t n,
                      const struct pallas_fp *x, struct pallas_fp *out)
{
    struct pallas_fp acc = {{0, 0, 0, 0}};
    for (size_t i = n; i > 0; --i) {
        pallas_fp_mul(&acc, &acc, x);
        pallas_fp_add(&acc, &acc, &coeffs[i - 1]);
    }
    *out = acc;
}

void pallas_poly_div_x_minus_z(const struct pallas_fp *coeffs, size_t n,
                               const struct pallas_fp *z, struct pallas_fp *q_out)
{
    if (n == 0) return;
    struct pallas_fp cur = coeffs[n - 1];
    memset(&q_out[n - 1], 0, sizeof q_out[n - 1]);
    for (size_t i = n - 1; i > 0; --i) {
        q_out[i - 1] = cur;
        pallas_fp_mul(&cur, &cur, z);
        pallas_fp_add(&cur, &cur, &coeffs[i - 1]);
    }
}

struct zcl_result pallas_fp_batch_invert(struct pallas_fp *vals, size_t n)
{
    if (!vals && n > 0) return ZCL_ERR(-1, "pallas_fp_batch_invert: null vals");
    if (n == 0) return ZCL_OK;
    struct pallas_fp *prod = zcl_calloc(n, sizeof *prod, "fp_batch_inv");
    if (!prod) return ZCL_ERR(-1, "pallas_fp_batch_invert: out of memory");
    struct pallas_fp acc = {{1, 0, 0, 0}};
    for (size_t i = 0; i < n; ++i) {
        prod[i] = acc;
        if (!pallas_fp_is_zero(&vals[i])) pallas_fp_mul(&acc, &acc, &vals[i]);
    }
    struct pallas_fp inv;
    struct zcl_result r = pallas_fp_invert(&inv, &acc);
    if (!r.ok) { free(prod); return r; }
    for (size_t i = n; i > 0; --i) {
        size_t idx = i - 1;
        if (pallas_fp_is_zero(&vals[idx])) continue;
        struct pallas_fp v = vals[idx];
        pallas_fp_mul(&vals[idx], &prod[idx], &inv);
        pallas_fp_mul(&inv, &inv, &v);
    }
    free(prod);
    return ZCL_OK;
}
