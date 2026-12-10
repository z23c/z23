/* purpose: Pure C23 radix-2 NTT, coset evaluation, and polynomial ops over Pallas Fp. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_ntt.h"
#include "ironwood_field_accel.h"
#include "base/safe_alloc.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

enum { IW_NTT_MAX_N = 1u << IRONWOOD_NTT_MAX_K };

struct ntt_tables {
    struct pallas_fp omega_canon[33];
    struct pallas_fp n_inv_m[IRONWOOD_NTT_MAX_K + 1u];
    /* Stage twiddles indexed at [half + j] = (omega_{2*half})^j in Mont256 form. */
    struct pallas_fp *tw_fwd_m;
    struct pallas_fp *tw_inv_m;
    struct pallas_fp *coset_pow_m;     /* 5^i in Mont256, i < 16384 */
    struct pallas_fp *coset_inv_pow_m; /* 5^{-i} in Mont256, i < 16384 */
    bool ok;
};

static pthread_once_t g_ntt_once = PTHREAD_ONCE_INIT;
static struct ntt_tables g_ntt;

static void fp_pow_limbs_m(struct pallas_fp *out_m, const struct pallas_fp *base_m,
                           const uint64_t exp[4])
{
    struct pallas_fp one = {{1, 0, 0, 0}}, res, acc = *base_m;
    iw_fp_to_mont(&res, &one);
    for (int w = 0; w < 4; ++w) {
        uint64_t bits = exp[w];
        for (int b = 0; b < 64; ++b) {
            if ((bits >> b) & 1u) iw_fp_m_mul(&res, &res, &acc);
            iw_fp_m_mul(&acc, &acc, &acc);
        }
    }
    *out_m = res;
}

static void init_ntt_tables_once(void)
{
    iw_accel_init();
    /* p - 1 = 2^32 * T_p, generator = 5 => root_{2^32} = 5^{T_p} mod p */
    static const uint64_t tp[4] = {
        0x094cf91b992d30edULL, 0x00000000224698fcULL,
        0x0000000000000000ULL, 0x0000000040000000ULL
    };
    struct pallas_fp five = {{5, 0, 0, 0}}, five_m, one = {{1, 0, 0, 0}}, one_m;
    iw_fp_to_mont(&five_m, &five);
    iw_fp_to_mont(&one_m, &one);

    struct pallas_fp w_m;
    fp_pow_limbs_m(&w_m, &five_m, tp);
    struct pallas_fp omega_m[33];
    omega_m[32] = w_m;
    for (int k = 31; k >= 0; --k)
        iw_fp_m_mul(&omega_m[k], &omega_m[k + 1], &omega_m[k + 1]);
    for (unsigned k = 0; k <= 32u; ++k)
        iw_fp_from_mont(&g_ntt.omega_canon[k], &omega_m[k]);

    g_ntt.tw_fwd_m = zcl_calloc(IW_NTT_MAX_N, sizeof *g_ntt.tw_fwd_m, "ntt tw_fwd");
    g_ntt.tw_inv_m = zcl_calloc(IW_NTT_MAX_N, sizeof *g_ntt.tw_inv_m, "ntt tw_inv");
    g_ntt.coset_pow_m = zcl_calloc(IW_NTT_MAX_N, sizeof *g_ntt.coset_pow_m, "ntt coset_pow");
    g_ntt.coset_inv_pow_m = zcl_calloc(IW_NTT_MAX_N, sizeof *g_ntt.coset_inv_pow_m, "ntt coset_inv");
    if (!g_ntt.tw_fwd_m || !g_ntt.tw_inv_m || !g_ntt.coset_pow_m || !g_ntt.coset_inv_pow_m)
        goto fail;

    for (unsigned k = 0; k <= IRONWOOD_NTT_MAX_K; ++k) {
        struct pallas_fp n_fp = {{(uint64_t)1u << k, 0, 0, 0}}, n_inv;
        if (!pallas_fp_invert(&n_inv, &n_fp).ok) goto fail;
        iw_fp_to_mont(&g_ntt.n_inv_m[k], &n_inv);
    }

    for (unsigned s = 1; s <= IRONWOOD_NTT_MAX_K; ++s) {
        size_t half = (size_t)1u << (s - 1u);
        struct pallas_fp wf = omega_m[s], wi_canon, wi_m;
        if (!pallas_fp_invert(&wi_canon, &g_ntt.omega_canon[s]).ok) goto fail;
        iw_fp_to_mont(&wi_m, &wi_canon);
        struct pallas_fp cf = one_m, ci = one_m;
        for (size_t j = 0; j < half; ++j) {
            g_ntt.tw_fwd_m[half + j] = cf;
            g_ntt.tw_inv_m[half + j] = ci;
            iw_fp_m_mul(&cf, &cf, &wf);
            iw_fp_m_mul(&ci, &ci, &wi_m);
        }
    }

    struct pallas_fp g_inv_canon, g_inv_m;
    if (!pallas_fp_invert(&g_inv_canon, &five).ok) goto fail;
    iw_fp_to_mont(&g_inv_m, &g_inv_canon);
    struct pallas_fp gp = one_m, gip = one_m;
    for (size_t i = 0; i < IW_NTT_MAX_N; ++i) {
        g_ntt.coset_pow_m[i] = gp;
        g_ntt.coset_inv_pow_m[i] = gip;
        iw_fp_m_mul(&gp, &gp, &five_m);
        iw_fp_m_mul(&gip, &gip, &g_inv_m);
    }
    g_ntt.ok = true;
    return;

fail:
    free(g_ntt.coset_inv_pow_m); free(g_ntt.coset_pow_m);
    free(g_ntt.tw_inv_m); free(g_ntt.tw_fwd_m);
    memset(&g_ntt, 0, sizeof g_ntt);
}

static bool ensure_ntt_tables(void)
{
    pthread_once(&g_ntt_once, init_ntt_tables_once);
    return g_ntt.ok;
}

void pallas_fp_pow_u64(struct pallas_fp *out, const struct pallas_fp *base, uint64_t exp)
{
    iw_accel_init();
    struct pallas_fp base_m, res_m;
    iw_fp_to_mont(&base_m, base);
    uint64_t limbs[4] = { exp, 0, 0, 0 };
    fp_pow_limbs_m(&res_m, &base_m, limbs);
    iw_fp_from_mont(out, &res_m);
}

void pallas_fp_neg(struct pallas_fp *out, const struct pallas_fp *a)
{
    iw_fp_m_neg(out, a);
}

struct zcl_result pallas_fp_omega(unsigned k, struct pallas_fp *out)
{
    if (!out) return ZCL_ERR(-1, "pallas_fp_omega: invalid k");
    *out = (struct pallas_fp){0};
    if (k > 32u) return ZCL_ERR(-1, "pallas_fp_omega: invalid k");
    if (!ensure_ntt_tables()) return ZCL_ERR(-1, "pallas_fp_omega: table init failed");
    *out = g_ntt.omega_canon[k];
    return ZCL_OK;
}

static inline size_t bit_reverse(size_t x, unsigned k)
{
    size_t r = 0;
    for (unsigned i = 0; i < k; ++i) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

static void ntt_core_m(struct pallas_fp *a, unsigned k, const struct pallas_fp *tw)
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
        const struct pallas_fp *wtab = tw + half;
        for (size_t start = 0; start < n; start += m) {
            struct pallas_fp *lo = a + start;
            struct pallas_fp *hi = lo + half;
            for (size_t j = 0; j < half; ++j) {
                struct pallas_fp u = lo[j], v;
                iw_fp_m_mul(&v, &hi[j], &wtab[j]);
                iw_fp_m_add(&lo[j], &u, &v);
                iw_fp_m_sub(&hi[j], &u, &v);
            }
        }
    }
}

struct zcl_result pallas_ntt_forward_m(struct pallas_fp *a, unsigned k)
{
    if (!a || k > IRONWOOD_NTT_MAX_K) return ZCL_ERR(-1, "pallas_ntt_forward_m: invalid args");
    if (k == 0) return ZCL_OK;
    if (!ensure_ntt_tables()) return ZCL_ERR(-1, "pallas_ntt_forward_m: table init failed");
    ntt_core_m(a, k, g_ntt.tw_fwd_m);
    return ZCL_OK;
}

struct zcl_result pallas_ntt_inverse_m(struct pallas_fp *a, unsigned k)
{
    if (!a || k > IRONWOOD_NTT_MAX_K) return ZCL_ERR(-1, "pallas_ntt_inverse_m: invalid args");
    if (k == 0) return ZCL_OK;
    if (!ensure_ntt_tables()) return ZCL_ERR(-1, "pallas_ntt_inverse_m: table init failed");
    ntt_core_m(a, k, g_ntt.tw_inv_m);
    size_t n = (size_t)1u << k;
    const struct pallas_fp n_inv = g_ntt.n_inv_m[k];
    for (size_t i = 0; i < n; ++i) iw_fp_m_mul(&a[i], &a[i], &n_inv);
    return ZCL_OK;
}

struct zcl_result pallas_ntt_forward(struct pallas_fp *a, unsigned k)
{
    if (!a || k > IRONWOOD_NTT_MAX_K) return ZCL_ERR(-1, "pallas_ntt_forward: invalid args");
    if (k == 0) return ZCL_OK;
    size_t n = (size_t)1u << k;
    iw_fp_arr_to_mont(a, a, n);
    struct zcl_result r = pallas_ntt_forward_m(a, k);
    if (r.ok) iw_fp_arr_from_mont(a, a, n);
    return r;
}

struct zcl_result pallas_ntt_inverse(struct pallas_fp *a, unsigned k)
{
    if (!a || k > IRONWOOD_NTT_MAX_K) return ZCL_ERR(-1, "pallas_ntt_inverse: invalid args");
    if (k == 0) return ZCL_OK;
    size_t n = (size_t)1u << k;
    iw_fp_arr_to_mont(a, a, n);
    struct zcl_result r = pallas_ntt_inverse_m(a, k);
    if (r.ok) iw_fp_arr_from_mont(a, a, n);
    return r;
}

struct zcl_result pallas_ntt_coset_eval_m(const struct pallas_fp *coeffs_m, size_t n,
                                          unsigned k_ext, struct pallas_fp *evals_m_out)
{
    if (!coeffs_m || !evals_m_out || k_ext > IRONWOOD_NTT_MAX_K)
        return ZCL_ERR(-1, "pallas_ntt_coset_eval_m: invalid args");
    size_t n_ext = (size_t)1u << k_ext;
    if (n > n_ext) return ZCL_ERR(-1, "pallas_ntt_coset_eval_m: degree exceeds domain");
    if (!ensure_ntt_tables()) return ZCL_ERR(-1, "pallas_ntt_coset_eval_m: table init failed");
    memset(evals_m_out + n, 0, (n_ext - n) * sizeof *evals_m_out);
    for (size_t i = 0; i < n; ++i)
        iw_fp_m_mul(&evals_m_out[i], &coeffs_m[i], &g_ntt.coset_pow_m[i]);
    return pallas_ntt_forward_m(evals_m_out, k_ext);
}

struct zcl_result pallas_ntt_coset_eval(const struct pallas_fp *coeffs, size_t n,
                                        unsigned k_ext, struct pallas_fp *evals_out)
{
    if (!coeffs || !evals_out || k_ext > IRONWOOD_NTT_MAX_K)
        return ZCL_ERR(-1, "pallas_ntt_coset_eval: invalid args");
    size_t n_ext = (size_t)1u << k_ext;
    if (n > n_ext) return ZCL_ERR(-1, "pallas_ntt_coset_eval: degree exceeds domain");
    if (!ensure_ntt_tables()) return ZCL_ERR(-1, "pallas_ntt_coset_eval: table init failed");
    memset(evals_out + n, 0, (n_ext - n) * sizeof *evals_out);
    for (size_t i = 0; i < n; ++i) {
        struct pallas_fp cm;
        iw_fp_to_mont(&cm, &coeffs[i]);
        iw_fp_m_mul(&evals_out[i], &cm, &g_ntt.coset_pow_m[i]);
    }
    struct zcl_result r = pallas_ntt_forward_m(evals_out, k_ext);
    if (r.ok) iw_fp_arr_from_mont(evals_out, evals_out, n_ext);
    return r;
}

struct zcl_result pallas_ntt_coset_to_coeffs_m(struct pallas_fp *evals_m, unsigned k_ext)
{
    if (!evals_m || k_ext > IRONWOOD_NTT_MAX_K)
        return ZCL_ERR(-1, "pallas_ntt_coset_to_coeffs_m: invalid args");
    if (!ensure_ntt_tables()) return ZCL_ERR(-1, "pallas_ntt_coset_to_coeffs_m: table init failed");
    struct zcl_result r = pallas_ntt_inverse_m(evals_m, k_ext);
    if (!r.ok) return r;
    size_t n_ext = (size_t)1u << k_ext;
    for (size_t i = 0; i < n_ext; ++i)
        iw_fp_m_mul(&evals_m[i], &evals_m[i], &g_ntt.coset_inv_pow_m[i]);
    return ZCL_OK;
}

struct zcl_result pallas_ntt_coset_to_coeffs(struct pallas_fp *evals, unsigned k_ext)
{
    if (!evals || k_ext > IRONWOOD_NTT_MAX_K)
        return ZCL_ERR(-1, "pallas_ntt_coset_to_coeffs: invalid args");
    size_t n_ext = (size_t)1u << k_ext;
    iw_fp_arr_to_mont(evals, evals, n_ext);
    struct zcl_result r = pallas_ntt_coset_to_coeffs_m(evals, k_ext);
    if (r.ok) iw_fp_arr_from_mont(evals, evals, n_ext);
    return r;
}

void pallas_poly_eval_m(const struct pallas_fp *coeffs_m, size_t n,
                        const struct pallas_fp *x_m, struct pallas_fp *out_m)
{
    struct pallas_fp acc = {{0, 0, 0, 0}};
    for (size_t i = n; i > 0; --i) {
        iw_fp_m_mul(&acc, &acc, x_m);
        iw_fp_m_add(&acc, &acc, &coeffs_m[i - 1]);
    }
    *out_m = acc;
}

void pallas_poly_eval(const struct pallas_fp *coeffs, size_t n,
                      const struct pallas_fp *x, struct pallas_fp *out)
{
    iw_accel_init();
    struct pallas_fp x_m, acc_m = {{0, 0, 0, 0}};
    iw_fp_to_mont(&x_m, x);
    for (size_t i = n; i > 0; --i) {
        struct pallas_fp cm;
        iw_fp_to_mont(&cm, &coeffs[i - 1]);
        iw_fp_m_mul(&acc_m, &acc_m, &x_m);
        iw_fp_m_add(&acc_m, &acc_m, &cm);
    }
    iw_fp_from_mont(out, &acc_m);
}

void pallas_poly_div_x_minus_z(const struct pallas_fp *coeffs, size_t n,
                               const struct pallas_fp *z, struct pallas_fp *q_out)
{
    if (n == 0) return;
    iw_accel_init();
    struct pallas_fp z_m, cur_m;
    iw_fp_to_mont(&z_m, z);
    iw_fp_to_mont(&cur_m, &coeffs[n - 1]);
    memset(&q_out[n - 1], 0, sizeof q_out[n - 1]);
    for (size_t i = n - 1; i > 0; --i) {
        iw_fp_from_mont(&q_out[i - 1], &cur_m);
        struct pallas_fp cm;
        iw_fp_to_mont(&cm, &coeffs[i - 1]);
        iw_fp_m_mul(&cur_m, &cur_m, &z_m);
        iw_fp_m_add(&cur_m, &cur_m, &cm);
    }
}

struct zcl_result pallas_fp_batch_invert_m(struct pallas_fp *vals_m, size_t n)
{
    if (!vals_m && n > 0) return ZCL_ERR(-1, "pallas_fp_batch_invert_m: null vals");
    if (n == 0) return ZCL_OK;
    iw_accel_init();
    struct pallas_fp *prod = zcl_calloc(n, sizeof *prod, "fp_batch_inv");
    if (!prod) return ZCL_ERR(-1, "pallas_fp_batch_invert_m: out of memory");
    struct pallas_fp one = {{1, 0, 0, 0}}, acc;
    iw_fp_to_mont(&acc, &one);
    for (size_t i = 0; i < n; ++i) {
        prod[i] = acc;
        if (!pallas_fp_is_zero(&vals_m[i])) iw_fp_m_mul(&acc, &acc, &vals_m[i]);
    }
    struct pallas_fp acc_c, inv_c, inv_m;
    iw_fp_from_mont(&acc_c, &acc);
    struct zcl_result r = pallas_fp_invert(&inv_c, &acc_c);
    if (!r.ok) { free(prod); return r; }
    iw_fp_to_mont(&inv_m, &inv_c);
    for (size_t i = n; i > 0; --i) {
        size_t idx = i - 1;
        if (pallas_fp_is_zero(&vals_m[idx])) continue;
        struct pallas_fp v = vals_m[idx];
        iw_fp_m_mul(&vals_m[idx], &prod[idx], &inv_m);
        iw_fp_m_mul(&inv_m, &inv_m, &v);
    }
    free(prod);
    return ZCL_OK;
}

struct zcl_result pallas_fp_batch_invert(struct pallas_fp *vals, size_t n)
{
    if (!vals && n > 0) return ZCL_ERR(-1, "pallas_fp_batch_invert: null vals");
    if (n == 0) return ZCL_OK;
    iw_fp_arr_to_mont(vals, vals, n);
    struct zcl_result r = pallas_fp_batch_invert_m(vals, n);
    if (r.ok) iw_fp_arr_from_mont(vals, vals, n);
    return r;
}
