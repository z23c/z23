/* purpose: Pure C23 Halo2 0.4.0 PostNu6_3 prover for Ironwood action bundles (parallel + SIMD). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_halo2_prover.h"
#include "ironwood_field_accel.h"
#include "ironwood_ntt.h"
#include "ironwood_parallel.h"
#include "services/ironwood_postnu63.h"
#include "services/ironwood_postnu63_query.h"
#include "services/ironwood_resident_params.h"
#include "services/ironwood_verification_setup.h"
#include "base/serialize_le.h"
#include "util/safe_alloc.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

enum {
    RPN_KIND_CUSTOM = 0u,
    RPN_KIND_LOOKUP = 1u,
    RPN_KIND_PERM = 2u
};

struct ironwood_proving_key {
    struct pallas_fp fixed_lagrange[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp fixed_coeffs[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp fixed_cosets_m[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp sigma_lagrange[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp sigma_coeffs[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp sigma_cosets_m[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp l0_coset_m[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp l_last_coset_m[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp l_active_coset_m[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp x_coset_m[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp inv_t_coset_m[8];
    struct pallas_fp omega11;
    struct pallas_fp omega11_inv;
    struct pallas_fp omega11_m6;
    struct pallas_fp omega14;
    struct pallas_fp delta;
    struct pallas_fp delta_m;
    struct iw_rpn_program prog_custom;
    struct iw_rpn_program prog_perm;
    struct iw_rpn_program prog_lookup;
};

/* Advice query slot table matching ironwood_postnu63_query.c (25 slots). */
static const struct { uint8_t col; int8_t rot; } k_advice_slots[25] = {
    {0, 0}, {1, 0}, {2, 0}, {3, 0}, {4, 0},
    {5, 0}, {6, 0}, {7, 0}, {8, 0}, {9, 0},
    {9, 1}, {9,-1}, {2, 1}, {3, 1}, {4, 1},
    {5, 1}, {0, 1}, {1, 1}, {7, 1}, {8, 1},
    {6,-1}, {1,-1}, {6, 1}, {7,-1}, {8,-1}
};

static const uint8_t k_delta_bytes[32] = {
    0xa2,0x9b,0x7b,0xdd,0x20,0xcd,0x6c,0x6a,0x36,0x56,0xee,0x3e,0xf1,0xf3,0xe4,0xf5,
    0x9d,0x04,0xa5,0x12,0x71,0x5b,0x45,0xbd,0x6c,0xab,0x06,0x00,0x0f,0x7d,0x75,0x0a
};

static const uint8_t k_inv_two_bytes[32] = {
    0x01,0x00,0x00,0x80,0x76,0x98,0x96,0xcc,0x8d,0x7c,0xa6,0x04,0x7e,0x4c,0x23,0x11,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x20
};

static const uint8_t k_sins_def_x_bytes[32] = {
    0x5f,0xea,0x44,0x20,0x91,0xeb,0x91,0x5a,0xb5,0x62,0xde,0xbe,0xaf,0x5b,0xa0,0x29,
    0x7b,0xfc,0x4a,0x7d,0xea,0xd4,0x31,0x14,0x0f,0x1f,0x88,0xe6,0x8b,0x21,0xb5,0x0d
};

static const uint8_t k_sins_def_y_bytes[32] = {
    0x83,0x64,0x8e,0xbf,0x76,0x4f,0xc2,0x17,0x01,0xba,0x65,0x2e,0x1c,0x04,0x4a,0x94,
    0xd0,0xd5,0x93,0x84,0x29,0x66,0xaf,0x9c,0x1c,0xa0,0x52,0xf1,0xc2,0x40,0x0f,0x2f
};

static void rpn_program_free(struct iw_rpn_program *p)
{
    if (!p) return;
    free(p->ops);
    free(p->consts);
    free(p->consts_mont);
    memset(p, 0, sizeof *p);
}

static struct zcl_result map_special_slot(unsigned kind, uint16_t raw, uint16_t *slot)
{
    if (raw >= 500u && raw < 506u) { *slot = (uint16_t)(raw - 500u); return ZCL_OK; }
    if (kind == RPN_KIND_LOOKUP && raw >= 600u && raw < 615u) {
        *slot = (uint16_t)(raw - 591u);
        return ZCL_OK;
    }
    if (kind == RPN_KIND_PERM) {
        if (raw >= 506u && raw < 509u) { *slot = (uint16_t)(raw - 500u); return ZCL_OK; }
        if (raw >= 620u && raw < 635u) { *slot = (uint16_t)(raw - 596u); return ZCL_OK; }
        if (raw >= 640u && raw < 648u) { *slot = (uint16_t)(raw - 601u); return ZCL_OK; }
    }
    return ZCL_ERR(-1, "Unknown PostNu6_3 RPN special slot");
}

static struct zcl_result rpn_parse_op(const uint8_t *bytes, size_t size, size_t *pos,
                                      unsigned kind, struct iw_rpn_program *out)
{
    uint8_t op = bytes[(*pos)++];
    struct iw_rpn_op inst = {0};
    if (op == 'C') {
        if (size - *pos < 32) return ZCL_ERR(-1, "Truncated RPN constant");
        struct zcl_result r = pallas_fp_read(&out->consts[out->const_count], bytes + *pos);
        if (!r.ok) return r;
        iw_fp_to_mont(&out->consts_mont[out->const_count], &out->consts[out->const_count]);
        inst.kind = IW_RPN_CONST;
        inst.idx = (uint16_t)out->const_count++;
        *pos += 32;
    } else if (op == 'F' || op == 'A') {
        if (*pos >= size) return ZCL_ERR(-1, "Truncated RPN query");
        inst.kind = (op == 'F') ? IW_RPN_FIXED : IW_RPN_ADVICE;
        inst.idx = bytes[(*pos)++];
    } else if (op == 'I') {
        if (size - *pos < 2) return ZCL_ERR(-1, "Truncated RPN special");
        uint16_t raw = zcl_read_u16_le(bytes + *pos);
        *pos += 2;
        inst.kind = IW_RPN_SPECIAL;
        struct zcl_result r = map_special_slot(kind, raw, &inst.idx);
        if (!r.ok) return r;
    } else if (op == 'N') inst.kind = IW_RPN_NEG;
    else if (op == 'S') inst.kind = IW_RPN_ADD;
    else if (op == 'M') inst.kind = IW_RPN_MUL;
    else if (op == 'E') inst.kind = IW_RPN_EMIT;
    else return ZCL_ERR(-1, "Unknown RPN opcode");
    out->ops[out->op_count++] = inst;
    return ZCL_OK;
}

static struct zcl_result rpn_program_parse(const uint8_t *bytes, size_t size,
                                           unsigned kind, struct iw_rpn_program *out)
{
    memset(out, 0, sizeof *out);
    size_t c_cap = size / 32u + 1u;
    out->ops = zcl_calloc(size, sizeof *out->ops, "rpn ops");
    out->consts = zcl_calloc(c_cap, sizeof *out->consts, "rpn consts");
    out->consts_mont = zcl_calloc(c_cap, sizeof *out->consts_mont, "rpn consts_m");
    if (!out->ops || !out->consts || !out->consts_mont) {
        rpn_program_free(out);
        return ZCL_ERR(-1, "Out of memory parsing RPN program");
    }
    size_t pos = 0;
    while (pos < size) {
        struct zcl_result r = rpn_parse_op(bytes, size, &pos, kind, out);
        if (!r.ok) { rpn_program_free(out); return r; }
    }
    return ZCL_OK;
}

/* Convert canonical Lagrange evaluations to canonical monomial coefficients AND
 * Mont256 extended coset evaluations without redundant Montgomery round-trips. */
static struct zcl_result lagrange_to_coeff_and_coset_m(
    const struct pallas_fp lag[IRONWOOD_HALO2_DOMAIN_N],
    struct pallas_fp coeff[IRONWOOD_HALO2_DOMAIN_N],
    struct pallas_fp coset_m[IRONWOOD_HALO2_EXT_N])
{
    struct pallas_fp coeff_m[IRONWOOD_HALO2_DOMAIN_N];
    iw_fp_arr_to_mont(coeff_m, lag, IRONWOOD_HALO2_DOMAIN_N);
    struct zcl_result r = pallas_ntt_inverse_m(coeff_m, IRONWOOD_HALO2_DOMAIN_K);
    if (!r.ok) return r;
    iw_fp_arr_from_mont(coeff, coeff_m, IRONWOOD_HALO2_DOMAIN_N);
    if (coset_m)
        r = pallas_ntt_coset_eval_m(coeff_m, IRONWOOD_HALO2_DOMAIN_N, IRONWOOD_HALO2_EXT_K, coset_m);
    return r;
}

static struct zcl_result init_domain_cosets(struct ironwood_proving_key *pk)
{
    struct pallas_fp *tmp_lag = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *tmp_lag, "pk dom lag");
    struct pallas_fp *tmp_c = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *tmp_c, "pk dom c");
    if (!tmp_lag || !tmp_c) { free(tmp_c); free(tmp_lag); return ZCL_ERR(-1, "Out of memory"); }

    struct pallas_fp one = {{1, 0, 0, 0}}, g = {{5, 0, 0, 0}};
    tmp_lag[0] = one;
    struct zcl_result r = lagrange_to_coeff_and_coset_m(tmp_lag, tmp_c, pk->l0_coset_m);

    if (r.ok) {
        memset(tmp_lag, 0, IRONWOOD_HALO2_DOMAIN_N * sizeof *tmp_lag);
        tmp_lag[IRONWOOD_HALO2_USABLE_ROWS] = one;
        r = lagrange_to_coeff_and_coset_m(tmp_lag, tmp_c, pk->l_last_coset_m);
    }
    if (r.ok) {
        memset(tmp_lag, 0, IRONWOOD_HALO2_DOMAIN_N * sizeof *tmp_lag);
        for (size_t i = 0; i < IRONWOOD_HALO2_USABLE_ROWS; ++i) tmp_lag[i] = one;
        r = lagrange_to_coeff_and_coset_m(tmp_lag, tmp_c, pk->l_active_coset_m);
    }
    if (r.ok) {
        struct pallas_fp g_n, w3, cur, inv_c;
        pallas_fp_pow_u64(&g_n, &g, IRONWOOD_HALO2_DOMAIN_N);
        pallas_fp_pow_u64(&w3, &pk->omega14, IRONWOOD_HALO2_DOMAIN_N);
        cur = g_n;
        for (size_t i = 0; r.ok && i < 8u; ++i) {
            struct pallas_fp denom;
            pallas_fp_sub(&denom, &cur, &one);
            r = pallas_fp_invert(&inv_c, &denom);
            if (r.ok) iw_fp_to_mont(&pk->inv_t_coset_m[i], &inv_c);
            pallas_fp_mul(&cur, &cur, &w3);
        }
    }
    if (r.ok) {
        struct pallas_fp x_m, w14_m;
        iw_fp_to_mont(&x_m, &g);
        iw_fp_to_mont(&w14_m, &pk->omega14);
        for (size_t row = 0; row < IRONWOOD_HALO2_EXT_N; ++row) {
            pk->x_coset_m[row] = x_m;
            iw_fp_m_mul(&x_m, &x_m, &w14_m);
        }
    }
    free(tmp_c);
    free(tmp_lag);
    return r;
}

struct pk_cols_ctx {
    struct ironwood_proving_key *pk;
    atomic_bool ok;
};

static void init_pk_cols_worker(void *arg, size_t lo, size_t hi, unsigned tid)
{
    (void)tid;
    struct pk_cols_ctx *ctx = arg;
    for (size_t idx = lo; idx < hi; ++idx) {
        struct zcl_result r;
        if (idx < IRONWOOD_HALO2_NUM_FIXED) {
            r = lagrange_to_coeff_and_coset_m(ctx->pk->fixed_lagrange[idx],
                                              ctx->pk->fixed_coeffs[idx],
                                              ctx->pk->fixed_cosets_m[idx]);
        } else {
            size_t s = idx - IRONWOOD_HALO2_NUM_FIXED;
            r = lagrange_to_coeff_and_coset_m(ctx->pk->sigma_lagrange[s],
                                              ctx->pk->sigma_coeffs[s],
                                              ctx->pk->sigma_cosets_m[s]);
        }
        if (!r.ok) atomic_store_explicit(&ctx->ok, false, memory_order_relaxed);
    }
}

static struct zcl_result init_pk_columns_and_rpn(
    struct ironwood_proving_key *pk,
    const struct pallas_fp fixed_lagrange[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N],
    const struct pallas_fp sigma_lagrange[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N])
{
    for (size_t i = 0; i < IRONWOOD_HALO2_NUM_FIXED; ++i)
        memcpy(pk->fixed_lagrange[i], fixed_lagrange[i], sizeof pk->fixed_lagrange[i]);
    for (size_t i = 0; i < IRONWOOD_HALO2_NUM_SIGMA; ++i)
        memcpy(pk->sigma_lagrange[i], sigma_lagrange[i], sizeof pk->sigma_lagrange[i]);

    struct pk_cols_ctx ctx = { .pk = pk, .ok = true };
    ironwood_parallel_for(IRONWOOD_HALO2_NUM_FIXED + IRONWOOD_HALO2_NUM_SIGMA, 1u,
                          init_pk_cols_worker, &ctx);
    if (!atomic_load_explicit(&ctx.ok, memory_order_relaxed))
        return ZCL_ERR(-1, "Failed initializing proving key column cosets");

    struct zcl_result r = rpn_program_parse(ironwood_resident_custom, sizeof ironwood_resident_custom,
                                            RPN_KIND_CUSTOM, &pk->prog_custom);
    if (r.ok) r = rpn_program_parse(ironwood_resident_permutation, sizeof ironwood_resident_permutation,
                                    RPN_KIND_PERM, &pk->prog_perm);
    if (r.ok) r = rpn_program_parse(ironwood_resident_lookup, sizeof ironwood_resident_lookup,
                                    RPN_KIND_LOOKUP, &pk->prog_lookup);
    return r;
}

struct zcl_result ironwood_proving_key_create(
    const struct pallas_fp fixed_lagrange[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N],
    const struct pallas_fp sigma_lagrange[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N],
    struct ironwood_proving_key **out)
{
    if (!fixed_lagrange || !sigma_lagrange || !out)
        return ZCL_ERR(-1, "Missing proving key input");
    iw_accel_init();
    struct ironwood_proving_key *pk = zcl_calloc(1, sizeof *pk, "ironwood proving key");
    if (!pk) return ZCL_ERR(-1, "Out of memory allocating proving key");

    struct zcl_result r = pallas_fp_omega(IRONWOOD_HALO2_DOMAIN_K, &pk->omega11);
    if (r.ok) r = pallas_fp_invert(&pk->omega11_inv, &pk->omega11);
    if (r.ok) pallas_fp_pow_u64(&pk->omega11_m6, &pk->omega11_inv, 6u);
    if (r.ok) r = pallas_fp_omega(IRONWOOD_HALO2_EXT_K, &pk->omega14);
    if (r.ok) r = pallas_fp_read(&pk->delta, k_delta_bytes);
    if (r.ok) iw_fp_to_mont(&pk->delta_m, &pk->delta);
    if (r.ok) r = init_domain_cosets(pk);
    if (r.ok) r = init_pk_columns_and_rpn(pk, fixed_lagrange, sigma_lagrange);
    if (!r.ok) { ironwood_proving_key_destroy(pk); return r; }
    *out = pk;
    return ZCL_OK;
}

void ironwood_proving_key_destroy(struct ironwood_proving_key *pk)
{
    if (!pk) return;
    rpn_program_free(&pk->prog_custom);
    rpn_program_free(&pk->prog_perm);
    rpn_program_free(&pk->prog_lookup);
    free(pk);
}

struct zcl_result ironwood_proving_key_verify_vk(const struct ironwood_proving_key *pk)
{
    if (!pk) return ZCL_ERR(-1, "Missing proving key");
    struct pallas_fp one = {{1, 0, 0, 0}};
    for (size_t ord = 2u; ord < IRONWOOD_SHARED_OPENING_QUERIES; ++ord) {
        struct ironwood_opening_query q = {0};
        struct zcl_result r = ironwood_postnu63_query_at(1u, ord, &q);
        if (!r.ok) return r;
        const struct pallas_fp *poly = (q.point < IRONWOOD_HALO2_NUM_SIGMA)
            ? pk->sigma_coeffs[IRONWOOD_HALO2_NUM_SIGMA - 1u - q.point]
            : pk->fixed_coeffs[IRONWOOD_HALO2_NUM_FIXED - 1u - (q.point - IRONWOOD_HALO2_NUM_SIGMA)];
        uint8_t wire[32], aff[64];
        r = ironwood_halo2_commit_coeff(poly, &one, wire, aff);
        if (!r.ok) return r;
        if (memcmp(wire, q.vk, 32) != 0)
            return ZCL_ERR(-1, "Proving key column commitment mismatches pinned PostNu6_3 VK");
    }
    return ZCL_OK;
}

/* Per-action working state during a single proof invocation (cosets kept in Mont256). */
struct action_state {
    struct pallas_fp inst_lag[IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp inst_coeff[IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp inst_coset_m[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp adv_lag[IRONWOOD_HALO2_NUM_ADVICE][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp adv_coeff[IRONWOOD_HALO2_NUM_ADVICE][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp adv_coset_m[IRONWOOD_HALO2_NUM_ADVICE][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp adv_blind[IRONWOOD_HALO2_NUM_ADVICE];
    struct pallas_fp lk_comp_in[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_comp_tb[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_in_lag[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_tb_lag[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_in_coeff[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_tb_coeff[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_in_coset_m[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp lk_perm_tb_coset_m[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp lk_perm_in_blind[IRONWOOD_HALO2_NUM_LOOKUPS];
    struct pallas_fp lk_perm_tb_blind[IRONWOOD_HALO2_NUM_LOOKUPS];
    struct pallas_fp perm_prod_lag[IRONWOOD_HALO2_NUM_PERM_SETS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp perm_prod_coeff[IRONWOOD_HALO2_NUM_PERM_SETS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp perm_prod_coset_m[IRONWOOD_HALO2_NUM_PERM_SETS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp perm_prod_blind[IRONWOOD_HALO2_NUM_PERM_SETS];
    struct pallas_fp lk_prod_lag[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_prod_coeff[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_prod_coset_m[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp lk_prod_blind[IRONWOOD_HALO2_NUM_LOOKUPS];
};

/* ---- Parallel batch NTT + MSM commitment job ---- */

struct commit_job {
    const struct pallas_fp *lag;       /* NULL when coeff is already computed (e.g. quotient) */
    struct pallas_fp *coeff;           /* output (or input if lag == NULL) */
    struct pallas_fp *coset_m;         /* optional extended Mont256 coset output */
    struct pallas_fp blind;            /* pre-sampled candidate blind (deterministic RNG order) */
    struct vesta_point_m base_pt;      /* MSM(G, coeff) */
    uint8_t wire[32];
    uint8_t aff[64];
    bool has_blind;                    /* false when fixed blind (e.g. instance) */
    bool encoded_ok;                   /* true when pre-sampled blind gave non-identity point */
};

struct commit_batch_ctx {
    struct commit_job *jobs;
    const struct ironwood_halo2_basis *basis;
    atomic_bool ok;
};

static void commit_batch_worker(void *arg, size_t lo, size_t hi, unsigned tid)
{
    (void)tid;
    struct commit_batch_ctx *ctx = arg;
    for (size_t i = lo; i < hi; ++i) {
        struct commit_job *j = &ctx->jobs[i];
        struct zcl_result r = ZCL_OK;
        if (j->lag)
            r = lagrange_to_coeff_and_coset_m(j->lag, j->coeff, j->coset_m);
        if (r.ok)
            r = vesta_msm_pippenger_m(ctx->basis->g_m, j->coeff, IRONWOOD_HALO2_DOMAIN_N,
                                      false, &j->base_pt);
        if (!r.ok) {
            atomic_store_explicit(&ctx->ok, false, memory_order_relaxed);
            continue;
        }
        if (j->has_blind) {
            struct vesta_point_m b_pt, acc;
            vesta_point_m_mul_wnaf(&b_pt, &ctx->basis->w_m, &j->blind);
            vesta_point_m_add(&acc, &j->base_pt, &b_pt);
            if (!vesta_point_m_is_identity(&acc)) {
                if (!vesta_point_m_encode_pair(&acc, j->wire, j->aff).ok)
                    atomic_store_explicit(&ctx->ok, false, memory_order_relaxed);
                else
                    j->encoded_ok = true;
            }
        }
    }
}

static struct zcl_result run_commit_batch(struct commit_job *jobs, size_t count)
{
    if (count == 0u) return ZCL_OK;
    const struct ironwood_halo2_basis *basis = NULL;
    struct zcl_result r = ironwood_halo2_basis_get(&basis);
    if (!r.ok) return r;
    if (count == 1u) {
        struct commit_job *j = &jobs[0];
        if (j->lag) r = lagrange_to_coeff_and_coset_m(j->lag, j->coeff, j->coset_m);
        if (r.ok) r = vesta_msm_pippenger_m(basis->g_m, j->coeff, IRONWOOD_HALO2_DOMAIN_N,
                                            true, &j->base_pt);
        if (r.ok && j->has_blind) {
            struct vesta_point_m b_pt, acc;
            vesta_point_m_mul_wnaf(&b_pt, &basis->w_m, &j->blind);
            vesta_point_m_add(&acc, &j->base_pt, &b_pt);
            if (!vesta_point_m_is_identity(&acc)) {
                r = vesta_point_m_encode_pair(&acc, j->wire, j->aff);
                if (r.ok) j->encoded_ok = true;
            }
        }
        return r;
    }
    struct commit_batch_ctx ctx = { .jobs = jobs, .basis = basis, .ok = true };
    ironwood_parallel_for(count, 1u, commit_batch_worker, &ctx);
    return atomic_load_explicit(&ctx.ok, memory_order_relaxed)
        ? ZCL_OK : ZCL_ERR(-1, "Parallel commitment batch failed");
}

static struct zcl_result emit_commit_job(struct commit_job *j,
                                         struct ironwood_halo2_rng *rng,
                                         struct pallas_fp *blind_out,
                                         struct ironwood_halo2_transcript *t,
                                         struct ironwood_proof_writer *w)
{
    if (j->encoded_ok) {
        *blind_out = j->blind;
        return ironwood_halo2_write_point(t, w, j->wire, j->aff);
    }
    /* Extremely rare fallback (p ~ 2^-254) if first blind hit identity. */
    struct zcl_result r = ironwood_halo2_blind_nonidentity(&j->base_pt, rng, blind_out,
                                                           j->wire, j->aff);
    return r.ok ? ironwood_halo2_write_point(t, w, j->wire, j->aff) : r;
}

static int fp_cmp(const void *pa, const void *pb)
{
    const struct pallas_fp *a = pa, *b = pb;
    for (int i = 3; i >= 0; --i) {
        if (a->limb[i] != b->limb[i])
            return (a->limb[i] > b->limb[i]) ? 1 : -1; // raw-return-ok: qsort comparator
    }
    return 0;
}

static bool fp_eq(const struct pallas_fp *a, const struct pallas_fp *b)
{
    return ((a->limb[0] ^ b->limb[0]) | (a->limb[1] ^ b->limb[1]) |
            (a->limb[2] ^ b->limb[2]) | (a->limb[3] ^ b->limb[3])) == 0;
}

static void eval_sinsemilla_lookup_row_m(const struct pallas_fp *f_sel, const struct pallas_fp *f_tag,
                                         const struct pallas_fp *a0, const struct pallas_fp *a1,
                                         const struct pallas_fp *a2, const struct pallas_fp *a3,
                                         const struct pallas_fp *a4, const struct pallas_fp *z_next,
                                         const struct pallas_fp *theta_m,
                                         const struct pallas_fp *one_m,
                                         const struct pallas_fp *c1024_m,
                                         const struct pallas_fp *inv2_m,
                                         const struct pallas_fp *def_x_m,
                                         const struct pallas_fp *def_y_m,
                                         struct pallas_fp *out_canon)
{
    struct pallas_fp s_m, tag_m, a0_m, a1_m, a2_m, a3_m, a4_m, zn_m;
    iw_fp_to_mont(&s_m, f_sel);
    iw_fp_to_mont(&tag_m, f_tag);
    iw_fp_to_mont(&a0_m, a0);
    iw_fp_to_mont(&a1_m, a1);
    iw_fp_to_mont(&a2_m, a2);
    iw_fp_to_mont(&a3_m, a3);
    iw_fp_to_mont(&a4_m, a4);
    iw_fp_to_mont(&zn_m, z_next);

    struct pallas_fp one_minus_s, t, k_val, term0, term1, term2, y_inner;
    iw_fp_m_sub(&one_minus_s, one_m, &s_m);

    iw_fp_m_sub(&t, &tag_m, one_m);
    iw_fp_m_mul(&t, &tag_m, &t);
    iw_fp_m_sub(&k_val, &tag_m, &t);
    iw_fp_m_mul(&t, &zn_m, &k_val);
    iw_fp_m_mul(&t, &t, c1024_m);
    iw_fp_m_sub(&t, &a2_m, &t);
    iw_fp_m_mul(&term0, &s_m, &t);

    iw_fp_m_mul(&term1, &s_m, &a1_m);
    iw_fp_m_mul(&t, &one_minus_s, def_x_m);
    iw_fp_m_add(&term1, &term1, &t);

    struct pallas_fp a34, a3sq, rhs, lhs;
    iw_fp_m_add(&a34, &a3_m, &a4_m);
    iw_fp_m_mul(&a3sq, &a3_m, &a3_m);
    iw_fp_m_add(&rhs, &a0_m, &a0_m);
    iw_fp_m_add(&rhs, &rhs, &a1_m);
    iw_fp_m_sub(&rhs, &rhs, &a3sq);
    iw_fp_m_mul(&lhs, &a34, &rhs);
    iw_fp_m_mul(&lhs, &lhs, inv2_m);
    iw_fp_m_sub(&t, &a0_m, &a1_m);
    iw_fp_m_mul(&t, &a3_m, &t);
    iw_fp_m_sub(&y_inner, &lhs, &t);

    iw_fp_m_mul(&term2, &s_m, &y_inner);
    iw_fp_m_mul(&t, &one_minus_s, def_y_m);
    iw_fp_m_add(&term2, &term2, &t);

    iw_fp_m_mul(&t, &term0, theta_m);
    iw_fp_m_add(&t, &t, &term1);
    iw_fp_m_mul(&t, &t, theta_m);
    iw_fp_m_add(&t, &t, &term2);
    iw_fp_from_mont(out_canon, &t);
}

static struct zcl_result compute_lookup_compressed(const struct ironwood_proving_key *pk,
                                                   struct action_state *st,
                                                   const struct pallas_fp *theta)
{
    struct pallas_fp inv2, def_x, def_y, one = {{1, 0, 0, 0}}, c1024 = {{1024, 0, 0, 0}};
    struct zcl_result r = pallas_fp_read(&inv2, k_inv_two_bytes);
    if (r.ok) r = pallas_fp_read(&def_x, k_sins_def_x_bytes);
    if (r.ok) r = pallas_fp_read(&def_y, k_sins_def_y_bytes);
    if (!r.ok) return r;

    struct pallas_fp theta_m, one_m, c1024_m, inv2_m, def_x_m, def_y_m;
    iw_fp_to_mont(&theta_m, theta);
    iw_fp_to_mont(&one_m, &one);
    iw_fp_to_mont(&c1024_m, &c1024);
    iw_fp_to_mont(&inv2_m, &inv2);
    iw_fp_to_mont(&def_x_m, &def_x);
    iw_fp_to_mont(&def_y_m, &def_y);

    for (size_t row = 0; row < IRONWOOD_HALO2_DOMAIN_N; ++row) {
        size_t next = (row + 1u) & (IRONWOOD_HALO2_DOMAIN_N - 1u);
        struct pallas_fp a9_r, a9_n, f15, f14, t, one_m_f15, part1, part2, out0;
        iw_fp_to_mont(&a9_r, &st->adv_lag[9][row]);
        iw_fp_to_mont(&a9_n, &st->adv_lag[9][next]);
        iw_fp_to_mont(&f15, &pk->fixed_lagrange[15][row]);
        iw_fp_to_mont(&f14, &pk->fixed_lagrange[14][row]);

        iw_fp_m_mul(&t, &a9_n, &c1024_m);
        iw_fp_m_sub(&t, &a9_r, &t);
        iw_fp_m_mul(&part1, &f15, &t);
        iw_fp_m_sub(&one_m_f15, &one_m, &f15);
        iw_fp_m_mul(&part2, &one_m_f15, &a9_r);
        iw_fp_m_add(&t, &part1, &part2);
        iw_fp_m_mul(&out0, &f14, &t);
        iw_fp_from_mont(&st->lk_comp_in[0][row], &out0);
        st->lk_comp_tb[0][row] = pk->fixed_lagrange[1][row];

        struct pallas_fp f1, f11, f12;
        iw_fp_to_mont(&f1, &pk->fixed_lagrange[1][row]);
        iw_fp_to_mont(&f11, &pk->fixed_lagrange[11][row]);
        iw_fp_to_mont(&f12, &pk->fixed_lagrange[12][row]);
        iw_fp_m_mul(&t, &f1, &theta_m);
        iw_fp_m_add(&t, &t, &f11);
        iw_fp_m_mul(&t, &t, &theta_m);
        iw_fp_m_add(&t, &t, &f12);
        iw_fp_from_mont(&st->lk_comp_tb[1][row], &t);
        st->lk_comp_tb[2][row] = st->lk_comp_tb[1][row];

        eval_sinsemilla_lookup_row_m(&pk->fixed_lagrange[16][row], &pk->fixed_lagrange[10][row],
                                     &st->adv_lag[0][row], &st->adv_lag[1][row],
                                     &st->adv_lag[2][row], &st->adv_lag[3][row],
                                     &st->adv_lag[4][row], &st->adv_lag[2][next],
                                     &theta_m, &one_m, &c1024_m, &inv2_m, &def_x_m, &def_y_m,
                                     &st->lk_comp_in[1][row]);
        eval_sinsemilla_lookup_row_m(&pk->fixed_lagrange[17][row], &pk->fixed_lagrange[13][row],
                                     &st->adv_lag[5][row], &st->adv_lag[6][row],
                                     &st->adv_lag[7][row], &st->adv_lag[8][row],
                                     &st->adv_lag[9][row], &st->adv_lag[7][next],
                                     &theta_m, &one_m, &c1024_m, &inv2_m, &def_x_m, &def_y_m,
                                     &st->lk_comp_in[2][row]);
    }
    return ZCL_OK;
}

static struct zcl_result permute_fill_table(const struct pallas_fp *perm_in,
                                            const struct pallas_fp *t_sorted,
                                            struct pallas_fp *perm_tb,
                                            struct pallas_fp *leftover,
                                            size_t *repeated, size_t u)
{
    size_t ti = 0, lo_n = 0, rep_n = 0;
    for (size_t row = 0; row < u; ++row) {
        if (row > 0 && fp_eq(&perm_in[row], &perm_in[row - 1])) {
            repeated[rep_n++] = row;
            continue;
        }
        while (ti < u && fp_cmp(&t_sorted[ti], &perm_in[row]) < 0)
            leftover[lo_n++] = t_sorted[ti++];
        if (ti >= u || !fp_eq(&t_sorted[ti], &perm_in[row]))
            return ZCL_ERR(-1, "Lookup input element missing from table");
        perm_tb[row] = perm_in[row];
        ++ti;
    }
    while (ti < u) leftover[lo_n++] = t_sorted[ti++];
    if (lo_n != rep_n) return ZCL_ERR(-1, "Lookup leftover count mismatch");
    for (size_t k = 0; k < rep_n; ++k) perm_tb[repeated[k]] = leftover[k];
    return ZCL_OK;
}

static struct zcl_result permute_lookup_pair(const struct pallas_fp in[IRONWOOD_HALO2_DOMAIN_N],
                                             const struct pallas_fp tb[IRONWOOD_HALO2_DOMAIN_N],
                                             struct ironwood_halo2_rng *rng,
                                             struct pallas_fp perm_in[IRONWOOD_HALO2_DOMAIN_N],
                                             struct pallas_fp perm_tb[IRONWOOD_HALO2_DOMAIN_N])
{
    const size_t u = IRONWOOD_HALO2_USABLE_ROWS;
    struct pallas_fp *t_sorted = zcl_calloc(u, sizeof *t_sorted, "lk t_sorted");
    struct pallas_fp *leftover = zcl_calloc(u, sizeof *leftover, "lk leftover");
    size_t *repeated = zcl_calloc(u, sizeof *repeated, "lk repeated");
    if (!t_sorted || !leftover || !repeated) {
        free(repeated); free(leftover); free(t_sorted);
        return ZCL_ERR(-1, "Out of memory in lookup permute");
    }
    memcpy(perm_in, in, u * sizeof *perm_in);
    memcpy(t_sorted, tb, u * sizeof *t_sorted);
    qsort(perm_in, u, sizeof *perm_in, fp_cmp);
    qsort(t_sorted, u, sizeof *t_sorted, fp_cmp);

    struct zcl_result r = permute_fill_table(perm_in, t_sorted, perm_tb, leftover, repeated, u);
    for (size_t row = u; r.ok && row < IRONWOOD_HALO2_DOMAIN_N; ++row) {
        r = ironwood_halo2_rng_fp(rng, &perm_in[row]);
        if (r.ok) r = ironwood_halo2_rng_fp(rng, &perm_tb[row]);
    }
    free(repeated); free(leftover); free(t_sorted);
    return r;
}

static const struct pallas_fp *perm_col_lag(const struct ironwood_proving_key *pk,
                                            const struct action_state *st, size_t col)
{
    if (col == 0u) return st->inst_lag;
    if (col <= 10u) return st->adv_lag[col - 1u];
    if (col == 11u) return pk->fixed_lagrange[0];
    if (col == 12u) return pk->fixed_lagrange[7];
    if (col == 13u) return pk->fixed_lagrange[8];
    return pk->fixed_lagrange[9];
}

static struct zcl_result build_perm_chunk_mod_m(const struct ironwood_proving_key *pk,
                                                const struct action_state *st,
                                                size_t start, size_t len,
                                                const struct pallas_fp *beta_m,
                                                const struct pallas_fp *gamma_m,
                                                const struct pallas_fp *omega11_m,
                                                struct pallas_fp *delta_pow_m,
                                                struct pallas_fp *mod_m)
{
    struct pallas_fp one = {{1, 0, 0, 0}}, one_m;
    iw_fp_to_mont(&one_m, &one);
    for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) mod_m[i] = one_m;
    for (size_t k = 0; k < len; ++k) {
        size_t col = start + k;
        const struct pallas_fp *vals = perm_col_lag(pk, st, col);
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp sm, vm, term;
            iw_fp_to_mont(&sm, &pk->sigma_lagrange[col][i]);
            iw_fp_to_mont(&vm, &vals[i]);
            iw_fp_m_mul(&term, beta_m, &sm);
            iw_fp_m_add(&term, &term, gamma_m);
            iw_fp_m_add(&term, &term, &vm);
            iw_fp_m_mul(&mod_m[i], &mod_m[i], &term);
        }
    }
    struct zcl_result r = pallas_fp_batch_invert_m(mod_m, IRONWOOD_HALO2_DOMAIN_N);
    for (size_t k = 0; r.ok && k < len; ++k) {
        const struct pallas_fp *vals = perm_col_lag(pk, st, start + k);
        struct pallas_fp dw = *delta_pow_m;
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp vm, term;
            iw_fp_to_mont(&vm, &vals[i]);
            iw_fp_m_mul(&term, &dw, beta_m);
            iw_fp_m_add(&term, &term, gamma_m);
            iw_fp_m_add(&term, &term, &vm);
            iw_fp_m_mul(&mod_m[i], &mod_m[i], &term);
            iw_fp_m_mul(&dw, &dw, omega11_m);
        }
        iw_fp_m_mul(delta_pow_m, delta_pow_m, &pk->delta_m);
    }
    return r;
}

static struct zcl_result prepare_perm_products(const struct ironwood_proving_key *pk,
                                               struct action_state *st,
                                               const struct pallas_fp *beta,
                                               const struct pallas_fp *gamma,
                                               struct ironwood_halo2_rng *rng,
                                               struct commit_job jobs[IRONWOOD_HALO2_NUM_PERM_SETS])
{
    static const size_t chunk_start[3] = {0u, 7u, 14u};
    static const size_t chunk_len[3] = {7u, 7u, 1u};
    struct pallas_fp *mod_m = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *mod_m, "perm mod");
    if (!mod_m) return ZCL_ERR(-1, "Out of memory");

    struct pallas_fp one = {{1, 0, 0, 0}}, one_m, beta_m, gamma_m, omega11_m;
    iw_fp_to_mont(&one_m, &one);
    iw_fp_to_mont(&beta_m, beta);
    iw_fp_to_mont(&gamma_m, gamma);
    iw_fp_to_mont(&omega11_m, &pk->omega11);

    struct pallas_fp delta_pow_m = one_m, last_z_m = one_m;
    struct zcl_result r = ZCL_OK;
    for (size_t c = 0; r.ok && c < IRONWOOD_HALO2_NUM_PERM_SETS; ++c) {
        r = build_perm_chunk_mod_m(pk, st, chunk_start[c], chunk_len[c],
                                   &beta_m, &gamma_m, &omega11_m, &delta_pow_m, mod_m);
        if (!r.ok) break;
        struct pallas_fp z_m = last_z_m;
        iw_fp_from_mont(&st->perm_prod_lag[c][0], &z_m);
        for (size_t i = 1; i <= IRONWOOD_HALO2_USABLE_ROWS; ++i) {
            iw_fp_m_mul(&z_m, &z_m, &mod_m[i - 1]);
            iw_fp_from_mont(&st->perm_prod_lag[c][i], &z_m);
        }
        last_z_m = z_m;
        for (size_t i = IRONWOOD_HALO2_USABLE_ROWS + 1u; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
            r = ironwood_halo2_rng_fp(rng, &st->perm_prod_lag[c][i]);
        if (r.ok) r = ironwood_halo2_rng_fp(rng, &jobs[c].blind);
        jobs[c].lag = st->perm_prod_lag[c];
        jobs[c].coeff = st->perm_prod_coeff[c];
        jobs[c].coset_m = st->perm_prod_coset_m[c];
        jobs[c].has_blind = true;
    }
    free(mod_m);
    return r;
}

static struct zcl_result prepare_lookup_products(struct action_state *st,
                                                 const struct pallas_fp *beta,
                                                 const struct pallas_fp *gamma,
                                                 struct ironwood_halo2_rng *rng,
                                                 struct commit_job jobs[IRONWOOD_HALO2_NUM_LOOKUPS])
{
    struct pallas_fp *frac_m = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *frac_m, "lk frac");
    if (!frac_m) return ZCL_ERR(-1, "Out of memory");

    struct pallas_fp one = {{1, 0, 0, 0}}, one_m, beta_m, gamma_m;
    iw_fp_to_mont(&one_m, &one);
    iw_fp_to_mont(&beta_m, beta);
    iw_fp_to_mont(&gamma_m, gamma);

    struct zcl_result r = ZCL_OK;
    for (size_t l = 0; r.ok && l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l) {
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp a, b;
            iw_fp_to_mont(&a, &st->lk_perm_in_lag[l][i]);
            iw_fp_to_mont(&b, &st->lk_perm_tb_lag[l][i]);
            iw_fp_m_add(&a, &beta_m, &a);
            iw_fp_m_add(&b, &gamma_m, &b);
            iw_fp_m_mul(&frac_m[i], &a, &b);
        }
        r = pallas_fp_batch_invert_m(frac_m, IRONWOOD_HALO2_DOMAIN_N);
        for (size_t i = 0; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp a, b;
            iw_fp_to_mont(&a, &st->lk_comp_in[l][i]);
            iw_fp_to_mont(&b, &st->lk_comp_tb[l][i]);
            iw_fp_m_add(&a, &beta_m, &a);
            iw_fp_m_add(&b, &gamma_m, &b);
            iw_fp_m_mul(&frac_m[i], &frac_m[i], &a);
            iw_fp_m_mul(&frac_m[i], &frac_m[i], &b);
        }
        struct pallas_fp z_m = one_m;
        st->lk_prod_lag[l][0] = one;
        for (size_t i = 1; i <= IRONWOOD_HALO2_USABLE_ROWS; ++i) {
            iw_fp_m_mul(&z_m, &z_m, &frac_m[i - 1]);
            iw_fp_from_mont(&st->lk_prod_lag[l][i], &z_m);
        }
        for (size_t i = IRONWOOD_HALO2_USABLE_ROWS + 1u; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
            r = ironwood_halo2_rng_fp(rng, &st->lk_prod_lag[l][i]);
        if (r.ok) r = ironwood_halo2_rng_fp(rng, &jobs[l].blind);
        jobs[l].lag = st->lk_prod_lag[l];
        jobs[l].coeff = st->lk_prod_coeff[l];
        jobs[l].coset_m = st->lk_prod_coset_m[l];
        jobs[l].has_blind = true;
    }
    free(frac_m);
    return r;
}

/* ---- Parallel + SIMD (AVX-512 IFMA / AVX2 / ARM64 NEON) Quotient Evaluation ---- */

struct quotient_par_ctx {
    const struct ironwood_proving_key *pk;
    const struct action_state *states;
    size_t n_actions;
    struct pallas_fp theta_m;
    struct pallas_fp beta_m;
    struct pallas_fp gamma_m;
    struct pallas_fp y_m;
    struct pallas_fp *h_coset_m;
    atomic_bool ok;
};

static void gather_batch_fixed_special(const struct quotient_par_ctx *ctx,
                                       size_t base, size_t cnt,
                                       struct pallas_fp fixed_slots[IRONWOOD_HALO2_NUM_FIXED][8],
                                       struct pallas_fp special_slots[47][8])
{
    const struct ironwood_proving_key *pk = ctx->pk;
    for (size_t f = 0; f < IRONWOOD_HALO2_NUM_FIXED; ++f) {
        for (size_t k = 0; k < cnt; ++k)
            fixed_slots[f][k] = pk->fixed_cosets_m[f][base + k];
    }
    memset(special_slots, 0, 47u * sizeof *special_slots);
    for (size_t k = 0; k < cnt; ++k) {
        size_t row = base + k;
        special_slots[0][k] = pk->l0_coset_m[row];
        special_slots[1][k] = pk->l_last_coset_m[row];
        special_slots[2][k] = pk->l_active_coset_m[row];
        special_slots[3][k] = ctx->theta_m;
        special_slots[4][k] = ctx->beta_m;
        special_slots[5][k] = ctx->gamma_m;
        special_slots[6][k] = pk->x_coset_m[row];
        special_slots[7][k] = pk->delta_m;
        for (size_t s = 0; s < IRONWOOD_HALO2_NUM_SIGMA; ++s)
            special_slots[24u + s][k] = pk->sigma_cosets_m[s][row];
    }
}

static struct zcl_result eval_batch_one_action(const struct ironwood_proving_key *pk,
                                               const struct action_state *st,
                                               size_t base, size_t cnt,
                                               const struct pallas_fp *y_m,
                                               const struct pallas_fp fixed_slots[IRONWOOD_HALO2_NUM_FIXED][8],
                                               struct pallas_fp adv_slots[25][8],
                                               struct pallas_fp special_slots[47][8],
                                               struct pallas_fp acc_m[8])
{
    const size_t mask = IRONWOOD_HALO2_EXT_N - 1u;
    for (size_t s = 0; s < 25u; ++s) {
        int8_t rot = k_advice_slots[s].rot;
        uint8_t col = k_advice_slots[s].col;
        size_t delta = (rot == 0) ? 0u : (rot > 0 ? 8u : (IRONWOOD_HALO2_EXT_N - 8u));
        for (size_t k = 0; k < cnt; ++k)
            adv_slots[s][k] = st->adv_coset_m[col][(base + k + delta) & mask];
    }
    struct zcl_result r = iw_rpn_eval_fold_batch(&pk->prog_custom, fixed_slots, adv_slots, NULL,
                                                 y_m, acc_m, cnt);
    if (!r.ok) return r;

    for (size_t k = 0; k < cnt; ++k) {
        size_t row = base + k;
        size_t row_p1 = (row + 8u) & mask;
        size_t row_m6 = (row - 48u) & mask;
        special_slots[8][k] = st->inst_coset_m[row];
        special_slots[39][k] = st->perm_prod_coset_m[0][row];
        special_slots[40][k] = st->perm_prod_coset_m[0][row_p1];
        special_slots[41][k] = st->perm_prod_coset_m[0][row_m6];
        special_slots[42][k] = st->perm_prod_coset_m[1][row];
        special_slots[43][k] = st->perm_prod_coset_m[1][row_p1];
        special_slots[44][k] = st->perm_prod_coset_m[1][row_m6];
        special_slots[45][k] = st->perm_prod_coset_m[2][row];
        special_slots[46][k] = st->perm_prod_coset_m[2][row_p1];
    }
    r = iw_rpn_eval_fold_batch(&pk->prog_perm, fixed_slots, adv_slots, special_slots,
                               y_m, acc_m, cnt);
    if (!r.ok) return r;

    for (size_t l = 0; l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l) {
        for (size_t k = 0; k < cnt; ++k) {
            size_t row = base + k;
            special_slots[9u + 5u * l + 0u][k] = st->lk_prod_coset_m[l][row];
            special_slots[9u + 5u * l + 1u][k] = st->lk_prod_coset_m[l][(row + 8u) & mask];
            special_slots[9u + 5u * l + 2u][k] = st->lk_perm_in_coset_m[l][row];
            special_slots[9u + 5u * l + 3u][k] = st->lk_perm_in_coset_m[l][(row - 8u) & mask];
            special_slots[9u + 5u * l + 4u][k] = st->lk_perm_tb_coset_m[l][row];
        }
    }
    return iw_rpn_eval_fold_batch(&pk->prog_lookup, fixed_slots, adv_slots, special_slots,
                                  y_m, acc_m, cnt);
}

static void quotient_coset_worker(void *arg, size_t lo, size_t hi, unsigned tid)
{
    (void)tid;
    struct quotient_par_ctx *ctx = arg;
    const struct ironwood_proving_key *pk = ctx->pk;

    struct pallas_fp fixed_slots[IRONWOOD_HALO2_NUM_FIXED][8];
    struct pallas_fp adv_slots[25][8];
    struct pallas_fp special_slots[47][8];

    for (size_t base = lo; base < hi; base += 8u) {
        size_t cnt = (hi - base > 8u) ? 8u : (hi - base);
        gather_batch_fixed_special(ctx, base, cnt, fixed_slots, special_slots);

        struct pallas_fp acc_m[8];
        memset(acc_m, 0, sizeof acc_m);
        for (size_t a = 0; a < ctx->n_actions; ++a) {
            if (!eval_batch_one_action(pk, &ctx->states[a], base, cnt, &ctx->y_m,
                                       fixed_slots, adv_slots, special_slots, acc_m).ok) {
                atomic_store_explicit(&ctx->ok, false, memory_order_relaxed);
                return;
            }
        }
        for (size_t k = 0; k < cnt; ++k) {
            size_t row = base + k;
            iw_fp_m_mul(&ctx->h_coset_m[row], &acc_m[k], &pk->inv_t_coset_m[row & 7u]);
        }
    }
}

static struct zcl_result eval_quotient_coset_m(const struct ironwood_proving_key *pk,
                                               const struct action_state *states, size_t n_actions,
                                               const struct pallas_fp *theta,
                                               const struct pallas_fp *beta,
                                               const struct pallas_fp *gamma,
                                               const struct pallas_fp *y,
                                               struct pallas_fp h_coset_m[IRONWOOD_HALO2_EXT_N])
{
    struct quotient_par_ctx ctx = {
        .pk = pk, .states = states, .n_actions = n_actions,
        .h_coset_m = h_coset_m, .ok = true
    };
    iw_fp_to_mont(&ctx.theta_m, theta);
    iw_fp_to_mont(&ctx.beta_m, beta);
    iw_fp_to_mont(&ctx.gamma_m, gamma);
    iw_fp_to_mont(&ctx.y_m, y);

    /* Grain = 256 rows (multiple of 8) -> 64 balanced work chunks across all CPU cores. */
    ironwood_parallel_for(IRONWOOD_HALO2_EXT_N, 256u, quotient_coset_worker, &ctx);
    return atomic_load_explicit(&ctx.ok, memory_order_relaxed)
        ? ZCL_OK : ZCL_ERR(-1, "Quotient coset evaluation failed");
}

static struct zcl_result eval_and_write(const struct pallas_fp *poly, const struct pallas_fp *pt,
                                        struct ironwood_halo2_transcript *t,
                                        struct ironwood_proof_writer *w)
{
    struct pallas_fp val;
    pallas_poly_eval(poly, IRONWOOD_HALO2_DOMAIN_N, pt, &val);
    return ironwood_halo2_write_scalar(t, w, &val);
}

static struct zcl_result write_perm_evals(const struct action_state *states, size_t n_actions,
                                          const struct pallas_fp *x, const struct pallas_fp *x_p1,
                                          const struct pallas_fp *x_m6,
                                          struct ironwood_halo2_transcript *t,
                                          struct ironwood_proof_writer *w)
{
    struct zcl_result r = ZCL_OK;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t c = 0; r.ok && c < IRONWOOD_HALO2_NUM_PERM_SETS; ++c) {
            r = eval_and_write(states[a].perm_prod_coeff[c], x, t, w);
            if (r.ok) r = eval_and_write(states[a].perm_prod_coeff[c], x_p1, t, w);
            if (r.ok && c < 2u) r = eval_and_write(states[a].perm_prod_coeff[c], x_m6, t, w);
        }
    }
    return r;
}

static struct zcl_result write_lookup_evals(const struct action_state *states, size_t n_actions,
                                            const struct pallas_fp *x, const struct pallas_fp *x_p1,
                                            const struct pallas_fp *x_m1,
                                            struct ironwood_halo2_transcript *t,
                                            struct ironwood_proof_writer *w)
{
    struct zcl_result r = ZCL_OK;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t l = 0; r.ok && l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l) {
            r = eval_and_write(states[a].lk_prod_coeff[l], x, t, w);
            if (r.ok) r = eval_and_write(states[a].lk_prod_coeff[l], x_p1, t, w);
            if (r.ok) r = eval_and_write(states[a].lk_perm_in_coeff[l], x, t, w);
            if (r.ok) r = eval_and_write(states[a].lk_perm_in_coeff[l], x_m1, t, w);
            if (r.ok) r = eval_and_write(states[a].lk_perm_tb_coeff[l], x, t, w);
        }
    }
    return r;
}

static struct zcl_result write_perm_and_lookup_evals(const struct action_state *states,
                                                     size_t n_actions,
                                                     const struct pallas_fp *x,
                                                     const struct pallas_fp *x_p1,
                                                     const struct pallas_fp *x_m1,
                                                     const struct pallas_fp *x_m6,
                                                     struct ironwood_halo2_transcript *t,
                                                     struct ironwood_proof_writer *w)
{
    struct zcl_result r = write_perm_evals(states, n_actions, x, x_p1, x_m6, t, w);
    return r.ok ? write_lookup_evals(states, n_actions, x, x_p1, x_m1, t, w) : r;
}

static struct zcl_result write_all_evaluations(const struct ironwood_proving_key *pk,
                                               const struct action_state *states, size_t n_actions,
                                               const struct pallas_fp random_poly[IRONWOOD_HALO2_DOMAIN_N],
                                               const struct pallas_fp *x,
                                               struct ironwood_halo2_transcript *t,
                                               struct ironwood_proof_writer *w)
{
    struct pallas_fp x_p1, x_m1, x_m6;
    pallas_fp_mul(&x_p1, x, &pk->omega11);
    pallas_fp_mul(&x_m1, x, &pk->omega11_inv);
    pallas_fp_mul(&x_m6, x, &pk->omega11_m6);
    struct zcl_result r = ZCL_OK;

    for (size_t a = 0; r.ok && a < n_actions; ++a)
        r = eval_and_write(states[a].inst_coeff, x, t, w);
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t s = 0; r.ok && s < 25u; ++s) {
            const struct pallas_fp *pt = (k_advice_slots[s].rot == 0) ? x
                                       : (k_advice_slots[s].rot > 0 ? &x_p1 : &x_m1);
            r = eval_and_write(states[a].adv_coeff[k_advice_slots[s].col], pt, t, w);
        }
    }
    for (size_t f = 0; r.ok && f < IRONWOOD_HALO2_NUM_FIXED; ++f)
        r = eval_and_write(pk->fixed_coeffs[f], x, t, w);
    if (r.ok) r = eval_and_write(random_poly, x, t, w);
    for (size_t s = 0; r.ok && s < IRONWOOD_HALO2_NUM_SIGMA; ++s)
        r = eval_and_write(pk->sigma_coeffs[s], x, t, w);
    return r.ok ? write_perm_and_lookup_evals(states, n_actions, x, &x_p1, &x_m1, &x_m6, t, w) : r;
}

static void resolve_query_poly(const struct ironwood_opening_query *q,
                               const struct ironwood_proving_key *pk,
                               const struct action_state *states, size_t n,
                               const struct pallas_fp h_poly[IRONWOOD_HALO2_DOMAIN_N],
                               const struct pallas_fp *h_blind,
                               const struct pallas_fp random_poly[IRONWOOD_HALO2_DOMAIN_N],
                               const struct pallas_fp *random_blind,
                               const struct pallas_fp **poly_out,
                               struct pallas_fp *blind_out)
{
    static const struct pallas_fp one = {{1, 0, 0, 0}};
    *blind_out = one;
    if (q->source == IRONWOOD_QUERY_H) {
        *poly_out = h_poly;
        *blind_out = *h_blind;
    } else if (q->source == IRONWOOD_QUERY_VK) {
        *poly_out = (q->point < IRONWOOD_HALO2_NUM_SIGMA)
            ? pk->sigma_coeffs[IRONWOOD_HALO2_NUM_SIGMA - 1u - q->point]
            : pk->fixed_coeffs[IRONWOOD_HALO2_NUM_FIXED - 1u - (q->point - IRONWOOD_HALO2_NUM_SIGMA)];
    } else if (q->source == IRONWOOD_QUERY_INSTANCE) {
        *poly_out = states[q->point].inst_coeff;
    } else if (q->point == 22u * n) {
        *poly_out = random_poly;
        *blind_out = *random_blind;
    } else if (q->point < 10u * n) {
        size_t a = q->point / 10u, j = q->point % 10u;
        *poly_out = states[a].adv_coeff[j];
        *blind_out = states[a].adv_blind[j];
    } else if (q->point < 16u * n) {
        size_t off = q->point - 10u * n, a = off / 6u, k = off % 6u, l = k / 2u;
        *poly_out = (k % 2u == 0u) ? states[a].lk_perm_in_coeff[l] : states[a].lk_perm_tb_coeff[l];
        *blind_out = (k % 2u == 0u) ? states[a].lk_perm_in_blind[l] : states[a].lk_perm_tb_blind[l];
    } else if (q->point < 19u * n) {
        size_t off = q->point - 16u * n, a = off / 3u, c = off % 3u;
        *poly_out = states[a].perm_prod_coeff[c];
        *blind_out = states[a].perm_prod_blind[c];
    } else {
        size_t off = q->point - 19u * n, a = off / 3u, l = off % 3u;
        *poly_out = states[a].lk_prod_coeff[l];
        *blind_out = states[a].lk_prod_blind[l];
    }
}

static struct zcl_result fold_opening_sets(const struct ironwood_proving_key *pk,
                                           const struct action_state *states, size_t n_actions,
                                           const struct pallas_fp h_poly[IRONWOOD_HALO2_DOMAIN_N],
                                           const struct pallas_fp *h_blind,
                                           const struct pallas_fp random_poly[IRONWOOD_HALO2_DOMAIN_N],
                                           const struct pallas_fp *random_blind,
                                           const struct pallas_fp *x1,
                                           struct pallas_fp q_polys[IRONWOOD_MULTIOPEN_SETS][IRONWOOD_HALO2_DOMAIN_N],
                                           struct pallas_fp q_blinds[IRONWOOD_MULTIOPEN_SETS])
{
    struct pallas_fp q_m[IRONWOOD_MULTIOPEN_SETS][IRONWOOD_HALO2_DOMAIN_N];
    memset(q_m, 0, sizeof q_m);
    memset(q_blinds, 0, IRONWOOD_MULTIOPEN_SETS * sizeof(struct pallas_fp));
    struct pallas_fp x1_m;
    iw_fp_to_mont(&x1_m, x1);

    size_t count = IRONWOOD_SHARED_OPENING_QUERIES + n_actions * IRONWOOD_ACTION_OPENING_QUERIES;
    for (size_t i = count; i > 0; --i) {
        struct ironwood_opening_query q = {0};
        struct zcl_result r = ironwood_postnu63_query_at(n_actions, i - 1u, &q);
        if (!r.ok) return r;
        const struct pallas_fp *poly = NULL;
        struct pallas_fp blind;
        resolve_query_poly(&q, pk, states, n_actions, h_poly, h_blind, random_poly, random_blind,
                           &poly, &blind);
        for (size_t k = 0; k < IRONWOOD_HALO2_DOMAIN_N; ++k) {
            struct pallas_fp pm, tmp;
            iw_fp_to_mont(&pm, &poly[k]);
            iw_fp_m_mul(&tmp, &q_m[q.set][k], &x1_m);
            iw_fp_m_add(&q_m[q.set][k], &tmp, &pm);
        }
        struct pallas_fp bt;
        pallas_fp_mul(&bt, &q_blinds[q.set], x1);
        pallas_fp_add(&q_blinds[q.set], &bt, &blind);
    }
    for (size_t s = 0; s < IRONWOOD_MULTIOPEN_SETS; ++s)
        iw_fp_arr_from_mont(q_polys[s], q_m[s], IRONWOOD_HALO2_DOMAIN_N);
    return ZCL_OK;
}

static struct zcl_result commit_instance_polys(const struct ironwood_action_witness *actions,
                                               struct action_state *states, size_t n_actions,
                                               struct ironwood_halo2_transcript *t)
{
    struct pallas_fp one = {{1, 0, 0, 0}};
    struct zcl_result r = ZCL_OK;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        memcpy(states[a].inst_lag, actions[a].instances, 10u * sizeof(struct pallas_fp));
        r = lagrange_to_coeff_and_coset_m(states[a].inst_lag, states[a].inst_coeff, states[a].inst_coset_m);
        uint8_t wire[32], aff[64];
        if (r.ok) r = ironwood_halo2_commit_coeff(states[a].inst_coeff, &one, wire, aff);
        if (r.ok) r = ironwood_halo2_transcript_point(t, aff, sizeof aff);
    }
    return r;
}

static struct zcl_result prepare_advice_jobs(const struct ironwood_action_witness *actions,
                                             struct action_state *states, size_t n_actions,
                                             struct ironwood_halo2_rng *rng,
                                             struct commit_job *jobs)
{
    struct zcl_result r = ZCL_OK;
    size_t ji = 0;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t j = 0; r.ok && j < IRONWOOD_HALO2_NUM_ADVICE; ++j) {
            memcpy(states[a].adv_lag[j], actions[a].advice[j],
                   IRONWOOD_HALO2_USABLE_ROWS * sizeof(struct pallas_fp));
            for (size_t row = IRONWOOD_HALO2_USABLE_ROWS; r.ok && row < IRONWOOD_HALO2_DOMAIN_N; ++row)
                r = ironwood_halo2_rng_fp(rng, &states[a].adv_lag[j][row]);
            if (r.ok) r = ironwood_halo2_rng_fp(rng, &jobs[ji].blind);
            jobs[ji].lag = states[a].adv_lag[j];
            jobs[ji].coeff = states[a].adv_coeff[j];
            jobs[ji].coset_m = states[a].adv_coset_m[j];
            jobs[ji].has_blind = true;
            ++ji;
        }
    }
    return r;
}

static struct zcl_result emit_advice_jobs(struct commit_job *jobs,
                                          struct action_state *states, size_t n_actions,
                                          struct ironwood_halo2_rng *rng,
                                          struct ironwood_halo2_transcript *t,
                                          struct ironwood_proof_writer *w)
{
    struct zcl_result r = ZCL_OK;
    size_t ji = 0;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t j = 0; r.ok && j < IRONWOOD_HALO2_NUM_ADVICE; ++j)
            r = emit_commit_job(&jobs[ji++], rng, &states[a].adv_blind[j], t, w);
    }
    return r;
}

static struct zcl_result prove_phase_advice(const struct ironwood_action_witness *actions,
                                            struct action_state *states, size_t n_actions,
                                            struct ironwood_halo2_rng *rng,
                                            struct ironwood_halo2_transcript *t,
                                            struct ironwood_proof_writer *w)
{
    const struct ironwood_verification_setup *setup = ironwood_postnu63_verification_setup();
    struct zcl_result r = ironwood_halo2_transcript_init(t);
    if (r.ok) r = ironwood_halo2_transcript_scalar(t, setup->vk_scalar, 32);
    if (r.ok) r = commit_instance_polys(actions, states, n_actions, t);
    if (!r.ok) return r;

    size_t n_jobs = n_actions * IRONWOOD_HALO2_NUM_ADVICE;
    struct commit_job *jobs = zcl_calloc(n_jobs, sizeof *jobs, "halo2 adv jobs");
    if (!jobs) return ZCL_ERR(-1, "Out of memory in advice phase");

    r = prepare_advice_jobs(actions, states, n_actions, rng, jobs);
    if (r.ok) r = run_commit_batch(jobs, n_jobs);
    if (r.ok) r = emit_advice_jobs(jobs, states, n_actions, rng, t, w);
    free(jobs);
    return r;
}

static struct zcl_result prepare_lookup_perm_jobs(const struct ironwood_proving_key *pk,
                                                  struct action_state *states, size_t n_actions,
                                                  const struct pallas_fp *theta,
                                                  struct ironwood_halo2_rng *rng,
                                                  struct commit_job *lk_jobs)
{
    struct zcl_result r = ZCL_OK;
    size_t ji = 0;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        r = compute_lookup_compressed(pk, &states[a], theta);
        for (size_t l = 0; r.ok && l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l) {
            r = permute_lookup_pair(states[a].lk_comp_in[l], states[a].lk_comp_tb[l], rng,
                                    states[a].lk_perm_in_lag[l], states[a].lk_perm_tb_lag[l]);
            if (r.ok) r = ironwood_halo2_rng_fp(rng, &lk_jobs[ji].blind);
            lk_jobs[ji].lag = states[a].lk_perm_in_lag[l];
            lk_jobs[ji].coeff = states[a].lk_perm_in_coeff[l];
            lk_jobs[ji].coset_m = states[a].lk_perm_in_coset_m[l];
            lk_jobs[ji].has_blind = true;
            ++ji;
            if (r.ok) r = ironwood_halo2_rng_fp(rng, &lk_jobs[ji].blind);
            lk_jobs[ji].lag = states[a].lk_perm_tb_lag[l];
            lk_jobs[ji].coeff = states[a].lk_perm_tb_coeff[l];
            lk_jobs[ji].coset_m = states[a].lk_perm_tb_coset_m[l];
            lk_jobs[ji].has_blind = true;
            ++ji;
        }
    }
    return r;
}

static struct zcl_result prove_lookup_permuted_batch(const struct ironwood_proving_key *pk,
                                                     struct action_state *states, size_t n_actions,
                                                     const struct pallas_fp *theta,
                                                     struct ironwood_halo2_rng *rng,
                                                     struct ironwood_halo2_transcript *t,
                                                     struct ironwood_proof_writer *w)
{
    size_t lk_jobs_n = n_actions * IRONWOOD_HALO2_NUM_LOOKUPS * 2u;
    struct commit_job *lk_jobs = zcl_calloc(lk_jobs_n, sizeof *lk_jobs, "halo2 lk jobs");
    if (!lk_jobs) return ZCL_ERR(-1, "Out of memory in lookup phase");

    struct zcl_result r = prepare_lookup_perm_jobs(pk, states, n_actions, theta, rng, lk_jobs);
    if (r.ok) r = run_commit_batch(lk_jobs, lk_jobs_n);
    size_t ji = 0;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t l = 0; r.ok && l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l) {
            r = emit_commit_job(&lk_jobs[ji++], rng, &states[a].lk_perm_in_blind[l], t, w);
            if (r.ok) r = emit_commit_job(&lk_jobs[ji++], rng, &states[a].lk_perm_tb_blind[l], t, w);
        }
    }
    free(lk_jobs);
    return r;
}

static struct zcl_result prepare_product_jobs(const struct ironwood_proving_key *pk,
                                              struct action_state *states, size_t n_actions,
                                              const struct pallas_fp *beta,
                                              const struct pallas_fp *gamma,
                                              struct ironwood_halo2_rng *rng,
                                              struct pallas_fp random_poly[IRONWOOD_HALO2_DOMAIN_N],
                                              struct commit_job *pjobs)
{
    struct zcl_result r = ZCL_OK;
    size_t pi = 0;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        r = prepare_perm_products(pk, &states[a], beta, gamma, rng, &pjobs[pi]);
        pi += IRONWOOD_HALO2_NUM_PERM_SETS;
    }
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        r = prepare_lookup_products(&states[a], beta, gamma, rng, &pjobs[pi]);
        pi += IRONWOOD_HALO2_NUM_LOOKUPS;
    }
    for (size_t i = 0; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
        r = ironwood_halo2_rng_fp(rng, &random_poly[i]);
    if (r.ok) r = ironwood_halo2_rng_fp(rng, &pjobs[pi].blind);
    pjobs[pi].lag = NULL;
    pjobs[pi].coeff = random_poly;
    pjobs[pi].coset_m = NULL;
    pjobs[pi].has_blind = true;
    return r;
}

static struct zcl_result emit_product_jobs(struct commit_job *pjobs,
                                           struct action_state *states, size_t n_actions,
                                           struct ironwood_halo2_rng *rng,
                                           struct pallas_fp *random_blind,
                                           struct ironwood_halo2_transcript *t,
                                           struct ironwood_proof_writer *w)
{
    struct zcl_result r = ZCL_OK;
    size_t pi = 0;
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t c = 0; r.ok && c < IRONWOOD_HALO2_NUM_PERM_SETS; ++c)
            r = emit_commit_job(&pjobs[pi++], rng, &states[a].perm_prod_blind[c], t, w);
    }
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t l = 0; r.ok && l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l)
            r = emit_commit_job(&pjobs[pi++], rng, &states[a].lk_prod_blind[l], t, w);
    }
    if (r.ok) r = emit_commit_job(&pjobs[pi], rng, random_blind, t, w);
    return r;
}

static struct zcl_result prove_phase_lookups_perm(const struct ironwood_proving_key *pk,
                                                  struct action_state *states, size_t n_actions,
                                                  struct ironwood_halo2_rng *rng,
                                                  struct ironwood_halo2_transcript *t,
                                                  struct ironwood_proof_writer *w,
                                                  struct pallas_fp *theta,
                                                  struct pallas_fp *beta,
                                                  struct pallas_fp *gamma,
                                                  struct pallas_fp random_poly[IRONWOOD_HALO2_DOMAIN_N],
                                                  struct pallas_fp *random_blind)
{
    struct zcl_result r = ironwood_halo2_squeeze_scalar(t, theta);
    if (r.ok) r = prove_lookup_permuted_batch(pk, states, n_actions, theta, rng, t, w);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, beta);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, gamma);
    if (!r.ok) return r;

    size_t prod_n = n_actions * (IRONWOOD_HALO2_NUM_PERM_SETS + IRONWOOD_HALO2_NUM_LOOKUPS) + 1u;
    struct commit_job *pjobs = zcl_calloc(prod_n, sizeof *pjobs, "halo2 prod jobs");
    if (!pjobs) return ZCL_ERR(-1, "Out of memory in product phase");

    r = prepare_product_jobs(pk, states, n_actions, beta, gamma, rng, random_poly, pjobs);
    if (r.ok) r = run_commit_batch(pjobs, prod_n);
    if (r.ok) r = emit_product_jobs(pjobs, states, n_actions, rng, random_blind, t, w);
    free(pjobs);
    return r;
}

static void fold_quotient_chunks(const struct pallas_fp *h_buf,
                                 const struct pallas_fp h_blinds[IRONWOOD_HALO2_QUOTIENT_CHUNKS],
                                 const struct pallas_fp *x,
                                 struct pallas_fp h_poly[IRONWOOD_HALO2_DOMAIN_N],
                                 struct pallas_fp *h_blind)
{
    struct pallas_fp xn, xn_m;
    pallas_fp_pow_u64(&xn, x, IRONWOOD_HALO2_DOMAIN_N);
    iw_fp_to_mont(&xn_m, &xn);
    struct pallas_fp h_m[IRONWOOD_HALO2_DOMAIN_N];
    memset(h_m, 0, sizeof h_m);
    memset(h_blind, 0, sizeof *h_blind);
    for (size_t c = IRONWOOD_HALO2_QUOTIENT_CHUNKS; c > 0; --c) {
        const struct pallas_fp *chunk = h_buf + (c - 1u) * IRONWOOD_HALO2_DOMAIN_N;
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp cm, tmp;
            iw_fp_to_mont(&cm, &chunk[i]);
            iw_fp_m_mul(&tmp, &h_m[i], &xn_m);
            iw_fp_m_add(&h_m[i], &tmp, &cm);
        }
        struct pallas_fp bt;
        pallas_fp_mul(&bt, h_blind, &xn);
        pallas_fp_add(h_blind, &bt, &h_blinds[c - 1u]);
    }
    iw_fp_arr_from_mont(h_poly, h_m, IRONWOOD_HALO2_DOMAIN_N);
}

static struct zcl_result commit_quotient_chunks(struct pallas_fp *h_buf,
                                                struct ironwood_halo2_rng *rng,
                                                struct pallas_fp h_blinds[IRONWOOD_HALO2_QUOTIENT_CHUNKS],
                                                struct ironwood_halo2_transcript *t,
                                                struct ironwood_proof_writer *w)
{
    iw_fp_arr_from_mont(h_buf, h_buf, IRONWOOD_HALO2_QUOTIENT_CHUNKS * IRONWOOD_HALO2_DOMAIN_N);
    struct commit_job hjobs[IRONWOOD_HALO2_QUOTIENT_CHUNKS];
    memset(hjobs, 0, sizeof hjobs);
    struct zcl_result r = ZCL_OK;
    for (size_t c = 0; r.ok && c < IRONWOOD_HALO2_QUOTIENT_CHUNKS; ++c) {
        r = ironwood_halo2_rng_fp(rng, &hjobs[c].blind);
        hjobs[c].coeff = h_buf + c * IRONWOOD_HALO2_DOMAIN_N;
        hjobs[c].has_blind = true;
    }
    if (r.ok) r = run_commit_batch(hjobs, IRONWOOD_HALO2_QUOTIENT_CHUNKS);
    for (size_t c = 0; r.ok && c < IRONWOOD_HALO2_QUOTIENT_CHUNKS; ++c)
        r = emit_commit_job(&hjobs[c], rng, &h_blinds[c], t, w);
    return r;
}

static struct zcl_result prove_phase_quotient_open(const struct ironwood_proving_key *pk,
                                                   const struct action_state *states, size_t n_actions,
                                                   const struct pallas_fp *theta,
                                                   const struct pallas_fp *beta,
                                                   const struct pallas_fp *gamma,
                                                   const struct pallas_fp random_poly[IRONWOOD_HALO2_DOMAIN_N],
                                                   const struct pallas_fp *random_blind,
                                                   struct ironwood_halo2_rng *rng,
                                                   struct ironwood_halo2_transcript *t,
                                                   struct ironwood_proof_writer *w)
{
    struct pallas_fp *h_buf = zcl_calloc(IRONWOOD_HALO2_EXT_N, sizeof *h_buf, "halo2 h_buf");
    struct pallas_fp *h_poly = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *h_poly, "halo2 h_poly");
    struct pallas_fp (*q_polys)[IRONWOOD_HALO2_DOMAIN_N] =
        zcl_calloc(IRONWOOD_MULTIOPEN_SETS, sizeof *q_polys, "halo2 q_polys");
    if (!h_buf || !h_poly || !q_polys) {
        free(q_polys); free(h_poly); free(h_buf);
        return ZCL_ERR(-1, "Out of memory in quotient phase");
    }

    struct pallas_fp y, x, x1, h_blinds[IRONWOOD_HALO2_QUOTIENT_CHUNKS], h_blind;
    struct pallas_fp q_blinds[IRONWOOD_MULTIOPEN_SETS];
    struct zcl_result r = ironwood_halo2_squeeze_scalar(t, &y);
    if (r.ok) r = eval_quotient_coset_m(pk, states, n_actions, theta, beta, gamma, &y, h_buf);
    if (r.ok) r = pallas_ntt_coset_to_coeffs_m(h_buf, IRONWOOD_HALO2_EXT_K);
    if (r.ok) r = commit_quotient_chunks(h_buf, rng, h_blinds, t, w);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, &x);
    if (r.ok) r = write_all_evaluations(pk, states, n_actions, random_poly, &x, t, w);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, &x1);
    if (r.ok) {
        fold_quotient_chunks(h_buf, h_blinds, &x, h_poly, &h_blind);
        r = fold_opening_sets(pk, states, n_actions, h_poly, &h_blind, random_poly, random_blind,
                              &x1, q_polys, q_blinds);
    }
    if (r.ok) r = ironwood_halo2_multiopen_ipa_prove(t, w, rng, &x, q_polys, q_blinds);

    free(q_polys); free(h_poly); free(h_buf);
    return r;
}

struct zcl_result ironwood_halo2_prove(const struct ironwood_proving_key *pk,
                                       const struct ironwood_action_witness *actions,
                                       size_t action_count,
                                       const uint8_t *deterministic_seed32,
                                       uint8_t *proof_out,
                                       size_t proof_size)
{
    if (!pk || !actions || !action_count || !proof_out)
        return ZCL_ERR(-1, "Missing Halo2 prover input");
    iw_accel_init();
    size_t expected = 0;
    struct zcl_result r = ironwood_postnu63_proof_size(action_count, &expected);
    if (!r.ok) return r;
    if (proof_size != expected) return ZCL_ERR(-1, "Invalid Halo2 proof buffer length");

    struct action_state *states = zcl_calloc(action_count, sizeof *states, "halo2 action states");
    struct pallas_fp *random_poly = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *random_poly, "halo2 rnd");
    if (!states || !random_poly) {
        free(random_poly); free(states);
        return ZCL_ERR(-1, "Out of memory in Halo2 prover");
    }

    struct ironwood_halo2_rng rng;
    struct ironwood_halo2_transcript transcript = {0};
    struct ironwood_proof_writer writer = { .buf = proof_out, .cap = proof_size, .pos = 0 };
    struct pallas_fp theta, beta, gamma, random_blind;

    r = ironwood_halo2_rng_init(&rng, deterministic_seed32);
    if (r.ok) r = prove_phase_advice(actions, states, action_count, &rng, &transcript, &writer);
    if (r.ok) r = prove_phase_lookups_perm(pk, states, action_count, &rng, &transcript, &writer,
                                           &theta, &beta, &gamma, random_poly, &random_blind);
    if (r.ok) r = prove_phase_quotient_open(pk, states, action_count, &theta, &beta, &gamma,
                                            random_poly, &random_blind, &rng, &transcript, &writer);
    if (r.ok && writer.pos != expected) r = ZCL_ERR(-1, "Proof length mismatch after proving");

    free(random_poly);
    free(states);
    return r;
}
