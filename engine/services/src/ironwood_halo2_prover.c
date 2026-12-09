/* purpose: Pure C23 Halo2 0.4.0 PostNu6_3 prover for Ironwood action bundles. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_halo2_prover.h"
#include "ironwood_ntt.h"
#include "services/ironwood_postnu63.h"
#include "services/ironwood_postnu63_query.h"
#include "services/ironwood_resident_params.h"
#include "services/ironwood_verification_setup.h"
#include "base/serialize_le.h"
#include "util/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

enum {
    RPN_OP_CONST = 0u,
    RPN_OP_FIXED = 1u,
    RPN_OP_ADVICE = 2u,
    RPN_OP_SPECIAL = 3u,
    RPN_OP_NEG = 4u,
    RPN_OP_ADD = 5u,
    RPN_OP_MUL = 6u,
    RPN_OP_EMIT = 7u,
    RPN_KIND_CUSTOM = 0u,
    RPN_KIND_LOOKUP = 1u,
    RPN_KIND_PERM = 2u,
    RPN_STACK_MAX = 128u
};

struct rpn_op {
    uint8_t kind;
    uint16_t idx;
};

struct rpn_program {
    struct rpn_op *ops;
    size_t op_count;
    struct pallas_fp *consts;
    size_t const_count;
};

struct ironwood_proving_key {
    struct pallas_fp fixed_lagrange[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp fixed_coeffs[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp fixed_cosets[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp sigma_lagrange[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp sigma_coeffs[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp sigma_cosets[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp l0_coset[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp l_last_coset[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp l_active_coset[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp inv_t_coset[8];
    struct pallas_fp omega11;
    struct pallas_fp omega11_inv;
    struct pallas_fp omega11_m6;
    struct pallas_fp omega14;
    struct pallas_fp delta;
    struct rpn_program prog_custom;
    struct rpn_program prog_perm;
    struct rpn_program prog_lookup;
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

static void rpn_program_free(struct rpn_program *p)
{
    if (!p) return;
    free(p->ops);
    free(p->consts);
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
                                      unsigned kind, struct rpn_program *out)
{
    uint8_t op = bytes[(*pos)++];
    struct rpn_op inst = {0};
    if (op == 'C') {
        if (size - *pos < 32) return ZCL_ERR(-1, "Truncated RPN constant");
        struct zcl_result r = pallas_fp_read(&out->consts[out->const_count], bytes + *pos);
        if (!r.ok) return r;
        inst.kind = RPN_OP_CONST;
        inst.idx = (uint16_t)out->const_count++;
        *pos += 32;
    } else if (op == 'F' || op == 'A') {
        if (*pos >= size) return ZCL_ERR(-1, "Truncated RPN query");
        inst.kind = (op == 'F') ? RPN_OP_FIXED : RPN_OP_ADVICE;
        inst.idx = bytes[(*pos)++];
    } else if (op == 'I') {
        if (size - *pos < 2) return ZCL_ERR(-1, "Truncated RPN special");
        uint16_t raw = zcl_read_u16_le(bytes + *pos);
        *pos += 2;
        inst.kind = RPN_OP_SPECIAL;
        struct zcl_result r = map_special_slot(kind, raw, &inst.idx);
        if (!r.ok) return r;
    } else if (op == 'N') inst.kind = RPN_OP_NEG;
    else if (op == 'S') inst.kind = RPN_OP_ADD;
    else if (op == 'M') inst.kind = RPN_OP_MUL;
    else if (op == 'E') inst.kind = RPN_OP_EMIT;
    else return ZCL_ERR(-1, "Unknown RPN opcode");
    out->ops[out->op_count++] = inst;
    return ZCL_OK;
}

static struct zcl_result rpn_program_parse(const uint8_t *bytes, size_t size,
                                           unsigned kind, struct rpn_program *out)
{
    memset(out, 0, sizeof *out);
    out->ops = zcl_calloc(size, sizeof *out->ops, "rpn ops");
    out->consts = zcl_calloc(size / 32u + 1u, sizeof *out->consts, "rpn consts");
    if (!out->ops || !out->consts) {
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

static struct zcl_result rpn_eval_fold(const struct rpn_program *prog,
                                       const struct pallas_fp *fixed_row,
                                       const struct pallas_fp *advice_row,
                                       const struct pallas_fp *special_row,
                                       const struct pallas_fp *y,
                                       struct pallas_fp *acc)
{
    struct pallas_fp stack[RPN_STACK_MAX];
    size_t depth = 0;
    for (size_t i = 0; i < prog->op_count; ++i) {
        struct rpn_op op = prog->ops[i];
        switch (op.kind) {
        case RPN_OP_CONST: stack[depth++] = prog->consts[op.idx]; break;
        case RPN_OP_FIXED: stack[depth++] = fixed_row[op.idx]; break;
        case RPN_OP_ADVICE: stack[depth++] = advice_row[op.idx]; break;
        case RPN_OP_SPECIAL: stack[depth++] = special_row[op.idx]; break;
        case RPN_OP_NEG: pallas_fp_neg(&stack[depth - 1], &stack[depth - 1]); break;
        case RPN_OP_ADD:
            pallas_fp_add(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case RPN_OP_MUL:
            pallas_fp_mul(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case RPN_OP_EMIT: {
            struct pallas_fp t;
            pallas_fp_mul(&t, acc, y);
            pallas_fp_add(acc, &t, &stack[--depth]);
            break;
        }
        default: return ZCL_ERR(-1, "Invalid parsed RPN opcode");
        }
    }
    return depth == 0 ? ZCL_OK : ZCL_ERR(-1, "Non-empty RPN stack");
}

static struct zcl_result lagrange_to_coeff_and_coset(
    const struct pallas_fp lag[IRONWOOD_HALO2_DOMAIN_N],
    struct pallas_fp coeff[IRONWOOD_HALO2_DOMAIN_N],
    struct pallas_fp coset[IRONWOOD_HALO2_EXT_N])
{
    memcpy(coeff, lag, IRONWOOD_HALO2_DOMAIN_N * sizeof *coeff);
    struct zcl_result r = pallas_ntt_inverse(coeff, IRONWOOD_HALO2_DOMAIN_K);
    if (r.ok && coset)
        r = pallas_ntt_coset_eval(coeff, IRONWOOD_HALO2_DOMAIN_N, IRONWOOD_HALO2_EXT_K, coset);
    return r;
}

static struct zcl_result init_domain_cosets(struct ironwood_proving_key *pk)
{
    struct pallas_fp *tmp_lag = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *tmp_lag, "pk dom lag");
    struct pallas_fp *tmp_c = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *tmp_c, "pk dom c");
    if (!tmp_lag || !tmp_c) { free(tmp_c); free(tmp_lag); return ZCL_ERR(-1, "Out of memory"); }

    struct pallas_fp one = {{1, 0, 0, 0}}, g = {{5, 0, 0, 0}};
    tmp_lag[0] = one;
    struct zcl_result r = lagrange_to_coeff_and_coset(tmp_lag, tmp_c, pk->l0_coset);

    if (r.ok) {
        memset(tmp_lag, 0, IRONWOOD_HALO2_DOMAIN_N * sizeof *tmp_lag);
        tmp_lag[IRONWOOD_HALO2_USABLE_ROWS] = one;
        r = lagrange_to_coeff_and_coset(tmp_lag, tmp_c, pk->l_last_coset);
    }
    if (r.ok) {
        memset(tmp_lag, 0, IRONWOOD_HALO2_DOMAIN_N * sizeof *tmp_lag);
        for (size_t i = 0; i < IRONWOOD_HALO2_USABLE_ROWS; ++i) tmp_lag[i] = one;
        r = lagrange_to_coeff_and_coset(tmp_lag, tmp_c, pk->l_active_coset);
    }
    if (r.ok) {
        struct pallas_fp g_n, w3, cur;
        pallas_fp_pow_u64(&g_n, &g, IRONWOOD_HALO2_DOMAIN_N);
        pallas_fp_pow_u64(&w3, &pk->omega14, IRONWOOD_HALO2_DOMAIN_N);
        cur = g_n;
        for (size_t i = 0; r.ok && i < 8u; ++i) {
            struct pallas_fp denom;
            pallas_fp_sub(&denom, &cur, &one);
            r = pallas_fp_invert(&pk->inv_t_coset[i], &denom);
            pallas_fp_mul(&cur, &cur, &w3);
        }
    }
    free(tmp_c);
    free(tmp_lag);
    return r;
}

static struct zcl_result init_pk_columns_and_rpn(
    struct ironwood_proving_key *pk,
    const struct pallas_fp fixed_lagrange[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N],
    const struct pallas_fp sigma_lagrange[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N])
{
    struct zcl_result r = ZCL_OK;
    for (size_t i = 0; r.ok && i < IRONWOOD_HALO2_NUM_FIXED; ++i) {
        memcpy(pk->fixed_lagrange[i], fixed_lagrange[i], sizeof pk->fixed_lagrange[i]);
        r = lagrange_to_coeff_and_coset(pk->fixed_lagrange[i], pk->fixed_coeffs[i], pk->fixed_cosets[i]);
    }
    for (size_t i = 0; r.ok && i < IRONWOOD_HALO2_NUM_SIGMA; ++i) {
        memcpy(pk->sigma_lagrange[i], sigma_lagrange[i], sizeof pk->sigma_lagrange[i]);
        r = lagrange_to_coeff_and_coset(pk->sigma_lagrange[i], pk->sigma_coeffs[i], pk->sigma_cosets[i]);
    }
    if (r.ok) r = rpn_program_parse(ironwood_resident_custom, sizeof ironwood_resident_custom,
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
    struct ironwood_proving_key *pk = zcl_calloc(1, sizeof *pk, "ironwood proving key");
    if (!pk) return ZCL_ERR(-1, "Out of memory allocating proving key");

    struct zcl_result r = pallas_fp_omega(IRONWOOD_HALO2_DOMAIN_K, &pk->omega11);
    if (r.ok) r = pallas_fp_invert(&pk->omega11_inv, &pk->omega11);
    if (r.ok) pallas_fp_pow_u64(&pk->omega11_m6, &pk->omega11_inv, 6u);
    if (r.ok) r = pallas_fp_omega(IRONWOOD_HALO2_EXT_K, &pk->omega14);
    if (r.ok) r = pallas_fp_read(&pk->delta, k_delta_bytes);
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

/* Per-action working state during a single proof invocation. */
struct action_state {
    struct pallas_fp inst_lag[IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp inst_coeff[IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp inst_coset[IRONWOOD_HALO2_EXT_N];
    struct pallas_fp adv_lag[IRONWOOD_HALO2_NUM_ADVICE][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp adv_coeff[IRONWOOD_HALO2_NUM_ADVICE][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp adv_coset[IRONWOOD_HALO2_NUM_ADVICE][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp adv_blind[IRONWOOD_HALO2_NUM_ADVICE];
    struct pallas_fp lk_comp_in[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_comp_tb[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_in_lag[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_tb_lag[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_in_coeff[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_tb_coeff[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_perm_in_coset[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp lk_perm_tb_coset[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp lk_perm_in_blind[IRONWOOD_HALO2_NUM_LOOKUPS];
    struct pallas_fp lk_perm_tb_blind[IRONWOOD_HALO2_NUM_LOOKUPS];
    struct pallas_fp perm_prod_coeff[IRONWOOD_HALO2_NUM_PERM_SETS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp perm_prod_coset[IRONWOOD_HALO2_NUM_PERM_SETS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp perm_prod_blind[IRONWOOD_HALO2_NUM_PERM_SETS];
    struct pallas_fp lk_prod_coeff[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_DOMAIN_N];
    struct pallas_fp lk_prod_coset[IRONWOOD_HALO2_NUM_LOOKUPS][IRONWOOD_HALO2_EXT_N];
    struct pallas_fp lk_prod_blind[IRONWOOD_HALO2_NUM_LOOKUPS];
};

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

static void eval_sinsemilla_lookup_row(const struct pallas_fp *f_sel, const struct pallas_fp *f_tag,
                                       const struct pallas_fp *a0, const struct pallas_fp *a1,
                                       const struct pallas_fp *a2, const struct pallas_fp *a3,
                                       const struct pallas_fp *a4, const struct pallas_fp *z_next,
                                       const struct pallas_fp *theta,
                                       const struct pallas_fp *inv2,
                                       const struct pallas_fp *def_x, const struct pallas_fp *def_y,
                                       struct pallas_fp *out)
{
    struct pallas_fp one = {{1, 0, 0, 0}}, c1024 = {{1024, 0, 0, 0}};
    struct pallas_fp one_minus_s, t, k_val, term0, term1, term2, y_inner;
    pallas_fp_sub(&one_minus_s, &one, f_sel);

    /* term0 = s * (a2 - 1024 * z_next * (f_tag - f_tag*(f_tag - 1))) */
    pallas_fp_sub(&t, f_tag, &one);
    pallas_fp_mul(&t, f_tag, &t);
    pallas_fp_sub(&k_val, f_tag, &t);
    pallas_fp_mul(&t, z_next, &k_val);
    pallas_fp_mul(&t, &t, &c1024);
    pallas_fp_sub(&t, a2, &t);
    pallas_fp_mul(&term0, f_sel, &t);

    /* term1 = s * a1 + (1 - s) * def_x */
    pallas_fp_mul(&term1, f_sel, a1);
    pallas_fp_mul(&t, &one_minus_s, def_x);
    pallas_fp_add(&term1, &term1, &t);

    /* y_inner = (1/2)*(a3 + a4)*(2*a0 + a1 - a3^2) - a3*(a0 - a1) */
    struct pallas_fp a34, a3sq, rhs, lhs;
    pallas_fp_add(&a34, a3, a4);
    pallas_fp_mul(&a3sq, a3, a3);
    pallas_fp_add(&rhs, a0, a0);
    pallas_fp_add(&rhs, &rhs, a1);
    pallas_fp_sub(&rhs, &rhs, &a3sq);
    pallas_fp_mul(&lhs, &a34, &rhs);
    pallas_fp_mul(&lhs, &lhs, inv2);
    pallas_fp_sub(&t, a0, a1);
    pallas_fp_mul(&t, a3, &t);
    pallas_fp_sub(&y_inner, &lhs, &t);

    /* term2 = s * y_inner + (1 - s) * def_y */
    pallas_fp_mul(&term2, f_sel, &y_inner);
    pallas_fp_mul(&t, &one_minus_s, def_y);
    pallas_fp_add(&term2, &term2, &t);

    pallas_fp_mul(&t, &term0, theta);
    pallas_fp_add(&t, &t, &term1);
    pallas_fp_mul(&t, &t, theta);
    pallas_fp_add(out, &t, &term2);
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

    for (size_t row = 0; row < IRONWOOD_HALO2_DOMAIN_N; ++row) {
        size_t next = (row + 1u) & (IRONWOOD_HALO2_DOMAIN_N - 1u);
        /* Lookup 0: 10-bit range check */
        struct pallas_fp t, one_m_f15, part1, part2;
        pallas_fp_mul(&t, &st->adv_lag[9][next], &c1024);
        pallas_fp_sub(&t, &st->adv_lag[9][row], &t);
        pallas_fp_mul(&part1, &pk->fixed_lagrange[15][row], &t);
        pallas_fp_sub(&one_m_f15, &one, &pk->fixed_lagrange[15][row]);
        pallas_fp_mul(&part2, &one_m_f15, &st->adv_lag[9][row]);
        pallas_fp_add(&t, &part1, &part2);
        pallas_fp_mul(&st->lk_comp_in[0][row], &pk->fixed_lagrange[14][row], &t);
        st->lk_comp_tb[0][row] = pk->fixed_lagrange[1][row];

        /* Shared table for Lookups 1 & 2: (F[1]*theta + F[11])*theta + F[12] */
        pallas_fp_mul(&t, &pk->fixed_lagrange[1][row], theta);
        pallas_fp_add(&t, &t, &pk->fixed_lagrange[11][row]);
        pallas_fp_mul(&t, &t, theta);
        pallas_fp_add(&st->lk_comp_tb[1][row], &t, &pk->fixed_lagrange[12][row]);
        st->lk_comp_tb[2][row] = st->lk_comp_tb[1][row];

        /* Lookup 1 & Lookup 2 */
        eval_sinsemilla_lookup_row(&pk->fixed_lagrange[16][row], &pk->fixed_lagrange[10][row],
                                   &st->adv_lag[0][row], &st->adv_lag[1][row],
                                   &st->adv_lag[2][row], &st->adv_lag[3][row],
                                   &st->adv_lag[4][row], &st->adv_lag[2][next],
                                   theta, &inv2, &def_x, &def_y, &st->lk_comp_in[1][row]);
        eval_sinsemilla_lookup_row(&pk->fixed_lagrange[17][row], &pk->fixed_lagrange[13][row],
                                   &st->adv_lag[5][row], &st->adv_lag[6][row],
                                   &st->adv_lag[7][row], &st->adv_lag[8][row],
                                   &st->adv_lag[9][row], &st->adv_lag[7][next],
                                   theta, &inv2, &def_x, &def_y, &st->lk_comp_in[2][row]);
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

static struct zcl_result build_perm_chunk_mod(const struct ironwood_proving_key *pk,
                                              const struct action_state *st,
                                              size_t start, size_t len,
                                              const struct pallas_fp *beta,
                                              const struct pallas_fp *gamma,
                                              struct pallas_fp *delta_pow,
                                              struct pallas_fp *mod)
{
    struct pallas_fp one = {{1, 0, 0, 0}};
    for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) mod[i] = one;
    for (size_t k = 0; k < len; ++k) {
        size_t col = start + k;
        const struct pallas_fp *vals = perm_col_lag(pk, st, col);
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp term;
            pallas_fp_mul(&term, beta, &pk->sigma_lagrange[col][i]);
            pallas_fp_add(&term, &term, gamma);
            pallas_fp_add(&term, &term, &vals[i]);
            pallas_fp_mul(&mod[i], &mod[i], &term);
        }
    }
    struct zcl_result r = pallas_fp_batch_invert(mod, IRONWOOD_HALO2_DOMAIN_N);
    for (size_t k = 0; r.ok && k < len; ++k) {
        const struct pallas_fp *vals = perm_col_lag(pk, st, start + k);
        struct pallas_fp dw = *delta_pow;
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp term;
            pallas_fp_mul(&term, &dw, beta);
            pallas_fp_add(&term, &term, gamma);
            pallas_fp_add(&term, &term, &vals[i]);
            pallas_fp_mul(&mod[i], &mod[i], &term);
            pallas_fp_mul(&dw, &dw, &pk->omega11);
        }
        pallas_fp_mul(delta_pow, delta_pow, &pk->delta);
    }
    return r;
}

static struct zcl_result commit_perm_products(const struct ironwood_proving_key *pk,
                                              struct action_state *st,
                                              const struct pallas_fp *beta,
                                              const struct pallas_fp *gamma,
                                              struct ironwood_halo2_rng *rng,
                                              struct ironwood_halo2_transcript *t,
                                              struct ironwood_proof_writer *w)
{
    static const size_t chunk_start[3] = {0u, 7u, 14u};
    static const size_t chunk_len[3] = {7u, 7u, 1u};
    struct pallas_fp *mod = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *mod, "perm mod");
    struct pallas_fp *z_lag = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *z_lag, "perm z");
    if (!mod || !z_lag) { free(z_lag); free(mod); return ZCL_ERR(-1, "Out of memory"); }

    struct pallas_fp delta_pow = {{1, 0, 0, 0}}, last_z = {{1, 0, 0, 0}};
    struct zcl_result r = ZCL_OK;
    for (size_t c = 0; r.ok && c < IRONWOOD_HALO2_NUM_PERM_SETS; ++c) {
        r = build_perm_chunk_mod(pk, st, chunk_start[c], chunk_len[c], beta, gamma, &delta_pow, mod);
        z_lag[0] = last_z;
        for (size_t i = 1; i <= IRONWOOD_HALO2_USABLE_ROWS; ++i)
            pallas_fp_mul(&z_lag[i], &z_lag[i - 1], &mod[i - 1]);
        last_z = z_lag[IRONWOOD_HALO2_USABLE_ROWS];
        for (size_t i = IRONWOOD_HALO2_USABLE_ROWS + 1u; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
            r = ironwood_halo2_rng_fp(rng, &z_lag[i]);
        uint8_t wire[32], aff[64];
        if (r.ok) r = lagrange_to_coeff_and_coset(z_lag, st->perm_prod_coeff[c], st->perm_prod_coset[c]);
        if (r.ok) r = ironwood_halo2_commit_nonidentity(st->perm_prod_coeff[c], rng,
                                                        &st->perm_prod_blind[c], wire, aff);
        if (r.ok) r = ironwood_halo2_write_point(t, w, wire, aff);
    }
    free(z_lag); free(mod);
    return r;
}

static struct zcl_result commit_lookup_products(struct action_state *st,
                                                const struct pallas_fp *beta,
                                                const struct pallas_fp *gamma,
                                                struct ironwood_halo2_rng *rng,
                                                struct ironwood_halo2_transcript *t,
                                                struct ironwood_proof_writer *w)
{
    struct pallas_fp *frac = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *frac, "lk frac");
    struct pallas_fp *z_lag = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *z_lag, "lk z");
    if (!frac || !z_lag) { free(z_lag); free(frac); return ZCL_ERR(-1, "Out of memory"); }

    struct pallas_fp one = {{1, 0, 0, 0}};
    struct zcl_result r = ZCL_OK;
    for (size_t l = 0; r.ok && l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l) {
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp a, b;
            pallas_fp_add(&a, beta, &st->lk_perm_in_lag[l][i]);
            pallas_fp_add(&b, gamma, &st->lk_perm_tb_lag[l][i]);
            pallas_fp_mul(&frac[i], &a, &b);
        }
        r = pallas_fp_batch_invert(frac, IRONWOOD_HALO2_DOMAIN_N);
        for (size_t i = 0; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp a, b;
            pallas_fp_add(&a, beta, &st->lk_comp_in[l][i]);
            pallas_fp_add(&b, gamma, &st->lk_comp_tb[l][i]);
            pallas_fp_mul(&frac[i], &frac[i], &a);
            pallas_fp_mul(&frac[i], &frac[i], &b);
        }
        z_lag[0] = one;
        for (size_t i = 1; i <= IRONWOOD_HALO2_USABLE_ROWS; ++i)
            pallas_fp_mul(&z_lag[i], &z_lag[i - 1], &frac[i - 1]);
        for (size_t i = IRONWOOD_HALO2_USABLE_ROWS + 1u; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
            r = ironwood_halo2_rng_fp(rng, &z_lag[i]);
        uint8_t wire[32], aff[64];
        if (r.ok) r = lagrange_to_coeff_and_coset(z_lag, st->lk_prod_coeff[l], st->lk_prod_coset[l]);
        if (r.ok) r = ironwood_halo2_commit_nonidentity(st->lk_prod_coeff[l], rng,
                                                        &st->lk_prod_blind[l], wire, aff);
        if (r.ok) r = ironwood_halo2_write_point(t, w, wire, aff);
    }
    free(z_lag); free(frac);
    return r;
}

static struct zcl_result eval_quotient_coset(const struct ironwood_proving_key *pk,
                                             const struct action_state *states, size_t n_actions,
                                             const struct pallas_fp *theta,
                                             const struct pallas_fp *beta,
                                             const struct pallas_fp *gamma,
                                             const struct pallas_fp *y,
                                             struct pallas_fp h_coset[IRONWOOD_HALO2_EXT_N])
{
    const size_t mask = IRONWOOD_HALO2_EXT_N - 1u;
    struct pallas_fp x_cur = {{5, 0, 0, 0}};
    for (size_t row = 0; row < IRONWOOD_HALO2_EXT_N; ++row) {
        size_t row_p1 = (row + 8u) & mask;
        size_t row_m1 = (row - 8u) & mask;
        size_t row_m6 = (row - 48u) & mask;
        struct pallas_fp fixed_row[IRONWOOD_HALO2_NUM_FIXED];
        for (size_t f = 0; f < IRONWOOD_HALO2_NUM_FIXED; ++f) fixed_row[f] = pk->fixed_cosets[f][row];

        struct pallas_fp special[47];
        memset(special, 0, sizeof special);
        special[0] = pk->l0_coset[row];
        special[1] = pk->l_last_coset[row];
        special[2] = pk->l_active_coset[row];
        special[3] = *theta;
        special[4] = *beta;
        special[5] = *gamma;
        special[6] = x_cur;
        special[7] = pk->delta;
        for (size_t s = 0; s < IRONWOOD_HALO2_NUM_SIGMA; ++s)
            special[24u + s] = pk->sigma_cosets[s][row];

        struct pallas_fp acc = {{0, 0, 0, 0}};
        for (size_t a = 0; a < n_actions; ++a) {
            const struct action_state *st = &states[a];
            struct pallas_fp adv_row[25];
            for (size_t s = 0; s < 25u; ++s) {
                size_t idx = (k_advice_slots[s].rot == 0) ? row
                           : (k_advice_slots[s].rot > 0 ? row_p1 : row_m1);
                adv_row[s] = st->adv_coset[k_advice_slots[s].col][idx];
            }
            struct zcl_result r = rpn_eval_fold(&pk->prog_custom, fixed_row, adv_row, NULL, y, &acc);
            if (!r.ok) return r;

            special[8] = st->inst_coset[row];
            special[39] = st->perm_prod_coset[0][row];
            special[40] = st->perm_prod_coset[0][row_p1];
            special[41] = st->perm_prod_coset[0][row_m6];
            special[42] = st->perm_prod_coset[1][row];
            special[43] = st->perm_prod_coset[1][row_p1];
            special[44] = st->perm_prod_coset[1][row_m6];
            special[45] = st->perm_prod_coset[2][row];
            special[46] = st->perm_prod_coset[2][row_p1];
            r = rpn_eval_fold(&pk->prog_perm, fixed_row, adv_row, special, y, &acc);
            if (!r.ok) return r;

            for (size_t l = 0; l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l) {
                special[9u + 5u * l + 0u] = st->lk_prod_coset[l][row];
                special[9u + 5u * l + 1u] = st->lk_prod_coset[l][row_p1];
                special[9u + 5u * l + 2u] = st->lk_perm_in_coset[l][row];
                special[9u + 5u * l + 3u] = st->lk_perm_in_coset[l][row_m1];
                special[9u + 5u * l + 4u] = st->lk_perm_tb_coset[l][row];
            }
            r = rpn_eval_fold(&pk->prog_lookup, fixed_row, adv_row, special, y, &acc);
            if (!r.ok) return r;
        }
        pallas_fp_mul(&h_coset[row], &acc, &pk->inv_t_coset[row & 7u]);
        pallas_fp_mul(&x_cur, &x_cur, &pk->omega14);
    }
    return ZCL_OK;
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
    memset(q_polys, 0, IRONWOOD_MULTIOPEN_SETS * IRONWOOD_HALO2_DOMAIN_N * sizeof(struct pallas_fp));
    memset(q_blinds, 0, IRONWOOD_MULTIOPEN_SETS * sizeof(struct pallas_fp));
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
            struct pallas_fp tmp;
            pallas_fp_mul(&tmp, &q_polys[q.set][k], x1);
            pallas_fp_add(&q_polys[q.set][k], &tmp, &poly[k]);
        }
        struct pallas_fp bt;
        pallas_fp_mul(&bt, &q_blinds[q.set], x1);
        pallas_fp_add(&q_blinds[q.set], &bt, &blind);
    }
    return ZCL_OK;
}

static struct zcl_result prove_phase_advice(const struct ironwood_action_witness *actions,
                                            struct action_state *states, size_t n_actions,
                                            struct ironwood_halo2_rng *rng,
                                            struct ironwood_halo2_transcript *t,
                                            struct ironwood_proof_writer *w)
{
    const struct ironwood_verification_setup *setup = ironwood_postnu63_verification_setup();
    struct pallas_fp one = {{1, 0, 0, 0}};
    struct zcl_result r = ironwood_halo2_transcript_init(t);
    if (r.ok) r = ironwood_halo2_transcript_scalar(t, setup->vk_scalar, 32);

    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        memcpy(states[a].inst_lag, actions[a].instances, 10u * sizeof(struct pallas_fp));
        r = lagrange_to_coeff_and_coset(states[a].inst_lag, states[a].inst_coeff, states[a].inst_coset);
        uint8_t wire[32], aff[64];
        if (r.ok) r = ironwood_halo2_commit_coeff(states[a].inst_coeff, &one, wire, aff);
        if (r.ok) r = ironwood_halo2_transcript_point(t, aff, sizeof aff);
    }
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        for (size_t j = 0; r.ok && j < IRONWOOD_HALO2_NUM_ADVICE; ++j) {
            memcpy(states[a].adv_lag[j], actions[a].advice[j],
                   IRONWOOD_HALO2_USABLE_ROWS * sizeof(struct pallas_fp));
            for (size_t row = IRONWOOD_HALO2_USABLE_ROWS; r.ok && row < IRONWOOD_HALO2_DOMAIN_N; ++row)
                r = ironwood_halo2_rng_fp(rng, &states[a].adv_lag[j][row]);
            uint8_t wire[32], aff[64];
            if (r.ok) r = lagrange_to_coeff_and_coset(states[a].adv_lag[j],
                                                      states[a].adv_coeff[j],
                                                      states[a].adv_coset[j]);
            if (r.ok) r = ironwood_halo2_commit_nonidentity(states[a].adv_coeff[j], rng,
                                                            &states[a].adv_blind[j], wire, aff);
            if (r.ok) r = ironwood_halo2_write_point(t, w, wire, aff);
        }
    }
    return r;
}

static struct zcl_result commit_one_lookup_permuted(struct action_state *st, size_t l,
                                                    struct ironwood_halo2_rng *rng,
                                                    struct ironwood_halo2_transcript *t,
                                                    struct ironwood_proof_writer *w)
{
    uint8_t wire[32], aff[64];
    struct zcl_result r = permute_lookup_pair(st->lk_comp_in[l], st->lk_comp_tb[l], rng,
                                              st->lk_perm_in_lag[l], st->lk_perm_tb_lag[l]);
    if (r.ok) r = lagrange_to_coeff_and_coset(st->lk_perm_in_lag[l], st->lk_perm_in_coeff[l],
                                              st->lk_perm_in_coset[l]);
    if (r.ok) r = ironwood_halo2_commit_nonidentity(st->lk_perm_in_coeff[l], rng,
                                                    &st->lk_perm_in_blind[l], wire, aff);
    if (r.ok) r = ironwood_halo2_write_point(t, w, wire, aff);
    if (r.ok) r = lagrange_to_coeff_and_coset(st->lk_perm_tb_lag[l], st->lk_perm_tb_coeff[l],
                                              st->lk_perm_tb_coset[l]);
    if (r.ok) r = ironwood_halo2_commit_nonidentity(st->lk_perm_tb_coeff[l], rng,
                                                    &st->lk_perm_tb_blind[l], wire, aff);
    return r.ok ? ironwood_halo2_write_point(t, w, wire, aff) : r;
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
    for (size_t a = 0; r.ok && a < n_actions; ++a) {
        r = compute_lookup_compressed(pk, &states[a], theta);
        for (size_t l = 0; r.ok && l < IRONWOOD_HALO2_NUM_LOOKUPS; ++l)
            r = commit_one_lookup_permuted(&states[a], l, rng, t, w);
    }
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, beta);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, gamma);
    for (size_t a = 0; r.ok && a < n_actions; ++a)
        r = commit_perm_products(pk, &states[a], beta, gamma, rng, t, w);
    for (size_t a = 0; r.ok && a < n_actions; ++a)
        r = commit_lookup_products(&states[a], beta, gamma, rng, t, w);
    for (size_t i = 0; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
        r = ironwood_halo2_rng_fp(rng, &random_poly[i]);
    if (r.ok) {
        uint8_t wire[32], aff[64];
        r = ironwood_halo2_commit_nonidentity(random_poly, rng, random_blind, wire, aff);
        if (r.ok) r = ironwood_halo2_write_point(t, w, wire, aff);
    }
    return r;
}

static void fold_quotient_chunks(const struct pallas_fp *h_buf,
                                 const struct pallas_fp h_blinds[IRONWOOD_HALO2_QUOTIENT_CHUNKS],
                                 const struct pallas_fp *x,
                                 struct pallas_fp h_poly[IRONWOOD_HALO2_DOMAIN_N],
                                 struct pallas_fp *h_blind)
{
    struct pallas_fp xn;
    pallas_fp_pow_u64(&xn, x, IRONWOOD_HALO2_DOMAIN_N);
    memset(h_poly, 0, IRONWOOD_HALO2_DOMAIN_N * sizeof *h_poly);
    memset(h_blind, 0, sizeof *h_blind);
    for (size_t c = IRONWOOD_HALO2_QUOTIENT_CHUNKS; c > 0; --c) {
        const struct pallas_fp *chunk = h_buf + (c - 1u) * IRONWOOD_HALO2_DOMAIN_N;
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
            struct pallas_fp tmp;
            pallas_fp_mul(&tmp, &h_poly[i], &xn);
            pallas_fp_add(&h_poly[i], &tmp, &chunk[i]);
        }
        struct pallas_fp bt;
        pallas_fp_mul(&bt, h_blind, &xn);
        pallas_fp_add(h_blind, &bt, &h_blinds[c - 1u]);
    }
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
    if (r.ok) r = eval_quotient_coset(pk, states, n_actions, theta, beta, gamma, &y, h_buf);
    if (r.ok) r = pallas_ntt_coset_to_coeffs(h_buf, IRONWOOD_HALO2_EXT_K);
    for (size_t c = 0; r.ok && c < IRONWOOD_HALO2_QUOTIENT_CHUNKS; ++c) {
        uint8_t wire[32], aff[64];
        r = ironwood_halo2_commit_nonidentity(h_buf + c * IRONWOOD_HALO2_DOMAIN_N,
                                              rng, &h_blinds[c], wire, aff);
        if (r.ok) r = ironwood_halo2_write_point(t, w, wire, aff);
    }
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

