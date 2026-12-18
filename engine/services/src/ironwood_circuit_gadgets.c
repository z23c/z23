/* purpose: Pure C23 PostNu6_3 Halo2 circuit witness gadgets (range, curve, Sinsemilla, Poseidon). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_circuit_gadgets.h"
#include "ironwood_circuit_regions.h"
#include <string.h>

static const uint8_t k_tp_bytes[32] = {
    0x01u, 0x00u, 0x00u, 0x00u, 0xedu, 0x30u, 0x2du, 0x99u,
    0x1bu, 0xf9u, 0x4cu, 0x09u, 0xfcu, 0x98u, 0x46u, 0x22u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
};

static const uint8_t k_tq_bytes[32] = {
    0x01u, 0x00u, 0x00u, 0x00u, 0x21u, 0xebu, 0x46u, 0x8cu,
    0xddu, 0xa8u, 0x94u, 0x09u, 0xfcu, 0x98u, 0x46u, 0x22u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
};

struct pallas_fp iw_fp_u64(uint64_t v) {
    struct pallas_fp out = {.limb = {v, 0u, 0u, 0u}};
    return out;
}

struct pallas_fp iw_fp_pow2(unsigned n) {
    struct pallas_fp r = iw_fp_u64(1u);
    struct pallas_fp two = iw_fp_u64(2u);
    for (unsigned i = 0u; i < n; i++) pallas_fp_mul(&r, &r, &two);
    return r;
}

struct pallas_fp iw_fp_tp(void) {
    struct pallas_fp tp = {0};
    (void)pallas_fp_read(&tp, k_tp_bytes);
    return tp;
}

struct pallas_fp iw_fp_inv0(const struct pallas_fp *a) {
    struct pallas_fp out;
    if (iw_fp_is_zero(a)) {
        iw_fp_zero(&out);
        return out;
    }
    (void)pallas_fp_invert(&out, a);
    return out;
}

void iw_fp_to_bits(const struct pallas_fp *v, uint8_t bits[256]) {
    uint8_t b[32];
    pallas_fp_write(b, v);
    for (size_t i = 0u; i < 256u; i++) bits[i] = (uint8_t)((b[i >> 3u] >> (i & 7u)) & 1u);
}

void iw_fq_to_bits(const struct pallas_fq *v, uint8_t bits[256]) {
    uint8_t b[32];
    pallas_fq_write(b, v);
    for (size_t i = 0u; i < 256u; i++) bits[i] = (uint8_t)((b[i >> 3u] >> (i & 7u)) & 1u);
}

struct pallas_fp iw_fp_bitrange(const struct pallas_fp *v, size_t lo, size_t hi) {
    uint8_t bits[256];
    uint8_t out_b[32] = {0};
    iw_fp_to_bits(v, bits);
    for (size_t i = lo; i < hi; i++) {
        size_t pos = i - lo;
        if (bits[i]) out_b[pos >> 3u] |= (uint8_t)(1u << (pos & 7u));
    }
    struct pallas_fp out = {0};
    (void)pallas_fp_read(&out, out_b);
    return out;
}

uint16_t iw_next_reg(struct iw_grid *g) {
    uint16_t idx = g->reg;
    g->reg = (uint16_t)(idx + 1u);
    return (idx < IW_CIRCUIT_REGIONS) ? k_iw_region_start[idx] : 0u;
}

void iw_assign_free(struct iw_grid *g, size_t col, struct pallas_fp val) {
    size_t r = iw_next_reg(g);
    g->adv[col][r] = val;
}

void iw_witness_pt(struct iw_grid *g, struct pallas_affine pt) {
    size_t r = iw_next_reg(g);
    if (pt.infinity) {
        iw_fp_zero(&g->adv[0][r]);
        iw_fp_zero(&g->adv[1][r]);
    } else {
        g->adv[0][r] = pt.x;
        g->adv[1][r] = pt.y;
    }
}

void iw_constrain_eq(struct iw_grid *g) {
    (void)iw_next_reg(g);
}

void iw_add_cell(struct iw_grid *g, struct pallas_fp a, struct pallas_fp b,
                 struct pallas_fp *out) {
    size_t r = iw_next_reg(g);
    struct pallas_fp c;
    pallas_fp_add(&c, &a, &b);
    g->adv[7][r] = a;
    g->adv[8][r] = b;
    g->adv[6][r] = c;
    *out = c;
}

void iw_cond_swap(struct iw_grid *g, size_t chip, struct pallas_fp a, struct pallas_fp b,
                  bool swap, struct pallas_fp *out_a, struct pallas_fp *out_b) {
    size_t base = (chip == 0u) ? 0u : 5u;
    size_t r = iw_next_reg(g);
    struct pallas_fp a_sw = swap ? b : a;
    struct pallas_fp b_sw = swap ? a : b;
    g->adv[base + 0u][r] = a;
    g->adv[base + 1u][r] = b;
    g->adv[base + 2u][r] = a_sw;
    g->adv[base + 3u][r] = b_sw;
    g->adv[base + 4u][r] = iw_fp_u64(swap ? 1u : 0u);
    *out_a = a_sw;
    *out_b = b_sw;
}

void iw_range_check(struct iw_grid *g, struct pallas_fp val, size_t num_words,
                    struct pallas_fp *zs_out) {
    size_t r = iw_next_reg(g);
    uint8_t bits[256];
    iw_fp_to_bits(&val, bits);
    struct pallas_fp two10 = iw_fp_u64(1024u);
    struct pallas_fp inv2_10 = iw_fp_inv0(&two10);
    struct pallas_fp z = val;
    g->adv[9][r] = z;
    if (zs_out) zs_out[0] = z;
    for (size_t i = 0u; i < num_words; i++) {
        uint64_t w = 0u;
        for (size_t b = 0u; b < 10u; b++) w |= ((uint64_t)bits[i * 10u + b] << b);
        struct pallas_fp wf = iw_fp_u64(w), diff;
        pallas_fp_sub(&diff, &z, &wf);
        pallas_fp_mul(&z, &diff, &inv2_10);
        g->adv[9][r + i + 1u] = z;
        if (zs_out) zs_out[i + 1u] = z;
    }
}

void iw_short_check(struct iw_grid *g, struct pallas_fp val, size_t num_bits) {
    size_t r = iw_next_reg(g);
    struct pallas_fp shift = iw_fp_u64(1ULL << (10u - num_bits));
    struct pallas_fp pow_s = iw_fp_u64(1ULL << num_bits);
    struct pallas_fp shifted;
    pallas_fp_mul(&shifted, &val, &shift);
    g->adv[9][r + 0u] = val;
    g->adv[9][r + 1u] = shifted;
    g->adv[9][r + 2u] = iw_fp_inv0(&pow_s);
}

static void iw_add_incomplete_at(struct iw_grid *g, size_t r, struct pallas_affine p,
                                 struct pallas_affine q, struct pallas_affine *out) {
    g->adv[0][r] = p.x;
    g->adv[1][r] = p.y;
    g->adv[2][r] = q.x;
    g->adv[3][r] = q.y;
    struct pallas_fp dy, dx, dx_inv, lam, lam2, xr, yr, t;
    pallas_fp_sub(&dy, &q.y, &p.y);
    pallas_fp_sub(&dx, &q.x, &p.x);
    dx_inv = iw_fp_inv0(&dx);
    pallas_fp_mul(&lam, &dy, &dx_inv);
    iw_fp_sq(&lam2, &lam);
    pallas_fp_sub(&xr, &lam2, &p.x);
    pallas_fp_sub(&xr, &xr, &q.x);
    pallas_fp_sub(&t, &p.x, &xr);
    pallas_fp_mul(&yr, &lam, &t);
    pallas_fp_sub(&yr, &yr, &p.y);
    g->adv[2][r + 1u] = xr;
    g->adv[3][r + 1u] = yr;
    out->x = xr;
    out->y = yr;
    out->infinity = false;
}

static struct pallas_fp iw_add_complete_lambda(struct pallas_fp xp, struct pallas_fp yp,
                                               struct pallas_fp xq, struct pallas_fp yq,
                                               struct pallas_fp alpha) {
    struct pallas_fp lam;
    if (!iw_fp_eq(&xq, &xp)) {
        struct pallas_fp dy;
        pallas_fp_sub(&dy, &yq, &yp);
        pallas_fp_mul(&lam, &dy, &alpha);
        return lam;
    }
    if (!iw_fp_is_zero(&yp)) {
        struct pallas_fp three = iw_fp_u64(3u), two = iw_fp_u64(2u);
        struct pallas_fp num, den, den_inv;
        iw_fp_sq(&num, &xp);
        pallas_fp_mul(&num, &num, &three);
        pallas_fp_mul(&den, &yp, &two);
        den_inv = iw_fp_inv0(&den);
        pallas_fp_mul(&lam, &num, &den_inv);
        return lam;
    }
    iw_fp_zero(&lam);
    return lam;
}

void iw_add_complete_at(struct iw_grid *g, size_t r, struct pallas_affine p,
                        struct pallas_affine q, struct pallas_affine *out) {
    struct pallas_fp xp = p.infinity ? iw_fp_u64(0u) : p.x;
    struct pallas_fp yp = p.infinity ? iw_fp_u64(0u) : p.y;
    struct pallas_fp xq = q.infinity ? iw_fp_u64(0u) : q.x;
    struct pallas_fp yq = q.infinity ? iw_fp_u64(0u) : q.y;
    struct pallas_fp dx, ys, alpha, beta, gamma, delta, lam, neg_yp;
    pallas_fp_sub(&dx, &xq, &xp);
    alpha = iw_fp_inv0(&dx);
    beta = iw_fp_inv0(&xp);
    gamma = iw_fp_inv0(&xq);
    pallas_fp_add(&ys, &yq, &yp);
    delta = iw_fp_eq(&xq, &xp) ? iw_fp_inv0(&ys) : iw_fp_u64(0u);
    lam = iw_add_complete_lambda(xp, yp, xq, yq, alpha);
    g->adv[0][r] = xp;
    g->adv[1][r] = yp;
    g->adv[2][r] = xq;
    g->adv[3][r] = yq;
    g->adv[4][r] = lam;
    g->adv[5][r] = alpha;
    g->adv[6][r] = beta;
    g->adv[7][r] = gamma;
    g->adv[8][r] = delta;

    struct pallas_fp xr, yr;
    iw_fp_neg(&neg_yp, &yp);
    if (iw_fp_is_zero(&xp)) {
        xr = xq;
        yr = yq;
    } else if (iw_fp_is_zero(&xq)) {
        xr = xp;
        yr = yp;
    } else if (iw_fp_eq(&xq, &xp) && iw_fp_eq(&yq, &neg_yp)) {
        iw_fp_zero(&xr);
        iw_fp_zero(&yr);
    } else {
        struct pallas_fp l2, t;
        iw_fp_sq(&l2, &lam);
        pallas_fp_sub(&xr, &l2, &xp);
        pallas_fp_sub(&xr, &xr, &xq);
        pallas_fp_sub(&t, &xp, &xr);
        pallas_fp_mul(&yr, &lam, &t);
        pallas_fp_sub(&yr, &yr, &yp);
    }
    g->adv[2][r + 1u] = xr;
    g->adv[3][r + 1u] = yr;
    out->x = xr;
    out->y = yr;
    out->infinity = iw_fp_is_zero(&xr) && iw_fp_is_zero(&yr);
}

void iw_add_complete(struct iw_grid *g, struct pallas_affine p, struct pallas_affine q,
                     struct pallas_affine *out) {
    size_t r = iw_next_reg(g);
    iw_add_complete_at(g, r, p, q, out);
}

static void iw_mul_fixed_loop(struct iw_grid *g, size_t r,
                              const struct ironwood_fixed_base_table *tbl,
                              const uint8_t *wins, struct pallas_affine *acc_out,
                              struct pallas_affine *msb_out) {
    size_t nw = tbl->num_windows;
    struct pallas_affine m0 = tbl->pts[0][wins[0]];
    g->adv[0][r] = m0.x;
    g->adv[1][r] = m0.y;
    g->adv[5][r] = tbl->u[0][wins[0]];
    struct pallas_affine acc = m0;
    for (size_t w = 1u; w + 1u < nw; w++) {
        struct pallas_affine mw = tbl->pts[w][wins[w]];
        g->adv[0][r + w] = mw.x;
        g->adv[1][r + w] = mw.y;
        g->adv[5][r + w] = tbl->u[w][wins[w]];
        iw_add_incomplete_at(g, r + w, mw, acc, &acc);
    }
    struct pallas_affine ml = tbl->pts[nw - 1u][wins[nw - 1u]];
    g->adv[0][r + nw - 1u] = ml.x;
    g->adv[1][r + nw - 1u] = ml.y;
    g->adv[5][r + nw - 1u] = tbl->u[nw - 1u][wins[nw - 1u]];
    *acc_out = acc;
    *msb_out = ml;
}

static void iw_decompose_base3(struct iw_grid *g, size_t r, struct pallas_fp val,
                               size_t nw, uint8_t *wins, struct pallas_fp *zs) {
    uint8_t bits[256];
    iw_fp_to_bits(&val, bits);
    struct pallas_fp eight = iw_fp_u64(8u);
    struct pallas_fp inv8 = iw_fp_inv0(&eight);
    struct pallas_fp z = val;
    g->adv[4][r] = z;
    if (zs) zs[0] = z;
    for (size_t w = 0u; w < nw; w++) {
        uint8_t k = (uint8_t)(bits[w * 3u] | (bits[w * 3u + 1u] << 1u) | (bits[w * 3u + 2u] << 2u));
        wins[w] = k;
        struct pallas_fp kf = iw_fp_u64(k), diff;
        pallas_fp_sub(&diff, &z, &kf);
        pallas_fp_mul(&z, &diff, &inv8);
        g->adv[4][r + w + 1u] = z;
        if (zs) zs[w + 1u] = z;
    }
}

struct zcl_result iw_mul_fixed_full(struct iw_grid *g, enum ironwood_fixed_base_id id,
                                    const struct pallas_fq *scalar, struct pallas_affine *out) {
    const struct ironwood_fixed_base_table *tbl = NULL;
    struct zcl_result res = ironwood_fixed_base_get(id, &tbl);
    if (!res.ok) return res;
    uint8_t bits[256], wins[IW_FIXED_WINDOWS_FULL];
    iw_fq_to_bits(scalar, bits);
    size_t r = iw_next_reg(g);
    for (size_t w = 0u; w < IW_FIXED_WINDOWS_FULL; w++) {
        wins[w] = (uint8_t)(bits[w * 3u] | (bits[w * 3u + 1u] << 1u) | (bits[w * 3u + 2u] << 2u));
        g->adv[4][r + w] = iw_fp_u64(wins[w]);
    }
    struct pallas_affine acc, msb;
    iw_mul_fixed_loop(g, r, tbl, wins, &acc, &msb);
    iw_add_complete(g, msb, acc, out);
    return ZCL_OK;
}

struct zcl_result iw_mul_fixed_base(struct iw_grid *g, enum ironwood_fixed_base_id id,
                                    struct pallas_fp scalar, struct pallas_affine *out) {
    const struct ironwood_fixed_base_table *tbl = NULL;
    struct zcl_result res = ironwood_fixed_base_get(id, &tbl);
    if (!res.ok) return res;
    uint8_t wins[IW_FIXED_WINDOWS_FULL];
    struct pallas_fp zs[IW_FIXED_WINDOWS_FULL + 1u];
    size_t r = iw_next_reg(g);
    iw_decompose_base3(g, r, scalar, IW_FIXED_WINDOWS_FULL, wins, zs);
    struct pallas_affine acc, msb;
    iw_mul_fixed_loop(g, r, tbl, wins, &acc, &msb);
    iw_add_complete(g, msb, acc, out);

    /* Canonicity check: alpha_0 = scalar - z_84 * 2^252, alpha_0_prime = alpha_0 + 2^130 - t_p */
    struct pallas_fp p252 = iw_fp_pow2(252u), p130 = iw_fp_pow2(130u), tp = iw_fp_tp();
    struct pallas_fp term, a0, a0p, rc_zs[14];
    pallas_fp_mul(&term, &zs[84], &p252);
    pallas_fp_sub(&a0, &scalar, &term);
    pallas_fp_add(&a0p, &a0, &p130);
    pallas_fp_sub(&a0p, &a0p, &tp);
    iw_range_check(g, a0p, 13u, rc_zs);

    size_t cr = iw_next_reg(g);
    g->adv[6][cr + 0u] = scalar;
    g->adv[8][cr + 0u] = zs[84];
    g->adv[6][cr + 1u] = a0p;
    g->adv[7][cr + 1u] = iw_fp_bitrange(&scalar, 252u, 254u);
    g->adv[8][cr + 1u] = iw_fp_bitrange(&scalar, 254u, 255u);
    g->adv[6][cr + 2u] = rc_zs[13];
    g->adv[7][cr + 2u] = zs[44];
    g->adv[8][cr + 2u] = zs[43];
    return ZCL_OK;
}

struct zcl_result iw_mul_fixed_short(struct iw_grid *g, enum ironwood_fixed_base_id id,
                                     struct pallas_fp mag, struct pallas_fp sign,
                                     struct pallas_affine *out) {
    const struct ironwood_fixed_base_table *tbl = NULL;
    struct zcl_result res = ironwood_fixed_base_get(id, &tbl);
    if (!res.ok) return res;
    uint8_t wins[IW_FIXED_WINDOWS_SHORT];
    struct pallas_fp zs[IW_FIXED_WINDOWS_SHORT + 1u];
    size_t r = iw_next_reg(g);
    iw_decompose_base3(g, r, mag, IW_FIXED_WINDOWS_SHORT, wins, zs);
    struct pallas_affine acc, msb, mag_pt;
    iw_mul_fixed_loop(g, r, tbl, wins, &acc, &msb);

    size_t r2 = iw_next_reg(g);
    iw_add_complete_at(g, r2, msb, acc, &mag_pt);
    g->adv[4][r2 + 1u] = sign;
    g->adv[5][r2 + 1u] = zs[21];
    struct pallas_fp neg1, one = iw_fp_u64(1u), signed_y = mag_pt.y;
    iw_fp_neg(&neg1, &one);
    if (iw_fp_eq(&sign, &neg1)) iw_fp_neg(&signed_y, &mag_pt.y);
    g->adv[1][r2 + 1u] = signed_y;
    out->x = mag_pt.x;
    out->y = signed_y;
    out->infinity = mag_pt.infinity;
    return ZCL_OK;
}

static void iw_var_decompose_bits(struct pallas_fp scalar, uint8_t bits_be[255]) {
    uint8_t sb[32], sum[33] = {0};
    pallas_fp_write(sb, &scalar);
    unsigned carry = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        unsigned s = (unsigned)sb[i] + (unsigned)k_tq_bytes[i] + carry;
        sum[i] = (uint8_t)(s & 0xFFu);
        carry = s >> 8u;
    }
    sum[32] = (uint8_t)carry;
    for (size_t i = 0u; i < 255u; i++) {
        size_t bit_idx = 254u - i;
        bits_be[i] = (uint8_t)((sum[bit_idx >> 3u] >> (bit_idx & 7u)) & 1u);
    }
}

static void iw_var_incomplete_half(struct iw_grid *g, size_t offset, struct pallas_affine base,
                                   const uint8_t *bits, size_t nbits,
                                   const size_t cols[6], /* z, x_a, x_p, y_p, l1, l2 */
                                   struct pallas_fp *xa_io, struct pallas_fp *ya_io,
                                   struct pallas_fp *z_io, struct pallas_fp *zs_out) {
    struct pallas_fp two = iw_fp_u64(2u);
    struct pallas_fp z = *z_io, xa = *xa_io, ya = *ya_io;
    g->adv[cols[0]][offset] = z;
    g->adv[cols[1]][offset + 1u] = xa;
    g->adv[cols[4]][offset] = ya;
    size_t row0 = offset + 1u;
    for (size_t i = 0u; i < nbits; i++) {
        struct pallas_fp kf = iw_fp_u64(bits[i]);
        pallas_fp_mul(&z, &z, &two);
        pallas_fp_add(&z, &z, &kf);
        g->adv[cols[0]][row0 + i] = z;
        zs_out[i] = z;
        g->adv[cols[2]][row0 + i] = base.x;
        g->adv[cols[3]][row0 + i] = base.y;
        struct pallas_fp yp_s = base.y;
        if (!bits[i]) iw_fp_neg(&yp_s, &base.y);
        struct pallas_fp dy, dx, dx_inv, l1, l1sq, xr, num2, dx2, dx2_inv, l2, l2sq, xa_n, dx3, yan;
        pallas_fp_sub(&dy, &ya, &yp_s);
        pallas_fp_sub(&dx, &xa, &base.x);
        dx_inv = iw_fp_inv0(&dx);
        pallas_fp_mul(&l1, &dy, &dx_inv);
        g->adv[cols[4]][row0 + i] = l1;
        iw_fp_sq(&l1sq, &l1);
        pallas_fp_sub(&xr, &l1sq, &xa);
        pallas_fp_sub(&xr, &xr, &base.x);
        pallas_fp_mul(&num2, &ya, &two);
        pallas_fp_sub(&dx2, &xa, &xr);
        dx2_inv = iw_fp_inv0(&dx2);
        pallas_fp_mul(&l2, &num2, &dx2_inv);
        pallas_fp_sub(&l2, &l2, &l1);
        g->adv[cols[5]][row0 + i] = l2;
        iw_fp_sq(&l2sq, &l2);
        pallas_fp_sub(&xa_n, &l2sq, &xa);
        pallas_fp_sub(&xa_n, &xa_n, &xr);
        pallas_fp_sub(&dx3, &xa, &xa_n);
        pallas_fp_mul(&yan, &l2, &dx3);
        pallas_fp_sub(&yan, &yan, &ya);
        ya = yan;
        xa = xa_n;
        g->adv[cols[1]][row0 + i + 1u] = xa;
    }
    g->adv[cols[4]][row0 + nbits] = ya;
    *xa_io = xa;
    *ya_io = ya;
    *z_io = z;
}

struct zcl_result iw_mul_var_base(struct iw_grid *g, struct pallas_fp scalar,
                                  struct pallas_affine base, struct pallas_affine *out) {
    uint8_t bits[255];
    iw_var_decompose_bits(scalar, bits);
    struct pallas_fp zs_fwd[256];
    size_t r = iw_next_reg(g);

    struct pallas_affine acc;
    iw_add_complete_at(g, r, base, base, &acc);
    struct pallas_fp z = iw_fp_u64(0u), xa = acc.x, ya = acc.y;
    zs_fwd[0] = z;
    g->adv[9][r + 1u] = z;

    const size_t hi_cols[6] = {9u, 3u, 0u, 1u, 4u, 5u};
    const size_t lo_cols[6] = {6u, 7u, 0u, 1u, 8u, 2u};
    iw_var_incomplete_half(g, r + 1u, base, bits, 125u, hi_cols, &xa, &ya, &z, &zs_fwd[1]);
    iw_var_incomplete_half(g, r + 1u, base, bits + 125u, 126u, lo_cols, &xa, &ya, &z, &zs_fwd[126]);

    size_t off = r + 1u + 126u + 2u;
    acc.x = xa;
    acc.y = ya;
    acc.infinity = false;
    g->adv[9][off] = z;
    struct pallas_fp two = iw_fp_u64(2u);
    for (size_t i = 0u; i < 3u; i++) {
        size_t row = off + 2u * i;
        uint8_t b = bits[251u + i];
        struct pallas_fp kf = iw_fp_u64(b);
        pallas_fp_mul(&z, &z, &two);
        pallas_fp_add(&z, &z, &kf);
        g->adv[9][row + 2u] = z;
        zs_fwd[252u + i] = z;
        g->adv[9][row + 1u] = base.y;
        struct pallas_affine u = base, tmp;
        if (!b) iw_fp_neg(&u.y, &base.y);
        iw_add_complete_at(g, row, u, acc, &tmp);
        iw_add_complete_at(g, row + 1u, acc, tmp, &acc);
    }

    size_t lsb_off = off + 6u;
    uint8_t lsb = bits[254];
    struct pallas_fp lsbf = iw_fp_u64(lsb);
    pallas_fp_mul(&z, &z, &two);
    pallas_fp_add(&z, &z, &lsbf);
    g->adv[9][lsb_off + 1u] = z;
    zs_fwd[255] = z;
    g->adv[0][lsb_off + 1u] = base.x;
    g->adv[1][lsb_off + 1u] = base.y;
    struct pallas_affine lsb_pt = {0};
    if (!lsb) {
        lsb_pt.x = base.x;
        iw_fp_neg(&lsb_pt.y, &base.y);
        lsb_pt.infinity = false;
    } else {
        lsb_pt.infinity = true;
    }
    iw_add_complete_at(g, lsb_off, lsb_pt, acc, out);

    /* Overflow check: zs[j] = zs_fwd[255 - j] */
    struct pallas_fp z0 = zs_fwd[255], z130 = zs_fwd[125], k254 = zs_fwd[1];
    struct pallas_fp p130 = iw_fp_pow2(130u), s_val, term, rc_zs[14];
    pallas_fp_mul(&term, &k254, &p130);
    pallas_fp_add(&s_val, &scalar, &term);
    iw_assign_free(g, 6u, s_val);
    iw_range_check(g, s_val, 13u, rc_zs);
    size_t orow = iw_next_reg(g);
    g->adv[6][orow + 0u] = z0;
    g->adv[6][orow + 1u] = z130;
    g->adv[6][orow + 2u] = iw_fp_inv0(&z130);
    g->adv[7][orow + 0u] = k254;
    g->adv[7][orow + 1u] = scalar;
    g->adv[7][orow + 2u] = rc_zs[13];
    g->adv[8][orow + 1u] = s_val;
    return ZCL_OK;
}

void iw_witness_piece(struct iw_grid *g, size_t chip, struct pallas_fp val) {
    size_t r = iw_next_reg(g);
    g->adv[(chip == 0u) ? 6u : 7u][r] = val;
}

struct zcl_result iw_sinsemilla_hash(struct iw_grid *g, size_t chip, struct pallas_affine q_pt,
                                     const struct iw_piece *pieces, size_t n_pieces,
                                     struct pallas_affine *out_pt,
                                     struct pallas_fp *z1_out, struct pallas_fp *z13_out) {
    size_t base = (chip == 0u) ? 0u : 5u;
    size_t r = iw_next_reg(g);
    size_t off = r;
    struct pallas_fp xa = q_pt.x, ya = q_pt.y;
    struct pallas_fp two = iw_fp_u64(2u), two10 = iw_fp_u64(1024u);
    struct pallas_fp inv2_10 = iw_fp_inv0(&two10);
    g->adv[base + 0u][off] = xa;

    for (size_t pi = 0u; pi < n_pieces; pi++) {
        uint8_t bits[256];
        iw_fp_to_bits(&pieces[pi].val, bits);
        size_t nw = pieces[pi].num_words;
        struct pallas_fp z = pieces[pi].val;
        g->adv[base + 2u][off] = z;
        for (size_t row = 0u; row < nw; row++) {
            uint32_t w = 0u;
            for (size_t b = 0u; b < 10u; b++) w |= ((uint32_t)bits[row * 10u + b] << b);
            if (row + 1u < nw) {
                struct pallas_fp wf = iw_fp_u64(w), diff;
                pallas_fp_sub(&diff, &z, &wf);
                pallas_fp_mul(&z, &diff, &inv2_10);
                g->adv[base + 2u][off + row + 1u] = z;
                if (z1_out && row == 0u) z1_out[pi] = z;
                if (z13_out && row == 12u) z13_out[pi] = z;
            }
            struct pallas_affine gen = g->sins->s[w];
            g->adv[base + 1u][off + row] = gen.x;
            struct pallas_fp dy, dx, dx_inv, l1, l1sq, xr, num2, dx2, dx2_inv, l2, l2sq, xan, dx3;
            pallas_fp_sub(&dy, &ya, &gen.y);
            pallas_fp_sub(&dx, &xa, &gen.x);
            dx_inv = iw_fp_inv0(&dx);
            pallas_fp_mul(&l1, &dy, &dx_inv);
            g->adv[base + 3u][off + row] = l1;
            iw_fp_sq(&l1sq, &l1);
            pallas_fp_sub(&xr, &l1sq, &xa);
            pallas_fp_sub(&xr, &xr, &gen.x);
            pallas_fp_mul(&num2, &ya, &two);
            pallas_fp_sub(&dx2, &xa, &xr);
            dx2_inv = iw_fp_inv0(&dx2);
            pallas_fp_mul(&l2, &num2, &dx2_inv);
            pallas_fp_sub(&l2, &l2, &l1);
            g->adv[base + 4u][off + row] = l2;
            iw_fp_sq(&l2sq, &l2);
            pallas_fp_sub(&xan, &l2sq, &xa);
            pallas_fp_sub(&xan, &xan, &xr);
            pallas_fp_sub(&dx3, &xa, &xan);
            struct pallas_fp yan;
            pallas_fp_mul(&yan, &l2, &dx3);
            pallas_fp_sub(&yan, &yan, &ya);
            xa = xan;
            ya = yan;
            g->adv[base + 0u][off + row + 1u] = xa;
        }
        off += nw;
    }
    g->adv[base + 3u][off] = ya;
    iw_fp_zero(&g->adv[base + 4u][off]);
    iw_fp_zero(&g->adv[base + 1u][off]);
    out_pt->x = xa;
    out_pt->y = ya;
    out_pt->infinity = false;
    return ZCL_OK;
}

static struct pallas_fp iw_pow5(struct pallas_fp x) {
    struct pallas_fp x2, x4, x5;
    iw_fp_sq(&x2, &x);
    iw_fp_sq(&x4, &x2);
    pallas_fp_mul(&x5, &x4, &x);
    return x5;
}

static void iw_mds_apply(const struct pallas_fp mds[3][3], const struct pallas_fp in[3],
                         struct pallas_fp out[3]) {
    for (size_t i = 0u; i < 3u; i++) {
        struct pallas_fp acc = iw_fp_u64(0u);
        for (size_t j = 0u; j < 3u; j++) {
            struct pallas_fp t;
            pallas_fp_mul(&t, &mds[i][j], &in[j]);
            pallas_fp_add(&acc, &acc, &t);
        }
        out[i] = acc;
    }
}

void iw_poseidon_hash2(struct iw_grid *g, struct pallas_fp in0, struct pallas_fp in1,
                       struct pallas_fp *out) {
    struct pallas_fp rc[64][3], mds[3][3];
    ironwood_poseidon_p128_params(rc, mds);
    struct pallas_fp cap = iw_fp_pow2(65u); /* ConstantLength<2>: 2 * 2^64 */
    struct pallas_fp st[3] = {iw_fp_u64(0u), iw_fp_u64(0u), cap};

    /* R271: initial state */
    size_t r0 = iw_next_reg(g);
    for (size_t i = 0u; i < 3u; i++) g->adv[6u + i][r0] = st[i];

    /* R272: add input */
    size_t r1 = iw_next_reg(g);
    for (size_t i = 0u; i < 3u; i++) g->adv[6u + i][r1 + 0u] = st[i];
    g->adv[6][r1 + 1u] = in0;
    g->adv[7][r1 + 1u] = in1;
    pallas_fp_add(&st[0], &st[0], &in0);
    pallas_fp_add(&st[1], &st[1], &in1);
    for (size_t i = 0u; i < 3u; i++) g->adv[6u + i][r1 + 2u] = st[i];

    /* R273: permute state (4 full, 28 double-partial, 4 full = 36 rows) */
    size_t r2 = iw_next_reg(g);
    size_t row = 0u, rnd = 0u;
    for (size_t i = 0u; i < 3u; i++) g->adv[6u + i][r2] = st[i];
    for (size_t k = 0u; k < 4u; k++, row++, rnd++) {
        struct pallas_fp rvec[3];
        for (size_t i = 0u; i < 3u; i++) {
            struct pallas_fp q;
            pallas_fp_add(&q, &st[i], &rc[rnd][i]);
            rvec[i] = iw_pow5(q);
        }
        iw_mds_apply(mds, rvec, st);
        for (size_t i = 0u; i < 3u; i++) g->adv[6u + i][r2 + row + 1u] = st[i];
    }
    for (size_t k = 0u; k < 28u; k++, row++, rnd += 2u) {
        struct pallas_fp rvec[3], mid[3], rmid[3], q0;
        pallas_fp_add(&q0, &st[0], &rc[rnd][0]);
        rvec[0] = iw_pow5(q0);
        pallas_fp_add(&rvec[1], &st[1], &rc[rnd][1]);
        pallas_fp_add(&rvec[2], &st[2], &rc[rnd][2]);
        g->adv[5][r2 + row] = rvec[0];
        iw_mds_apply(mds, rvec, mid);
        pallas_fp_add(&q0, &mid[0], &rc[rnd + 1u][0]);
        rmid[0] = iw_pow5(q0);
        pallas_fp_add(&rmid[1], &mid[1], &rc[rnd + 1u][1]);
        pallas_fp_add(&rmid[2], &mid[2], &rc[rnd + 1u][2]);
        iw_mds_apply(mds, rmid, st);
        for (size_t i = 0u; i < 3u; i++) g->adv[6u + i][r2 + row + 1u] = st[i];
    }
    for (size_t k = 0u; k < 4u; k++, row++, rnd++) {
        struct pallas_fp rvec[3];
        for (size_t i = 0u; i < 3u; i++) {
            struct pallas_fp q;
            pallas_fp_add(&q, &st[i], &rc[rnd][i]);
            rvec[i] = iw_pow5(q);
        }
        iw_mds_apply(mds, rvec, st);
        for (size_t i = 0u; i < 3u; i++) g->adv[6u + i][r2 + row + 1u] = st[i];
    }
    *out = st[0];
}
