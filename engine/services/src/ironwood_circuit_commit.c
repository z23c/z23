/* purpose: Pure C23 PostNu6_3 Merkle, CommitIvk, and NoteCommit circuit witness synthesis. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_circuit_commit.h"

static const uint8_t k_q_commit_ivk_x[32] = {
    242, 130, 15, 121, 146, 47, 203, 107, 50, 162, 40, 81, 36, 204, 27, 66,
    250, 65, 162, 90, 184, 129, 204, 125, 17, 200, 169, 74, 241, 12, 188, 5
};
static const uint8_t k_q_commit_ivk_y[32] = {
    190, 222, 173, 207, 206, 229, 90, 190, 241, 165, 109, 201, 29, 53, 196, 70,
    75, 5, 222, 32, 70, 7, 89, 239, 230, 190, 26, 212, 246, 76, 1, 27
};
static const uint8_t k_q_note_commit_x[32] = {
    93, 116, 168, 64, 9, 186, 14, 50, 42, 221, 70, 253, 90, 15, 150, 197,
    93, 237, 176, 121, 180, 242, 159, 247, 13, 205, 251, 86, 160, 7, 128, 23
};
static const uint8_t k_q_note_commit_y[32] = {
    99, 172, 73, 115, 90, 10, 39, 135, 158, 94, 219, 129, 136, 18, 34, 136,
    44, 201, 244, 110, 217, 194, 190, 78, 131, 112, 198, 138, 147, 88, 160, 50
};

static struct pallas_affine iw_load_q(const uint8_t xb[32], const uint8_t yb[32]) {
    struct pallas_affine pt = {0};
    (void)pallas_fp_read(&pt.x, xb);
    (void)pallas_fp_read(&pt.y, yb);
    pt.infinity = false;
    return pt;
}

static struct pallas_fp iw_pack2(struct pallas_fp lo, struct pallas_fp hi, unsigned shift) {
    struct pallas_fp sh = iw_fp_pow2(shift), t, out;
    pallas_fp_mul(&t, &hi, &sh);
    pallas_fp_add(&out, &lo, &t);
    return out;
}

struct zcl_result iw_synth_merkle(struct iw_grid *g, struct pallas_fp leaf,
                                  const struct pallas_fp path[32], uint32_t pos,
                                  struct pallas_fp *root_out) {
    struct pallas_fp node = leaf;
    for (size_t l = 0u; l < 32u; l++) {
        size_t chip = l / 16u;
        size_t base = (chip == 0u) ? 0u : 5u;
        bool swap = ((pos >> l) & 1u) != 0u;
        struct pallas_fp left, right;
        iw_cond_swap(g, chip, node, path[l], swap, &left, &right);

        struct pallas_fp a1 = iw_fp_bitrange(&left, 0u, 240u);
        struct pallas_fp a = iw_pack2(iw_fp_u64(l), a1, 10u);
        iw_witness_piece(g, chip, a);

        struct pallas_fp b0 = iw_fp_bitrange(&left, 240u, 250u);
        struct pallas_fp b1 = iw_fp_bitrange(&left, 250u, 255u);
        struct pallas_fp b2 = iw_fp_bitrange(&right, 0u, 5u);
        iw_short_check(g, b1, 5u);
        iw_short_check(g, b2, 5u);
        struct pallas_fp b = iw_pack2(b0, iw_pack2(b1, b2, 5u), 10u);
        iw_witness_piece(g, chip, b);

        struct pallas_fp c = iw_fp_bitrange(&right, 5u, 255u);
        iw_witness_piece(g, chip, c);

        struct iw_piece pcs[3] = {{a, 25u}, {b, 2u}, {c, 25u}};
        struct pallas_fp z1[3] = {0};
        struct pallas_affine hpt;
        struct zcl_result res = iw_sinsemilla_hash(g, chip, g->sins->q_merkle, pcs, 3u,
                                                   &hpt, z1, NULL);
        if (!res.ok) return res;

        size_t dr = iw_next_reg(g);
        g->adv[base + 0u][dr + 0u] = a;
        g->adv[base + 1u][dr + 0u] = b;
        g->adv[base + 2u][dr + 0u] = c;
        g->adv[base + 3u][dr + 0u] = left;
        g->adv[base + 4u][dr + 0u] = right;
        g->adv[base + 0u][dr + 1u] = z1[0];
        g->adv[base + 1u][dr + 1u] = z1[1];
        g->adv[base + 2u][dr + 1u] = b1;
        g->adv[base + 3u][dr + 1u] = b2;
        g->adv[base + 4u][dr + 1u] = iw_fp_u64(l);
        node = hpt.x;
    }
    *root_out = node;
    return ZCL_OK;
}

struct zcl_result iw_synth_commit_ivk(struct iw_grid *g, struct pallas_fp ak,
                                      struct pallas_fp nk, const struct pallas_fq *rivk,
                                      struct pallas_fp *ivk_out) {
    struct pallas_fp a = iw_fp_bitrange(&ak, 0u, 250u);
    iw_witness_piece(g, 0u, a);
    struct pallas_fp b0 = iw_fp_bitrange(&ak, 250u, 254u);
    struct pallas_fp b1 = iw_fp_bitrange(&ak, 254u, 255u);
    struct pallas_fp b2 = iw_fp_bitrange(&nk, 0u, 5u);
    iw_short_check(g, b0, 4u);
    iw_short_check(g, b2, 5u);
    struct pallas_fp b = iw_pack2(iw_pack2(b0, b1, 4u), b2, 5u);
    iw_witness_piece(g, 0u, b);

    struct pallas_fp c = iw_fp_bitrange(&nk, 5u, 245u);
    iw_witness_piece(g, 0u, c);
    struct pallas_fp d0 = iw_fp_bitrange(&nk, 245u, 254u);
    struct pallas_fp d1 = iw_fp_bitrange(&nk, 254u, 255u);
    iw_short_check(g, d0, 9u);
    struct pallas_fp d = iw_pack2(d0, d1, 9u);
    iw_witness_piece(g, 0u, d);

    struct pallas_affine blind, hpt, cm;
    struct zcl_result res = iw_mul_fixed_full(g, IW_BASE_COMMIT_IVK_R, rivk, &blind);
    if (!res.ok) return res;

    struct iw_piece pcs[4] = {{a, 25u}, {b, 1u}, {c, 24u}, {d, 1u}};
    struct pallas_fp z13[4] = {0};
    struct pallas_affine q = iw_load_q(k_q_commit_ivk_x, k_q_commit_ivk_y);
    res = iw_sinsemilla_hash(g, 0u, q, pcs, 4u, &hpt, NULL, z13);
    if (!res.ok) return res;
    iw_add_complete(g, hpt, blind, &cm);

    struct pallas_fp tp = iw_fp_tp(), p130 = iw_fp_pow2(130u), p140 = iw_fp_pow2(140u);
    struct pallas_fp a_prime, b2c_prime, zs13[14], zs14[15];
    pallas_fp_add(&a_prime, &a, &p130);
    pallas_fp_sub(&a_prime, &a_prime, &tp);
    iw_range_check(g, a_prime, 13u, zs13);

    struct pallas_fp b2c = iw_pack2(b2, c, 5u);
    pallas_fp_add(&b2c_prime, &b2c, &p140);
    pallas_fp_sub(&b2c_prime, &b2c_prime, &tp);
    iw_range_check(g, b2c_prime, 14u, zs14);

    size_t gr = iw_next_reg(g);
    g->adv[0][gr + 0u] = ak;
    g->adv[1][gr + 0u] = a;
    g->adv[2][gr + 0u] = b;
    g->adv[3][gr + 0u] = b0;
    g->adv[4][gr + 0u] = b1;
    g->adv[5][gr + 0u] = b2;
    g->adv[6][gr + 0u] = z13[0];
    g->adv[7][gr + 0u] = a_prime;
    g->adv[8][gr + 0u] = zs13[13];

    g->adv[0][gr + 1u] = nk;
    g->adv[1][gr + 1u] = c;
    g->adv[2][gr + 1u] = d;
    g->adv[3][gr + 1u] = d0;
    g->adv[4][gr + 1u] = d1;
    g->adv[6][gr + 1u] = z13[2];
    g->adv[7][gr + 1u] = b2c_prime;
    g->adv[8][gr + 1u] = zs14[14];

    *ivk_out = cm.x;
    return ZCL_OK;
}

static void iw_y_canonicity(struct iw_grid *g, struct pallas_fp y, struct pallas_fp lsb) {
    struct pallas_fp k0 = iw_fp_bitrange(&y, 1u, 10u);
    struct pallas_fp k1 = iw_fp_bitrange(&y, 10u, 250u);
    struct pallas_fp k2 = iw_fp_bitrange(&y, 250u, 254u);
    struct pallas_fp k3 = iw_fp_bitrange(&y, 254u, 255u);
    iw_short_check(g, k0, 9u);
    iw_short_check(g, k2, 4u);

    struct pallas_fp j = iw_pack2(iw_pack2(lsb, k0, 1u), k1, 10u);
    struct pallas_fp zj[26], zjp[14], jp;
    iw_range_check(g, j, 25u, zj);
    struct pallas_fp p130 = iw_fp_pow2(130u), tp = iw_fp_tp();
    pallas_fp_add(&jp, &j, &p130);
    pallas_fp_sub(&jp, &jp, &tp);
    iw_range_check(g, jp, 13u, zjp);

    size_t r = iw_next_reg(g);
    g->adv[5][r + 0u] = y;
    g->adv[6][r + 0u] = lsb;
    g->adv[7][r + 0u] = k0;
    g->adv[8][r + 0u] = k2;
    g->adv[9][r + 0u] = k3;
    g->adv[5][r + 1u] = j;
    g->adv[6][r + 1u] = zj[1];
    g->adv[7][r + 1u] = zj[13];
    g->adv[8][r + 1u] = jp;
    g->adv[9][r + 1u] = zjp[13];
}

struct iw_nc_parts {
    struct pallas_fp a, b, c, d, e, f, g_p, h;
    struct pallas_fp b0, b1, b2, b3;
    struct pallas_fp d0, d1, d2, d3;
    struct pallas_fp e0, e1, g0, g1, g2, h0, h1;
};

static void iw_nc_decompose_pieces(struct iw_grid *g, size_t chip, struct pallas_affine gd,
                                   struct pallas_affine pkd, struct pallas_fp val,
                                   struct pallas_fp rho, struct pallas_fp psi,
                                   struct iw_nc_parts *p) {
    p->a = iw_fp_bitrange(&gd.x, 0u, 250u);
    iw_witness_piece(g, chip, p->a);
    p->b0 = iw_fp_bitrange(&gd.x, 250u, 254u);
    p->b1 = iw_fp_bitrange(&gd.x, 254u, 255u);
    p->b2 = iw_fp_bitrange(&gd.y, 0u, 1u);
    p->b3 = iw_fp_bitrange(&pkd.x, 0u, 4u);
    iw_short_check(g, p->b0, 4u);
    iw_short_check(g, p->b3, 4u);
    p->b = iw_pack2(iw_pack2(iw_pack2(p->b0, p->b1, 4u), p->b2, 5u), p->b3, 6u);
    iw_witness_piece(g, chip, p->b);

    p->c = iw_fp_bitrange(&pkd.x, 4u, 254u);
    iw_witness_piece(g, chip, p->c);
    p->d0 = iw_fp_bitrange(&pkd.x, 254u, 255u);
    p->d1 = iw_fp_bitrange(&pkd.y, 0u, 1u);
    p->d2 = iw_fp_bitrange(&val, 0u, 8u);
    p->d3 = iw_fp_bitrange(&val, 8u, 58u);
    iw_short_check(g, p->d2, 8u);
    p->d = iw_pack2(iw_pack2(iw_pack2(p->d0, p->d1, 1u), p->d2, 2u), p->d3, 10u);
    iw_witness_piece(g, chip, p->d);

    p->e0 = iw_fp_bitrange(&val, 58u, 64u);
    p->e1 = iw_fp_bitrange(&rho, 0u, 4u);
    iw_short_check(g, p->e0, 6u);
    iw_short_check(g, p->e1, 4u);
    p->e = iw_pack2(p->e0, p->e1, 6u);
    iw_witness_piece(g, chip, p->e);

    p->f = iw_fp_bitrange(&rho, 4u, 254u);
    iw_witness_piece(g, chip, p->f);
    p->g0 = iw_fp_bitrange(&rho, 254u, 255u);
    p->g1 = iw_fp_bitrange(&psi, 0u, 9u);
    p->g2 = iw_fp_bitrange(&psi, 9u, 249u);
    iw_short_check(g, p->g1, 9u);
    p->g_p = iw_pack2(iw_pack2(p->g0, p->g1, 1u), p->g2, 10u);
    iw_witness_piece(g, chip, p->g_p);

    p->h0 = iw_fp_bitrange(&psi, 249u, 254u);
    p->h1 = iw_fp_bitrange(&psi, 254u, 255u);
    iw_short_check(g, p->h0, 5u);
    p->h = iw_pack2(p->h0, p->h1, 5u);
    iw_witness_piece(g, chip, p->h);
}

static void iw_nc_assign_decomp_gates(struct iw_grid *g, const struct iw_nc_parts *p,
                                      struct pallas_fp z1_d, struct pallas_fp z1_g) {
    size_t rb = iw_next_reg(g);
    g->adv[6][rb + 0u] = p->b;
    g->adv[7][rb + 0u] = p->b0;
    g->adv[8][rb + 0u] = p->b1;
    g->adv[7][rb + 1u] = p->b2;
    g->adv[8][rb + 1u] = p->b3;

    size_t rd = iw_next_reg(g);
    g->adv[6][rd + 0u] = p->d;
    g->adv[7][rd + 0u] = p->d0;
    g->adv[8][rd + 0u] = p->d1;
    g->adv[7][rd + 1u] = p->d2;
    g->adv[8][rd + 1u] = z1_d;

    size_t re = iw_next_reg(g);
    g->adv[6][re] = p->e;
    g->adv[7][re] = p->e0;
    g->adv[8][re] = p->e1;

    size_t rg = iw_next_reg(g);
    g->adv[6][rg + 0u] = p->g_p;
    g->adv[7][rg + 0u] = p->g0;
    g->adv[6][rg + 1u] = p->g1;
    g->adv[7][rg + 1u] = z1_g;

    size_t rh = iw_next_reg(g);
    g->adv[6][rh] = p->h;
    g->adv[7][rh] = p->h0;
    g->adv[8][rh] = p->h1;
}

static void iw_nc_assign_canon_gates(struct iw_grid *g, const struct iw_nc_parts *p,
                                     struct pallas_fp gd_x, struct pallas_fp pkd_x,
                                     struct pallas_fp val, struct pallas_fp rho,
                                     struct pallas_fp psi, const struct pallas_fp z1[8],
                                     const struct pallas_fp z13[8],
                                     const struct pallas_fp primes[4],
                                     const struct pallas_fp zprimes[4]) {
    size_t r1 = iw_next_reg(g);
    g->adv[6][r1 + 0u] = gd_x;
    g->adv[7][r1 + 0u] = p->b0;
    g->adv[7][r1 + 1u] = p->b1;
    g->adv[8][r1 + 0u] = p->a;
    g->adv[8][r1 + 1u] = primes[0];
    g->adv[9][r1 + 0u] = z13[0];
    g->adv[9][r1 + 1u] = zprimes[0];

    size_t r2 = iw_next_reg(g);
    g->adv[6][r2 + 0u] = pkd_x;
    g->adv[7][r2 + 0u] = p->b3;
    g->adv[7][r2 + 1u] = p->d0;
    g->adv[8][r2 + 0u] = p->c;
    g->adv[8][r2 + 1u] = primes[1];
    g->adv[9][r2 + 0u] = z13[2];
    g->adv[9][r2 + 1u] = zprimes[1];

    size_t r3 = iw_next_reg(g);
    g->adv[6][r3] = val;
    g->adv[7][r3] = p->d2;
    g->adv[8][r3] = z1[3];
    g->adv[9][r3] = p->e0;

    size_t r4 = iw_next_reg(g);
    g->adv[6][r4 + 0u] = rho;
    g->adv[7][r4 + 0u] = p->e1;
    g->adv[7][r4 + 1u] = p->g0;
    g->adv[8][r4 + 0u] = p->f;
    g->adv[8][r4 + 1u] = primes[2];
    g->adv[9][r4 + 0u] = z13[5];
    g->adv[9][r4 + 1u] = zprimes[2];

    size_t r5 = iw_next_reg(g);
    g->adv[6][r5 + 0u] = psi;
    g->adv[6][r5 + 1u] = p->h0;
    g->adv[7][r5 + 0u] = p->g1;
    g->adv[7][r5 + 1u] = p->h1;
    g->adv[8][r5 + 0u] = z1[6];
    g->adv[8][r5 + 1u] = primes[3];
    g->adv[9][r5 + 0u] = z13[6];
    g->adv[9][r5 + 1u] = zprimes[3];
}

struct zcl_result iw_synth_note_commit(struct iw_grid *g, size_t chip,
                                       struct pallas_affine gd, struct pallas_affine pkd,
                                       struct pallas_fp val, struct pallas_fp rho,
                                       struct pallas_fp psi, const struct pallas_fq *rcm,
                                       struct pallas_affine *cm_out) {
    struct iw_nc_parts p = {0};
    iw_nc_decompose_pieces(g, chip, gd, pkd, val, rho, psi, &p);
    iw_y_canonicity(g, gd.y, p.b2);
    iw_y_canonicity(g, pkd.y, p.d1);

    struct pallas_affine blind, hpt;
    struct zcl_result res = iw_mul_fixed_full(g, IW_BASE_NOTE_COMMIT_R, rcm, &blind);
    if (!res.ok) return res;

    struct iw_piece pcs[8] = {
        {p.a, 25u}, {p.b, 1u}, {p.c, 25u}, {p.d, 6u},
        {p.e, 1u},  {p.f, 25u}, {p.g_p, 25u}, {p.h, 1u}
    };
    struct pallas_fp z1[8] = {0}, z13[8] = {0};
    struct pallas_affine q = iw_load_q(k_q_note_commit_x, k_q_note_commit_y);
    res = iw_sinsemilla_hash(g, chip, q, pcs, 8u, &hpt, z1, z13);
    if (!res.ok) return res;
    iw_add_complete(g, hpt, blind, cm_out);

    struct pallas_fp tp = iw_fp_tp(), p130 = iw_fp_pow2(130u), p140 = iw_fp_pow2(140u);
    struct pallas_fp primes[4], zprimes[4], zs13[14], zs14[15];
    pallas_fp_add(&primes[0], &p.a, &p130);
    pallas_fp_sub(&primes[0], &primes[0], &tp);
    iw_range_check(g, primes[0], 13u, zs13);
    zprimes[0] = zs13[13];

    struct pallas_fp b3c = iw_pack2(p.b3, p.c, 4u);
    pallas_fp_add(&primes[1], &b3c, &p140);
    pallas_fp_sub(&primes[1], &primes[1], &tp);
    iw_range_check(g, primes[1], 14u, zs14);
    zprimes[1] = zs14[14];

    struct pallas_fp e1f = iw_pack2(p.e1, p.f, 4u);
    pallas_fp_add(&primes[2], &e1f, &p140);
    pallas_fp_sub(&primes[2], &primes[2], &tp);
    iw_range_check(g, primes[2], 14u, zs14);
    zprimes[2] = zs14[14];

    struct pallas_fp g1g2 = iw_pack2(p.g1, z1[6], 9u);
    pallas_fp_add(&primes[3], &g1g2, &p130);
    pallas_fp_sub(&primes[3], &primes[3], &tp);
    iw_range_check(g, primes[3], 13u, zs13);
    zprimes[3] = zs13[13];

    iw_nc_assign_decomp_gates(g, &p, z1[3], z1[6]);
    iw_nc_assign_canon_gates(g, &p, gd.x, pkd.x, val, rho, psi, z1, z13, primes, zprimes);
    return ZCL_OK;
}
