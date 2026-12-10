/* purpose: Pure C23 Vesta basis cache, Halo2 transcript writer, and 5-set multiopen + IPA prover. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_halo2_open.h"
#include "ironwood_field_accel.h"
#include "ironwood_ntt.h"
#include "ironwood_parallel.h"
#include "services/ironwood_resident_params.h"
#include "base/serialize_le.h"
#include "crypto/blake2b.h"
#include "crypto/random_secret.h"
#include "util/safe_alloc.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static pthread_once_t g_basis_once = PTHREAD_ONCE_INIT;
static struct ironwood_halo2_basis g_basis;
static bool g_basis_ok = false;

static void init_basis_worker(void *arg, size_t lo, size_t hi, unsigned tid)
{
    (void)tid;
    atomic_bool *ok = arg;
    for (size_t i = lo; i < hi; ++i) {
        if (!vesta_point_decode(ironwood_resident_basis.generators[i], &g_basis.g[i]).ok) {
            atomic_store_explicit(ok, false, memory_order_relaxed);
            return;
        }
        vesta_affine_to_m(&g_basis.g_m[i], &g_basis.g[i]);
    }
}

static void init_basis_once(void)
{
    iw_accel_init();
    atomic_bool ok = true;
    ironwood_parallel_for(IRONWOOD_HALO2_DOMAIN_N, 64u, init_basis_worker, &ok);
    bool all_ok = atomic_load_explicit(&ok, memory_order_relaxed);
    if (all_ok) all_ok = vesta_point_decode(ironwood_resident_basis.u, &g_basis.u).ok;
    if (all_ok) all_ok = vesta_point_decode(ironwood_resident_basis.w, &g_basis.w).ok;
    if (all_ok) {
        vesta_affine_to_m(&g_basis.u_m, &g_basis.u);
        vesta_affine_to_m(&g_basis.w_m, &g_basis.w);
    }
    g_basis_ok = all_ok;
}

struct zcl_result ironwood_halo2_basis_get(const struct ironwood_halo2_basis **out)
{
    if (!out) return ZCL_ERR(-1, "Missing Halo2 basis output");
    pthread_once(&g_basis_once, init_basis_once);
    if (!g_basis_ok) return ZCL_ERR(-1, "Failed to decode resident Vesta basis");
    *out = &g_basis;
    return ZCL_OK;
}

struct zcl_result ironwood_halo2_rng_init(struct ironwood_halo2_rng *rng,
                                          const uint8_t *deterministic_seed32)
{
    if (!rng) return ZCL_ERR(-1, "Missing Halo2 RNG destination");
    memset(rng, 0, sizeof *rng);
    if (deterministic_seed32) {
        memcpy(rng->key, deterministic_seed32, 32);
        return ZCL_OK;
    }
    if (!zcl_random_secret_bytes(rng->key, sizeof rng->key, "ironwood_halo2_rng"))
        return ZCL_ERR(-1, "Cannot seed Halo2 blinding RNG");
    return ZCL_OK;
}

struct zcl_result ironwood_halo2_rng_fp(struct ironwood_halo2_rng *rng, struct pallas_fp *out)
{
    static const uint8_t personal[16] = {
        'Z','2','3','_','H','a','l','o','2','_','B','l','i','n','d','0'
    };
    if (!rng || !out) return ZCL_ERR(-1, "Missing Halo2 RNG argument");
    uint8_t ctr[8], wide[64], scalar[32];
    zcl_write_u64_le(ctr, rng->counter++);
    struct blake2b_ctx ctx;
    if (blake2b_init_salt_personal(&ctx, 64, NULL, 0, NULL, personal) ||
        blake2b_update(&ctx, rng->key, sizeof rng->key) ||
        blake2b_update(&ctx, ctr, sizeof ctr) ||
        blake2b_final(&ctx, wide, sizeof wide))
        return ZCL_ERR(-1, "Halo2 RNG hash failed");
    struct zcl_result r = ironwood_halo2_vesta_scalar(wide, sizeof wide, scalar, sizeof scalar);
    return r.ok ? pallas_fp_read(out, scalar) : r;
}

struct zcl_result ironwood_halo2_msm_basis(const struct pallas_fp poly[IRONWOOD_HALO2_DOMAIN_N],
                                           bool parallel,
                                           struct vesta_point_m *base_out)
{
    if (!poly || !base_out) return ZCL_ERR(-1, "Missing Halo2 MSM argument");
    const struct ironwood_halo2_basis *basis = NULL;
    struct zcl_result r = ironwood_halo2_basis_get(&basis);
    if (!r.ok) return r;
    return vesta_msm_pippenger_m(basis->g_m, poly, IRONWOOD_HALO2_DOMAIN_N, parallel, base_out);
}

struct zcl_result ironwood_halo2_blind_nonidentity(const struct vesta_point_m *base_pt,
                                                   struct ironwood_halo2_rng *rng,
                                                   struct pallas_fp *blind_out,
                                                   uint8_t out_wire[32],
                                                   uint8_t out_affine[64])
{
    if (!base_pt || !rng || !blind_out || !out_wire || !out_affine)
        return ZCL_ERR(-1, "Missing nonidentity blind argument");
    const struct ironwood_halo2_basis *basis = NULL;
    struct zcl_result r = ironwood_halo2_basis_get(&basis);
    if (!r.ok) return r;
    for (unsigned attempt = 0; attempt < 16u; ++attempt) {
        struct pallas_fp blind = {0};
        r = ironwood_halo2_rng_fp(rng, &blind);
        if (!r.ok) return r;
        struct vesta_point_m b_pt, acc;
        vesta_point_m_mul_wnaf(&b_pt, &basis->w_m, &blind);
        vesta_point_m_add(&acc, base_pt, &b_pt);
        if (!vesta_point_m_is_identity(&acc)) {
            *blind_out = blind;
            return vesta_point_m_encode_pair(&acc, out_wire, out_affine);
        }
    }
    return ZCL_ERR(-1, "Unable to blind Vesta commitment away from identity");
}

struct zcl_result ironwood_halo2_commit_coeff(const struct pallas_fp poly[IRONWOOD_HALO2_DOMAIN_N],
                                              const struct pallas_fp *blind,
                                              uint8_t out_wire[32],
                                              uint8_t out_affine[64])
{
    if (!poly || !out_wire || !out_affine)
        return ZCL_ERR(-1, "Missing Halo2 commitment argument");
    const struct ironwood_halo2_basis *basis = NULL;
    struct zcl_result r = ironwood_halo2_basis_get(&basis);
    if (!r.ok) return r;
    struct vesta_point_m acc;
    r = vesta_msm_pippenger_m(basis->g_m, poly, IRONWOOD_HALO2_DOMAIN_N, true, &acc);
    if (!r.ok) return r;
    if (blind && !pallas_fp_is_zero(blind)) {
        struct vesta_point_m b_pt;
        vesta_point_m_mul_wnaf(&b_pt, &basis->w_m, blind);
        vesta_point_m_add(&acc, &acc, &b_pt);
    }
    return vesta_point_m_encode_pair(&acc, out_wire, out_affine);
}

struct zcl_result ironwood_halo2_commit_nonidentity(
    const struct pallas_fp poly[IRONWOOD_HALO2_DOMAIN_N],
    struct ironwood_halo2_rng *rng,
    struct pallas_fp *blind_out,
    uint8_t out_wire[32],
    uint8_t out_affine[64])
{
    if (!poly || !rng || !blind_out || !out_wire || !out_affine)
        return ZCL_ERR(-1, "Missing nonidentity commitment argument");
    struct vesta_point_m base_pt;
    struct zcl_result r = ironwood_halo2_msm_basis(poly, true, &base_pt);
    if (!r.ok) return r;
    return ironwood_halo2_blind_nonidentity(&base_pt, rng, blind_out, out_wire, out_affine);
}

struct zcl_result ironwood_halo2_write_point(struct ironwood_halo2_transcript *t,
                                             struct ironwood_proof_writer *w,
                                             const uint8_t wire[32],
                                             const uint8_t affine[64])
{
    if (!t || !w || !wire || !affine || w->pos > w->cap || w->cap - w->pos < 32)
        return ZCL_ERR(-1, "Proof writer overflow on point");
    struct zcl_result r = ironwood_halo2_transcript_point(t, affine, 64);
    if (!r.ok) return r;
    memcpy(w->buf + w->pos, wire, 32);
    w->pos += 32;
    return ZCL_OK;
}

struct zcl_result ironwood_halo2_write_scalar(struct ironwood_halo2_transcript *t,
                                              struct ironwood_proof_writer *w,
                                              const struct pallas_fp *val)
{
    if (!t || !w || !val || w->pos > w->cap || w->cap - w->pos < 32)
        return ZCL_ERR(-1, "Proof writer overflow on scalar");
    uint8_t bytes[32];
    pallas_fp_write(bytes, val);
    struct zcl_result r = ironwood_halo2_transcript_scalar(t, bytes, sizeof bytes);
    if (!r.ok) return r;
    memcpy(w->buf + w->pos, bytes, sizeof bytes);
    w->pos += 32;
    return ZCL_OK;
}

struct zcl_result ironwood_halo2_squeeze_scalar(struct ironwood_halo2_transcript *t,
                                                struct pallas_fp *out)
{
    if (!t || !out) return ZCL_ERR(-1, "Missing challenge output");
    uint8_t wide[64], scalar[32];
    struct zcl_result r = ironwood_halo2_transcript_challenge(t, wide, sizeof wide);
    if (r.ok) r = ironwood_halo2_vesta_scalar(wide, sizeof wide, scalar, sizeof scalar);
    return r.ok ? pallas_fp_read(out, scalar) : r;
}

static void poly_scale_add(struct pallas_fp *acc, const struct pallas_fp *add,
                           const struct pallas_fp *scale, size_t n)
{
    iw_accel_init();
    struct pallas_fp scale_m;
    iw_fp_to_mont(&scale_m, scale);
    for (size_t i = 0; i < n; ++i) {
        struct pallas_fp am, tm, dm;
        iw_fp_to_mont(&am, &acc[i]);
        iw_fp_m_mul(&tm, &am, &scale_m);
        iw_fp_from_mont(&dm, &tm);
        iw_fp_m_add(&acc[i], &dm, &add[i]);
    }
}

static struct zcl_result build_q_prime(
    const struct pallas_fp *x, const struct pallas_fp *x2,
    const struct pallas_fp q_polys[IRONWOOD_MULTIOPEN_SETS][IRONWOOD_HALO2_DOMAIN_N],
    struct pallas_fp q_prime[IRONWOOD_HALO2_DOMAIN_N])
{
    static const unsigned card[IRONWOOD_MULTIOPEN_SETS] = {1, 2, 3, 3, 2};
    static const unsigned ridx[IRONWOOD_MULTIOPEN_SETS][3] = {
        {0}, {0, 1}, {0, 1, 2}, {0, 1, 3}, {0, 2}
    };
    struct pallas_fp omega, omega_inv, omega_m6, rot[4];
    struct zcl_result r = pallas_fp_omega(IRONWOOD_HALO2_DOMAIN_K, &omega);
    if (r.ok) r = pallas_fp_invert(&omega_inv, &omega);
    if (!r.ok) return r;
    pallas_fp_pow_u64(&omega_m6, &omega_inv, 6u);
    rot[0] = *x;
    pallas_fp_mul(&rot[1], x, &omega);
    pallas_fp_mul(&rot[2], x, &omega_inv);
    pallas_fp_mul(&rot[3], x, &omega_m6);

    struct pallas_fp *cur = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *cur, "halo2 q_prime cur");
    struct pallas_fp *nxt = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *nxt, "halo2 q_prime nxt");
    if (!cur || !nxt) { free(cur); free(nxt); return ZCL_ERR(-1, "Out of memory in build_q_prime"); }
    memset(q_prime, 0, IRONWOOD_HALO2_DOMAIN_N * sizeof *q_prime);
    for (unsigned s = 0; s < IRONWOOD_MULTIOPEN_SETS; ++s) {
        memcpy(cur, q_polys[s], IRONWOOD_HALO2_DOMAIN_N * sizeof *cur);
        for (unsigned j = 0; j < card[s]; ++j) {
            pallas_poly_div_x_minus_z(cur, IRONWOOD_HALO2_DOMAIN_N, &rot[ridx[s][j]], nxt);
            memcpy(cur, nxt, IRONWOOD_HALO2_DOMAIN_N * sizeof *cur);
        }
        poly_scale_add(q_prime, cur, x2, IRONWOOD_HALO2_DOMAIN_N);
    }
    free(nxt);
    free(cur);
    return ZCL_OK;
}

static struct pallas_fp inner_product_fp(const struct pallas_fp *a,
                                         const struct pallas_fp *b, size_t n)
{
    iw_accel_init();
    struct pallas_fp sum_m = {{0, 0, 0, 0}}, out;
    for (size_t i = 0; i < n; ++i) {
        struct pallas_fp am, bm, pm;
        iw_fp_to_mont(&am, &a[i]);
        iw_fp_to_mont(&bm, &b[i]);
        iw_fp_m_mul(&pm, &am, &bm);
        iw_fp_m_add(&sum_m, &sum_m, &pm);
    }
    iw_fp_from_mont(&out, &sum_m);
    return out;
}

/* Batch-invert Jacobian Z coordinates over Fq in Montgomery form. */
static struct zcl_result batch_to_affine_m(const struct vesta_point_m *pts,
                                           struct vesta_affine_m *out, size_t n)
{
    static const struct pallas_fq fq_one_m = {{
        UINT64_C(0x5b2b3e9cfffffffd), UINT64_C(0x992c350be3420567),
        UINT64_C(0xffffffffffffffff), UINT64_C(0x3fffffffffffffff)
    }};
    struct pallas_fq *prefix = zcl_calloc(n, sizeof *prefix, "vesta batch prefix");
    if (!prefix) return ZCL_ERR(-1, "Out of memory in Vesta batch normalize");
    struct pallas_fq acc = fq_one_m;
    for (size_t i = 0; i < n; ++i) {
        prefix[i] = acc;
        if (!iw_fq_is_zero_fast(&pts[i].z)) iw_fq_m_mul(&acc, &acc, &pts[i].z);
    }
    struct pallas_fq inv_all;
    struct zcl_result inv_r = iw_fq_m_invert(&inv_all, &acc);
    if (!inv_r.ok) { free(prefix); return inv_r; }
    for (size_t i = n; i > 0; --i) {
        size_t idx = i - 1;
        if (iw_fq_is_zero_fast(&pts[idx].z)) {
            memset(&out[idx], 0, sizeof out[idx]);
            out[idx].infinity = true;
            continue;
        }
        struct pallas_fq zi, zi2, zi3;
        iw_fq_m_mul(&zi, &inv_all, &prefix[idx]);
        iw_fq_m_mul(&inv_all, &inv_all, &pts[idx].z);
        iw_fq_m_mul(&zi2, &zi, &zi);
        iw_fq_m_mul(&zi3, &zi2, &zi);
        iw_fq_m_mul(&out[idx].x, &pts[idx].x, &zi2);
        iw_fq_m_mul(&out[idx].y, &pts[idx].y, &zi3);
        out[idx].infinity = false;
    }
    free(prefix);
    return ZCL_OK;
}

static struct zcl_result commit_ipa_cross(const struct vesta_affine_m *g_half,
                                          const struct pallas_fp *p_half,
                                          const struct pallas_fp *b_half,
                                          size_t half,
                                          const struct pallas_fp *z,
                                          const struct ironwood_halo2_basis *basis,
                                          struct ironwood_halo2_rng *rng,
                                          struct pallas_fp *rand_out,
                                          uint8_t wire[32], uint8_t aff[64])
{
    struct vesta_point_m msm_pt, u_term, base;
    struct zcl_result r = vesta_msm_pippenger_m(g_half, p_half, half, true, &msm_pt);
    if (!r.ok) return r;
    struct pallas_fp ip = inner_product_fp(p_half, b_half, half);
    struct pallas_fp uz;
    pallas_fp_mul(&uz, &ip, z);
    vesta_point_m_mul_wnaf(&u_term, &basis->u_m, &uz);
    vesta_point_m_add(&base, &msm_pt, &u_term);
    return ironwood_halo2_blind_nonidentity(&base, rng, rand_out, wire, aff);
}

struct ipa_collapse_ctx {
    struct pallas_fp *p_prime;
    struct pallas_fp *b;
    const struct vesta_affine_m *g_prime;
    struct vesta_point_m *g_tmp;
    size_t half;
    struct pallas_fp u_j;
    struct pallas_fp u_j_m;
    struct pallas_fp u_j_inv_m;
};

static void ipa_collapse_worker(void *arg, size_t lo, size_t hi, unsigned tid)
{
    (void)tid;
    struct ipa_collapse_ctx *ctx = arg;
    for (size_t i = lo; i < hi; ++i) {
        struct pallas_fp pm, tm, dm;
        iw_fp_to_mont(&pm, &ctx->p_prime[i + ctx->half]);
        iw_fp_m_mul(&tm, &pm, &ctx->u_j_inv_m);
        iw_fp_from_mont(&dm, &tm);
        iw_fp_m_add(&ctx->p_prime[i], &ctx->p_prime[i], &dm);

        iw_fp_to_mont(&pm, &ctx->b[i + ctx->half]);
        iw_fp_m_mul(&tm, &pm, &ctx->u_j_m);
        iw_fp_from_mont(&dm, &tm);
        iw_fp_m_add(&ctx->b[i], &ctx->b[i], &dm);

        struct vesta_point_m scaled;
        vesta_point_m_mul_wnaf(&scaled, &ctx->g_prime[i + ctx->half], &ctx->u_j);
        vesta_point_m_add_mixed(&ctx->g_tmp[i], &scaled, &ctx->g_prime[i]);
    }
}

static struct zcl_result ipa_collapse_round(struct pallas_fp *p_prime,
                                            struct pallas_fp *b,
                                            struct vesta_affine_m *g_prime,
                                            struct vesta_point_m *g_tmp,
                                            size_t half,
                                            const struct pallas_fp *u_j,
                                            const struct pallas_fp *u_j_inv)
{
    struct ipa_collapse_ctx ctx = {
        .p_prime = p_prime, .b = b, .g_prime = g_prime, .g_tmp = g_tmp,
        .half = half, .u_j = *u_j
    };
    iw_fp_to_mont(&ctx.u_j_m, u_j);
    iw_fp_to_mont(&ctx.u_j_inv_m, u_j_inv);
    if (half >= 16u) {
        ironwood_parallel_for(half, 16u, ipa_collapse_worker, &ctx);
    } else {
        ipa_collapse_worker(&ctx, 0u, half, 0u);
    }
    return batch_to_affine_m(g_tmp, g_prime, half);
}

static struct zcl_result ipa_rounds_prove(struct ironwood_halo2_transcript *t,
                                          struct ironwood_proof_writer *w,
                                          struct ironwood_halo2_rng *rng,
                                          const struct ironwood_halo2_basis *basis,
                                          struct pallas_fp *p_prime,
                                          struct pallas_fp *b,
                                          struct vesta_affine_m *g_prime,
                                          struct vesta_point_m *g_tmp,
                                          const struct pallas_fp *z,
                                          struct pallas_fp *f)
{
    for (unsigned round = 0; round < IRONWOOD_IPA_ROUNDS; ++round) {
        size_t half = (size_t)1u << (IRONWOOD_IPA_ROUNDS - round - 1u);
        struct pallas_fp l_rand, r_rand, u_j, u_j_inv, term;
        uint8_t l_wire[32], l_aff[64], r_wire[32], r_aff[64];
        struct zcl_result r = commit_ipa_cross(g_prime, p_prime + half, b, half,
                                               z, basis, rng, &l_rand, l_wire, l_aff);
        if (r.ok) r = commit_ipa_cross(g_prime + half, p_prime, b + half, half,
                                       z, basis, rng, &r_rand, r_wire, r_aff);
        if (r.ok) r = ironwood_halo2_write_point(t, w, l_wire, l_aff);
        if (r.ok) r = ironwood_halo2_write_point(t, w, r_wire, r_aff);
        if (r.ok) r = ironwood_halo2_squeeze_scalar(t, &u_j);
        if (r.ok) r = pallas_fp_invert(&u_j_inv, &u_j);
        if (r.ok) r = ipa_collapse_round(p_prime, b, g_prime, g_tmp, half, &u_j, &u_j_inv);
        if (!r.ok) return r;
        pallas_fp_mul(&term, &l_rand, &u_j_inv);
        pallas_fp_add(f, f, &term);
        pallas_fp_mul(&term, &r_rand, &u_j);
        pallas_fp_add(f, f, &term);
    }
    return ZCL_OK;
}

static struct zcl_result ipa_init_s_poly(struct ironwood_halo2_transcript *t,
                                         struct ironwood_proof_writer *w,
                                         struct ironwood_halo2_rng *rng,
                                         const struct pallas_fp *x3,
                                         struct pallas_fp *s_poly,
                                         struct pallas_fp *s_blind)
{
    struct zcl_result r = ZCL_OK;
    for (size_t i = 0; r.ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
        r = ironwood_halo2_rng_fp(rng, &s_poly[i]);
    if (!r.ok) return r;
    struct pallas_fp s_at_x3;
    uint8_t s_wire[32], s_aff[64];
    pallas_poly_eval(s_poly, IRONWOOD_HALO2_DOMAIN_N, x3, &s_at_x3);
    pallas_fp_sub(&s_poly[0], &s_poly[0], &s_at_x3);
    r = ironwood_halo2_commit_nonidentity(s_poly, rng, s_blind, s_wire, s_aff);
    return r.ok ? ironwood_halo2_write_point(t, w, s_wire, s_aff) : r;
}

static void ipa_prepare_vectors(const struct pallas_fp *s_poly, const struct pallas_fp *p_poly,
                                const struct pallas_fp *s_blind, const struct pallas_fp *p_blind,
                                const struct pallas_fp *xi, const struct pallas_fp *x3,
                                struct pallas_fp *p_prime, struct pallas_fp *b,
                                struct pallas_fp *f)
{
    struct pallas_fp v, x3_m, cur_m, one = {{1, 0, 0, 0}};
    memcpy(p_prime, s_poly, IRONWOOD_HALO2_DOMAIN_N * sizeof *p_prime);
    poly_scale_add(p_prime, p_poly, xi, IRONWOOD_HALO2_DOMAIN_N);
    pallas_poly_eval(p_prime, IRONWOOD_HALO2_DOMAIN_N, x3, &v);
    pallas_fp_sub(&p_prime[0], &p_prime[0], &v);
    pallas_fp_mul(f, s_blind, xi);
    pallas_fp_add(f, f, p_blind);
    iw_fp_to_mont(&x3_m, x3);
    iw_fp_to_mont(&cur_m, &one);
    for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i) {
        iw_fp_from_mont(&b[i], &cur_m);
        iw_fp_m_mul(&cur_m, &cur_m, &x3_m);
    }
}

static struct zcl_result ipa_prove(struct ironwood_halo2_transcript *t,
                                   struct ironwood_proof_writer *w,
                                   struct ironwood_halo2_rng *rng,
                                   const struct pallas_fp p_poly[IRONWOOD_HALO2_DOMAIN_N],
                                   const struct pallas_fp *p_blind,
                                   const struct pallas_fp *x3)
{
    const struct ironwood_halo2_basis *basis = NULL;
    struct zcl_result r = ironwood_halo2_basis_get(&basis);
    if (!r.ok) return r;

    struct pallas_fp *s_poly = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *s_poly, "ipa s_poly");
    struct pallas_fp *p_prime = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *p_prime, "ipa p_prime");
    struct pallas_fp *b = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *b, "ipa b");
    struct vesta_affine_m *g_prime = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *g_prime, "ipa g");
    struct vesta_point_m *g_tmp = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N / 2u, sizeof *g_tmp, "ipa g_tmp");
    if (!s_poly || !p_prime || !b || !g_prime || !g_tmp) {
        free(g_tmp); free(g_prime); free(b); free(p_prime); free(s_poly);
        return ZCL_ERR(-1, "Out of memory in IPA prover");
    }

    struct pallas_fp s_blind, xi, z, f;
    r = ipa_init_s_poly(t, w, rng, x3, s_poly, &s_blind);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, &xi);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, &z);
    if (r.ok) {
        ipa_prepare_vectors(s_poly, p_poly, &s_blind, p_blind, &xi, x3, p_prime, b, &f);
        memcpy(g_prime, basis->g_m, IRONWOOD_HALO2_DOMAIN_N * sizeof *g_prime);
        r = ipa_rounds_prove(t, w, rng, basis, p_prime, b, g_prime, g_tmp, &z, &f);
    }
    if (r.ok) r = ironwood_halo2_write_scalar(t, w, &p_prime[0]);
    if (r.ok) r = ironwood_halo2_write_scalar(t, w, &f);

    free(g_tmp); free(g_prime); free(b); free(p_prime); free(s_poly);
    return r;
}

static struct zcl_result multiopen_write_u_and_fold(
    struct ironwood_halo2_transcript *t, struct ironwood_proof_writer *w,
    const struct pallas_fp q_polys[IRONWOOD_MULTIOPEN_SETS][IRONWOOD_HALO2_DOMAIN_N],
    const struct pallas_fp q_blinds[IRONWOOD_MULTIOPEN_SETS],
    const struct pallas_fp *x3, struct pallas_fp q_prime[IRONWOOD_HALO2_DOMAIN_N],
    struct pallas_fp *p_blind)
{
    struct zcl_result r = ZCL_OK;
    for (unsigned s = 0; r.ok && s < IRONWOOD_MULTIOPEN_SETS; ++s) {
        struct pallas_fp u_s;
        pallas_poly_eval(q_polys[s], IRONWOOD_HALO2_DOMAIN_N, x3, &u_s);
        r = ironwood_halo2_write_scalar(t, w, &u_s);
    }
    struct pallas_fp x4;
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, &x4);
    for (unsigned s = 0; r.ok && s < IRONWOOD_MULTIOPEN_SETS; ++s) {
        poly_scale_add(q_prime, q_polys[s], &x4, IRONWOOD_HALO2_DOMAIN_N);
        struct pallas_fp tmp;
        pallas_fp_mul(&tmp, p_blind, &x4);
        pallas_fp_add(p_blind, &tmp, &q_blinds[s]);
    }
    return r;
}

struct zcl_result ironwood_halo2_multiopen_ipa_prove(
    struct ironwood_halo2_transcript *t,
    struct ironwood_proof_writer *w,
    struct ironwood_halo2_rng *rng,
    const struct pallas_fp *x,
    const struct pallas_fp q_polys[IRONWOOD_MULTIOPEN_SETS][IRONWOOD_HALO2_DOMAIN_N],
    const struct pallas_fp q_blinds[IRONWOOD_MULTIOPEN_SETS])
{
    if (!t || !w || !rng || !x || !q_polys || !q_blinds)
        return ZCL_ERR(-1, "Missing multiopen prover argument");
    struct pallas_fp *q_prime = zcl_calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *q_prime, "halo2 q_prime");
    if (!q_prime) return ZCL_ERR(-1, "Out of memory in multiopen prover");

    struct pallas_fp x2, x3, p_blind;
    uint8_t qp_wire[32], qp_aff[64];
    struct zcl_result r = ironwood_halo2_squeeze_scalar(t, &x2);
    if (r.ok) r = build_q_prime(x, &x2, q_polys, q_prime);
    if (r.ok) r = ironwood_halo2_commit_nonidentity(q_prime, rng, &p_blind, qp_wire, qp_aff);
    if (r.ok) r = ironwood_halo2_write_point(t, w, qp_wire, qp_aff);
    if (r.ok) r = ironwood_halo2_squeeze_scalar(t, &x3);
    if (r.ok) r = multiopen_write_u_and_fold(t, w, q_polys, q_blinds, &x3, q_prime, &p_blind);
    if (r.ok) r = ipa_prove(t, w, rng, q_prime, &p_blind, &x3);
    free(q_prime);
    return r;
}
