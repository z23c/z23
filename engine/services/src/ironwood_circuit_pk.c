/* purpose: Build and cache the verified PostNu6_3 proving key in pure C23. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_circuit_pk.h"
#include "ironwood_circuit_math.h"
#include "ironwood_circuit_pk_tables.h"
#include "ironwood_ntt.h"
#include "util/safe_alloc.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t k_pk_delta_bytes[32] = {
    0xa2,0x9b,0x7b,0xdd,0x20,0xcd,0x6c,0x6a,0x36,0x56,0xee,0x3e,0xf1,0xf3,0xe4,0xf5,
    0x9d,0x04,0xa5,0x12,0x71,0x5b,0x45,0xbd,0x6c,0xab,0x06,0x00,0x0f,0x7d,0x75,0x0a
};

static struct zcl_result fill_fixed_sinsemilla(
    struct pallas_fp fixed[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N])
{
    const struct ironwood_sinsemilla_generators *sg = NULL;
    struct zcl_result r = ironwood_sinsemilla_table_get(&sg);
    if (!r.ok) return r;
    for (size_t i = 0; i < IW_SINSEMILLA_N; ++i) {
        fixed[1][i].limb[0] = (uint64_t)i;
        fixed[11][i] = sg->s[i].x;
        fixed[12][i] = sg->s[i].y;
    }
    for (size_t i = IW_SINSEMILLA_N; i < IRONWOOD_HALO2_USABLE_ROWS; ++i) {
        fixed[11][i] = sg->s[0].x;
        fixed[12][i] = sg->s[0].y;
    }
    return ZCL_OK;
}

static struct zcl_result fill_fixed_ecc_bases(
    struct pallas_fp fixed[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N])
{
    static const struct { enum ironwood_fixed_base_id id; size_t row; } slots[7] = {
        { IW_BASE_NULLIFIER_K,    247u },
        { IW_BASE_COMMIT_IVK_R,   333u },
        { IW_BASE_VALUE_COMMIT_R, 418u },
        { IW_BASE_NOTE_COMMIT_R,  503u },
        { IW_BASE_NOTE_COMMIT_R,  588u },
        { IW_BASE_SPEND_AUTH_G,   673u },
        { IW_BASE_VALUE_COMMIT_V, 1658u }
    };
    static const size_t lc_cols[IW_FIXED_H] = {0u, 3u, 4u, 5u, 6u, 7u, 8u, 9u};
    for (size_t s = 0; s < 7u; ++s) {
        const struct ironwood_fixed_base_table *tbl = NULL;
        struct zcl_result r = ironwood_fixed_base_get(slots[s].id, &tbl);
        if (!r.ok) return r;
        for (size_t w = 0; w < tbl->num_windows; ++w) {
            size_t row = slots[s].row + w;
            fixed[2][row] = (struct pallas_fp){{tbl->z[w], 0, 0, 0}};
            for (size_t k = 0; k < IW_FIXED_H; ++k)
                fixed[lc_cols[k]][row] = tbl->lagrange[w][k];
        }
    }
    return ZCL_OK;
}

static void fill_fixed_poseidon(
    struct pallas_fp fixed[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N])
{
    struct pallas_fp rc[64][3], mds[3][3];
    ironwood_poseidon_p128_params(rc, mds);
    for (size_t i = 0; i < 4u; ++i)
        for (size_t c = 0; c < 3u; ++c)
            fixed[4u + c][1606u + i] = rc[i][c];
    for (size_t i = 0; i < 28u; ++i) {
        for (size_t c = 0; c < 3u; ++c) {
            fixed[4u + c][1610u + i] = rc[4u + 2u * i][c];
            fixed[7u + c][1610u + i] = rc[4u + 2u * i + 1u][c];
        }
    }
    for (size_t i = 0; i < 4u; ++i)
        for (size_t c = 0; c < 3u; ++c)
            fixed[4u + c][1638u + i] = rc[60u + i][c];
}

static struct zcl_result fill_fixed_consts_and_selectors(
    struct pallas_fp fixed[IRONWOOD_HALO2_NUM_FIXED][IRONWOOD_HALO2_DOMAIN_N])
{
    struct pallas_fp pool[sizeof k_pk_const_pool / sizeof k_pk_const_pool[0]];
    for (size_t i = 0; i < sizeof pool / sizeof pool[0]; ++i) {
        struct zcl_result r = pallas_fp_read(&pool[i], k_pk_const_pool[i]);
        if (!r.ok) return r;
    }
    for (size_t i = 0; i < sizeof k_pk_f0_consts / sizeof k_pk_f0_consts[0]; ++i)
        fixed[0][k_pk_f0_consts[i].row] = pool[k_pk_f0_consts[i].idx];
    for (size_t i = 0; i < sizeof k_pk_f3_consts / sizeof k_pk_f3_consts[0]; ++i)
        fixed[3][k_pk_f3_consts[i].row] = pool[k_pk_f3_consts[i].idx];
    for (size_t i = 0; i < sizeof k_pk_sel_runs / sizeof k_pk_sel_runs[0]; ++i) {
        size_t col = k_pk_sel_runs[i].col;
        struct pallas_fp val = {{k_pk_sel_runs[i].val, 0, 0, 0}};
        for (size_t k = 0; k < k_pk_sel_runs[i].len; ++k)
            fixed[col][k_pk_sel_runs[i].row + k] = val;
    }
    return ZCL_OK;
}

static struct zcl_result fill_sigma(
    struct pallas_fp sigma[IRONWOOD_HALO2_NUM_SIGMA][IRONWOOD_HALO2_DOMAIN_N])
{
    struct pallas_fp w11, delta;
    struct zcl_result r = pallas_fp_omega(IRONWOOD_HALO2_DOMAIN_K, &w11);
    if (r.ok) r = pallas_fp_read(&delta, k_pk_delta_bytes);
    if (!r.ok) return r;

    struct pallas_fp wp[IRONWOOD_HALO2_DOMAIN_N], dp[IRONWOOD_HALO2_NUM_SIGMA];
    wp[0] = (struct pallas_fp){{1, 0, 0, 0}};
    for (size_t i = 1; i < IRONWOOD_HALO2_DOMAIN_N; ++i) pallas_fp_mul(&wp[i], &wp[i - 1], &w11);
    dp[0] = (struct pallas_fp){{1, 0, 0, 0}};
    for (size_t c = 1; c < IRONWOOD_HALO2_NUM_SIGMA; ++c) pallas_fp_mul(&dp[c], &dp[c - 1], &delta);

    for (size_t c = 0; c < IRONWOOD_HALO2_NUM_SIGMA; ++c)
        for (size_t row = 0; row < IRONWOOD_HALO2_DOMAIN_N; ++row)
            pallas_fp_mul(&sigma[c][row], &dp[c], &wp[row]);

    for (size_t i = 0; i < sizeof k_pk_sigma_pairs / sizeof k_pk_sigma_pairs[0]; ++i) {
        size_t sc = k_pk_sigma_pairs[i][0] >> 11u, sr = k_pk_sigma_pairs[i][0] & 2047u;
        size_t dc = k_pk_sigma_pairs[i][1] >> 11u, dr = k_pk_sigma_pairs[i][1] & 2047u;
        pallas_fp_mul(&sigma[sc][sr], &dp[dc], &wp[dr]);
    }
    return ZCL_OK;
}

static pthread_once_t g_pk_once = PTHREAD_ONCE_INIT;
static struct ironwood_proving_key *g_pk = NULL;

static void init_pk_once(void)
{
    struct pallas_fp (*fixed)[IRONWOOD_HALO2_DOMAIN_N] =
        zcl_calloc(IRONWOOD_HALO2_NUM_FIXED, sizeof *fixed, "pk fixed");
    struct pallas_fp (*sigma)[IRONWOOD_HALO2_DOMAIN_N] =
        zcl_calloc(IRONWOOD_HALO2_NUM_SIGMA, sizeof *sigma, "pk sigma");
    if (!fixed || !sigma) { free(sigma); free(fixed); return; }

    struct ironwood_proving_key *pk = NULL;
    struct zcl_result r = fill_fixed_sinsemilla(fixed);
    if (r.ok) r = fill_fixed_ecc_bases(fixed);
    if (r.ok) fill_fixed_poseidon(fixed);
    if (r.ok) r = fill_fixed_consts_and_selectors(fixed);
    if (r.ok) r = fill_sigma(sigma);
    if (r.ok) r = ironwood_proving_key_create(fixed, sigma, &pk);
    if (r.ok) r = ironwood_proving_key_verify_vk(pk);
    if (r.ok) g_pk = pk;
    else ironwood_proving_key_destroy(pk);

    free(sigma);
    free(fixed);
}

struct zcl_result ironwood_circuit_pk_get(const struct ironwood_proving_key **out)
{
    if (!out) return ZCL_ERR(-1, "Missing proving key output");
    pthread_once(&g_pk_once, init_pk_once);
    if (!g_pk) return ZCL_ERR(-1, "Failed to initialize and verify PostNu6_3 proving key");
    *out = g_pk;
    return ZCL_OK;
}

