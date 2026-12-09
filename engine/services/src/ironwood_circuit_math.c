/* purpose: Pure C23 Pallas affine math, Tonelli-Shanks sqrt, and Orchard fixed-base tables. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_circuit_math.h"
#include "ironwood_ntt.h"
#include "services/ironwood_resident_params.h"
#include <pthread.h>
#include <string.h>

/* (t - 1) / 2 where p - 1 = 2^32 * t. */
static const uint64_t k_fp_tm1_div2[4] = {
    UINT64_C(0x04a67c8dcc969876), UINT64_C(0x0000000011234c7e),
    UINT64_C(0x0000000000000000), UINT64_C(0x0000000020000000)
};

/* Orchard 6 fixed-base uncompressed generators (x, y in 32-byte LE Pallas Fp). */
static const uint8_t k_gen_xy[IW_BASE_COUNT][2][32] = {
    /* IW_BASE_NULLIFIER_K */
    {{117,202,71,228,167,106,111,211,155,219,181,204,146,177,126,94,207,201,244,250,113,85,55,46,141,25,168,156,22,170,231,37},
     {204,1,224,26,226,220,184,45,51,180,193,193,158,164,224,95,117,255,8,32,68,115,4,136,132,51,26,27,133,31,92,21}},
    /* IW_BASE_COMMIT_IVK_R */
    {{24,161,248,95,110,72,35,152,199,237,26,211,226,127,149,2,72,137,128,64,10,41,52,22,78,19,112,80,205,44,162,37},
     {169,221,127,227,179,147,231,63,199,166,88,27,251,66,68,107,148,87,75,40,196,144,200,194,235,250,162,102,153,210,207,41}},
    /* IW_BASE_VALUE_COMMIT_R */
    {{145,90,60,136,104,198,195,14,47,128,144,238,69,215,110,64,72,32,141,234,91,35,102,79,187,9,164,15,85,68,244,7},
     {202,217,114,167,200,70,47,14,70,129,146,243,241,41,146,39,194,183,111,228,201,44,86,33,140,98,38,175,119,103,19,36}},
    /* IW_BASE_NOTE_COMMIT_R */
    {{19,110,252,15,72,44,2,44,124,164,20,252,92,197,158,35,242,61,111,147,171,159,35,205,51,69,169,40,195,6,178,38},
     {227,55,207,34,198,83,65,195,246,220,224,35,120,192,199,121,198,225,102,35,47,26,84,169,76,192,109,104,75,86,222,60}},
    /* IW_BASE_SPEND_AUTH_G */
    {{99,201,117,184,132,114,26,141,12,161,112,123,227,12,127,12,95,68,95,62,124,24,141,59,6,214,241,40,179,35,85,55},
     {201,59,12,123,129,62,227,76,216,189,5,192,254,20,201,223,251,36,214,254,252,188,16,123,219,102,26,223,127,53,208,26}},
    /* IW_BASE_VALUE_COMMIT_V */
    {{103,67,249,58,110,189,167,42,140,124,90,43,127,163,4,254,50,178,155,79,112,106,168,247,66,15,61,142,122,89,112,47},
     {142,242,90,175,126,196,19,164,219,227,255,167,102,167,158,29,66,108,109,19,99,127,145,30,175,25,25,49,105,81,14,45}}
};

static const uint32_t k_z_nullifier_k[IW_FIXED_WINDOWS_FULL] = {
    34374,173069,40776,220066,45494,37762,5245,11979,33386,238556,128731,12128,89982,85351,9804,
    12820,80455,100009,24382,17854,26367,7067,102106,64293,114999,172304,36687,11287,66386,41470,
    182654,12214,36528,16257,26179,15660,106189,211703,12936,2506,149799,82965,117810,98881,296,
    146201,63200,31766,78221,6587,27974,126041,19927,79339,210060,127148,10109,19815,107452,10296,
    642,11828,3985,2984,30806,12554,1815,19894,16790,33748,12879,1742,30858,118563,26855,
    75617,10167,17660,33638,89236,50234,30489,67488,50229,29277
};
static const uint32_t k_z_commit_ivk_r[IW_FIXED_WINDOWS_FULL] = {
    18172,17390,61749,65182,33835,155942,26189,52444,40096,139582,99218,20669,291337,12465,132211,
    75527,68003,95835,237325,21348,35494,215451,49456,6332,99036,224845,25324,23649,83567,20531,
    9280,72505,136089,21180,132741,32676,18421,107173,45630,24851,53914,156083,104170,103364,25728,
    9482,140699,42185,285585,342,78646,326807,68908,10376,335378,138003,41031,105432,37682,15886,
    9325,42470,27439,11884,13979,214340,53073,76228,67906,44696,178502,130216,4242,142464,211101,
    13210,66616,103624,7870,143575,13058,27070,30734,41157,2955
};
static const uint32_t k_z_value_commit_r[IW_FIXED_WINDOWS_FULL] = {
    181916,22148,340526,80718,104958,86894,43381,1060,82130,4741,55897,4304,114469,20503,25001,
    62408,52978,35893,72071,154369,67304,7299,27960,42929,51869,89967,62210,59433,47868,32536,
    105000,1546,2116,18717,50694,22864,254428,54966,108762,46706,65730,45555,7376,50051,24773,
    74636,44806,23223,78561,50668,7380,13697,171970,269484,25534,5098,79584,6889,21432,73095,
    36745,37350,6274,5179,50216,12007,44029,88199,70401,14120,19017,2423,26494,34954,126293,
    167379,136922,45619,30331,22632,163228,12997,4461,32320,13430
};
static const uint32_t k_z_note_commit_r[IW_FIXED_WINDOWS_FULL] = {
    253356,149209,114903,10575,6973,30969,55415,206450,18453,24528,13099,213949,29959,49929,80867,
    17465,43715,80241,55983,132629,66101,24136,31372,107975,161748,24107,72184,9338,232543,13519,
    33536,32530,130885,41578,18166,91947,59796,35560,5631,158600,24695,42654,138331,11268,54733,
    92869,33770,169166,94853,7006,117687,8073,11865,15349,186445,7696,25167,30146,277659,53921,
    19594,41306,30172,8124,46133,38659,61965,92134,43958,86662,2047,3542,20976,7411,53574,
    38271,48233,65338,30516,41201,40964,8563,36035,6334,176
};
static const uint32_t k_z_spend_auth_g[IW_FIXED_WINDOWS_FULL] = {
    49707,15701,45931,163127,41654,212130,34473,25205,4118,10240,12264,22866,203610,18808,13851,
    62448,62380,94497,39496,73216,32037,32774,61690,39173,74580,84678,23418,103090,34763,19801,
    54976,196082,131117,20556,58936,139049,49530,488,2129,44219,64328,38875,58430,34536,84014,
    15455,38059,15915,26893,100337,120701,98937,37075,35293,8351,8361,273432,717,3253,40140,
    28024,95195,41937,200127,95471,103562,75737,4182,362357,15219,136680,168274,25085,5925,254392,
    93041,56204,46757,109788,100797,80349,87315,77372,96572,18965
};
static const uint32_t k_z_value_commit_v[IW_FIXED_WINDOWS_SHORT] = {
    163547,76040,88852,128479,54088,89871,39598,144309,43471,102492,741,55288,33756,77312,12095,
    48253,45718,202901,33132,71081,152108,169712
};

static bool fp_is_one(const struct pallas_fp *a)
{
    return a->limb[0] == 1u && (a->limb[1] | a->limb[2] | a->limb[3]) == 0;
}

static bool fp_equal(const struct pallas_fp *a, const struct pallas_fp *b)
{
    return ((a->limb[0] ^ b->limb[0]) | (a->limb[1] ^ b->limb[1]) |
            (a->limb[2] ^ b->limb[2]) | (a->limb[3] ^ b->limb[3])) == 0;
}

static void fp_pow_limbs(struct pallas_fp *out, const struct pallas_fp *base, const uint64_t exp[4])
{
    struct pallas_fp acc = {{1, 0, 0, 0}}, b = *base;
    for (size_t w = 0; w < 4u; ++w) {
        uint64_t v = exp[w];
        for (unsigned bit = 0; bit < 64u; ++bit) {
            if (v & 1u) pallas_fp_mul(&acc, &acc, &b);
            pallas_fp_mul(&b, &b, &b);
            v >>= 1;
        }
    }
    *out = acc;
}

struct zcl_result pallas_fp_sqrt(struct pallas_fp *out, const struct pallas_fp *a)
{
    if (!out || !a) return ZCL_ERR(-1, "Missing pallas_fp_sqrt argument");
    if (pallas_fp_is_zero(a)) { memset(out, 0, sizeof *out); return ZCL_OK; }

    struct pallas_fp w, x, b, z, check;
    struct zcl_result zr = pallas_fp_omega(32u, &z);
    if (!zr.ok) return zr;
    fp_pow_limbs(&w, a, k_fp_tm1_div2);
    pallas_fp_mul(&x, a, &w);
    pallas_fp_mul(&b, &x, &w);
    unsigned v = 32u;
    while (!fp_is_one(&b)) {
        struct pallas_fp t = b;
        unsigned k = 0;
        while (!fp_is_one(&t) && k < v) { pallas_fp_mul(&t, &t, &t); ++k; }
        if (k == v) return ZCL_ERR(-1, "Pallas Fp element is a quadratic non-residue");
        struct pallas_fp g = z;
        for (unsigned i = 0; i + k + 1u < v; ++i) pallas_fp_mul(&g, &g, &g);
        pallas_fp_mul(&x, &x, &g);
        pallas_fp_mul(&z, &g, &g);
        pallas_fp_mul(&b, &b, &z);
        v = k;
    }
    pallas_fp_mul(&check, &x, &x);
    if (!fp_equal(&check, a)) return ZCL_ERR(-1, "Pallas Fp sqrt verification failed");
    *out = x;
    return ZCL_OK;
}

struct zcl_result pallas_point_to_affine(const struct pallas_point *p, struct pallas_affine *out)
{
    if (!p || !out) return ZCL_ERR(-1, "Missing Pallas affine output");
    if (pallas_fp_is_zero(&p->z)) {
        memset(out, 0, sizeof *out);
        out->infinity = true;
        return ZCL_OK;
    }
    struct pallas_fp zi, zi2, zi3;
    struct zcl_result r = pallas_fp_invert(&zi, &p->z);
    if (!r.ok) return r;
    pallas_fp_mul(&zi2, &zi, &zi);
    pallas_fp_mul(&zi3, &zi2, &zi);
    pallas_fp_mul(&out->x, &p->x, &zi2);
    pallas_fp_mul(&out->y, &p->y, &zi3);
    out->infinity = false;
    return ZCL_OK;
}

void pallas_point_from_affine(struct pallas_point *out, const struct pallas_affine *a)
{
    if (a->infinity) { memset(out, 0, sizeof *out); return; }
    out->x = a->x;
    out->y = a->y;
    out->z = (struct pallas_fp){{1, 0, 0, 0}};
}

struct zcl_result pallas_point_decode_affine(const uint8_t enc[32], struct pallas_affine *out)
{
    if (!enc || !out) return ZCL_ERR(-1, "Missing Pallas decode argument");
    uint8_t or_all = 0;
    for (size_t i = 0; i < 32u; ++i) or_all |= enc[i];
    if (or_all == 0) {
        memset(out, 0, sizeof *out);
        out->infinity = true;
        return ZCL_OK;
    }
    uint8_t xb[32];
    memcpy(xb, enc, 32);
    unsigned sign = (xb[31] >> 7) & 1u;
    xb[31] &= 0x7fu;
    struct pallas_fp x, x2, rhs, y, five = {{5, 0, 0, 0}};
    struct zcl_result r = pallas_fp_read(&x, xb);
    if (!r.ok) return r;
    pallas_fp_mul(&x2, &x, &x);
    pallas_fp_mul(&rhs, &x2, &x);
    pallas_fp_add(&rhs, &rhs, &five);
    r = pallas_fp_sqrt(&y, &rhs);
    if (!r.ok) return r;
    if ((y.limb[0] & 1u) != sign) pallas_fp_neg(&y, &y);
    out->x = x;
    out->y = y;
    out->infinity = false;
    return ZCL_OK;
}

void pallas_affine_add_complete(const struct pallas_affine *p, const struct pallas_affine *q,
                                struct pallas_affine *out)
{
    if (p->infinity) { *out = *q; return; }
    if (q->infinity) { *out = *p; return; }
    struct pallas_point jp, jq, jr;
    pallas_point_from_affine(&jp, p);
    pallas_point_from_affine(&jq, q);
    pallas_point_add(&jr, &jp, &jq);
    if (!pallas_point_to_affine(&jr, out).ok) {
        memset(out, 0, sizeof *out);
        out->infinity = true;
    }
}

struct zcl_result pallas_affine_mul_fq(const struct pallas_affine *base,
                                       const struct pallas_fq *scalar,
                                       struct pallas_affine *out)
{
    if (!base || !scalar || !out) return ZCL_ERR(-1, "Missing Pallas scalar mul argument");
    if (base->infinity || pallas_fq_is_zero(scalar)) {
        memset(out, 0, sizeof *out);
        out->infinity = true;
        return ZCL_OK;
    }
    uint8_t sb[32];
    pallas_fq_write(sb, scalar);
    struct pallas_point jp, jr;
    pallas_point_from_affine(&jp, base);
    pallas_point_multiply(&jr, &jp, sb);
    return pallas_point_to_affine(&jr, out);
}

/* Degree-7 Lagrange interpolation of y[0..7] at x = 0..7 in Pallas Fp. */
static struct zcl_result lagrange_interp_8(const struct pallas_fp ys[IW_FIXED_H],
                                           struct pallas_fp coeffs[IW_FIXED_H])
{
    memset(coeffs, 0, IW_FIXED_H * sizeof *coeffs);
    for (unsigned i = 0; i < IW_FIXED_H; ++i) {
        struct pallas_fp num[IW_FIXED_H];
        memset(num, 0, sizeof num);
        num[0] = (struct pallas_fp){{1, 0, 0, 0}};
        struct pallas_fp denom = {{1, 0, 0, 0}}, xi = {{i, 0, 0, 0}};
        for (unsigned j = 0; j < IW_FIXED_H; ++j) {
            if (j == i) continue;
            struct pallas_fp xj = {{j, 0, 0, 0}}, diff;
            pallas_fp_sub(&diff, &xi, &xj);
            pallas_fp_mul(&denom, &denom, &diff);
            /* Multiply num(X) by (X - j) */
            for (unsigned d = IW_FIXED_H - 1u; d > 0; --d) {
                struct pallas_fp prod;
                pallas_fp_mul(&prod, &num[d], &xj);
                pallas_fp_sub(&num[d], &num[d - 1u], &prod);
            }
            struct pallas_fp p0;
            pallas_fp_mul(&p0, &num[0], &xj);
            pallas_fp_neg(&num[0], &p0);
        }
        struct pallas_fp scale, inv_d;
        struct zcl_result r = pallas_fp_invert(&inv_d, &denom);
        if (!r.ok) return r;
        pallas_fp_mul(&scale, &ys[i], &inv_d);
        for (unsigned d = 0; d < IW_FIXED_H; ++d) {
            struct pallas_fp term;
            pallas_fp_mul(&term, &num[d], &scale);
            pallas_fp_add(&coeffs[d], &coeffs[d], &term);
        }
    }
    return ZCL_OK;
}

static struct zcl_result build_fixed_window(const struct pallas_affine *gen,
                                            size_t w, size_t num_windows,
                                            const struct pallas_fq *pow8,
                                            const struct pallas_fq *offset_sum,
                                            uint32_t z_val,
                                            struct ironwood_fixed_base_table *tbl)
{
    struct pallas_fp xs[IW_FIXED_H], z_fp = {{z_val, 0, 0, 0}};
    tbl->z[w] = z_val;
    for (unsigned k = 0; k < IW_FIXED_H; ++k) {
        struct pallas_fq sc, kf = {{k, 0, 0, 0}};
        if (w + 1u < num_windows) {
            struct pallas_fq kp2 = {{k + 2u, 0, 0, 0}};
            pallas_fq_mul(&sc, &kp2, pow8);
        } else {
            pallas_fq_mul(&sc, &kf, pow8);
            pallas_fq_sub(&sc, &sc, offset_sum);
        }
        struct zcl_result r = pallas_affine_mul_fq(gen, &sc, &tbl->pts[w][k]);
        if (!r.ok || tbl->pts[w][k].infinity)
            return ZCL_ERR(-1, "Invalid fixed-base window multiple");
        xs[k] = tbl->pts[w][k].x;
        struct pallas_fp ypz;
        pallas_fp_add(&ypz, &tbl->pts[w][k].y, &z_fp);
        r = pallas_fp_sqrt(&tbl->u[w][k], &ypz);
        if (!r.ok) return r;
    }
    return lagrange_interp_8(xs, tbl->lagrange[w]);
}

static struct zcl_result build_one_fixed_base(enum ironwood_fixed_base_id id,
                                              struct ironwood_fixed_base_table *tbl)
{
    static const uint32_t *const z_ptrs[IW_BASE_COUNT] = {
        k_z_nullifier_k, k_z_commit_ivk_r, k_z_value_commit_r,
        k_z_note_commit_r, k_z_spend_auth_g, k_z_value_commit_v
    };
    memset(tbl, 0, sizeof *tbl);
    tbl->num_windows = (id == IW_BASE_VALUE_COMMIT_V) ? IW_FIXED_WINDOWS_SHORT : IW_FIXED_WINDOWS_FULL;
    struct zcl_result r = pallas_fp_read(&tbl->generator.x, k_gen_xy[id][0]);
    if (r.ok) r = pallas_fp_read(&tbl->generator.y, k_gen_xy[id][1]);
    if (!r.ok) return r;
    tbl->generator.infinity = false;

    struct pallas_fq eight = {{8, 0, 0, 0}}, two = {{2, 0, 0, 0}};
    struct pallas_fq pow8 = {{1, 0, 0, 0}}, sum = {{0, 0, 0, 0}};
    for (size_t w = 0; w + 1u < tbl->num_windows; ++w) {
        struct pallas_fq term;
        pallas_fq_mul(&term, &two, &pow8);
        pallas_fq_add(&sum, &sum, &term);
        pallas_fq_mul(&pow8, &pow8, &eight);
    }
    pow8 = (struct pallas_fq){{1, 0, 0, 0}};
    for (size_t w = 0; r.ok && w < tbl->num_windows; ++w) {
        r = build_fixed_window(&tbl->generator, w, tbl->num_windows, &pow8, &sum, z_ptrs[id][w], tbl);
        pallas_fq_mul(&pow8, &pow8, &eight);
    }
    return r;
}

static pthread_once_t g_fixed_once = PTHREAD_ONCE_INIT;
static struct ironwood_fixed_base_table g_fixed_tables[IW_BASE_COUNT];
static bool g_fixed_ok = false;

static void init_fixed_tables_once(void)
{
    bool ok = true;
    for (int id = 0; ok && id < IW_BASE_COUNT; ++id)
        ok = build_one_fixed_base((enum ironwood_fixed_base_id)id, &g_fixed_tables[id]).ok;
    g_fixed_ok = ok;
}

struct zcl_result ironwood_fixed_base_get(enum ironwood_fixed_base_id id,
                                          const struct ironwood_fixed_base_table **out)
{
    if (!out || id < 0 || id >= IW_BASE_COUNT)
        return ZCL_ERR(-1, "Invalid Orchard fixed base id");
    pthread_once(&g_fixed_once, init_fixed_tables_once);
    if (!g_fixed_ok) return ZCL_ERR(-1, "Failed to precompute Orchard fixed bases");
    *out = &g_fixed_tables[id];
    return ZCL_OK;
}

static pthread_once_t g_sins_once = PTHREAD_ONCE_INIT;
static struct ironwood_sinsemilla_generators g_sins;
static bool g_sins_ok = false;

static void init_sins_once(void)
{
    size_t sz = 0;
    const uint8_t *raw = ironwood_resident_merkle_parameters(&sz);
    if (!raw || sz != (1u + IW_SINSEMILLA_N) * 32u) return;
    bool ok = pallas_point_decode_affine(raw, &g_sins.q_merkle).ok;
    for (size_t i = 0; ok && i < IW_SINSEMILLA_N; ++i)
        ok = pallas_point_decode_affine(raw + (1u + i) * 32u, &g_sins.s[i]).ok;
    g_sins_ok = ok;
}

struct zcl_result ironwood_sinsemilla_table_get(const struct ironwood_sinsemilla_generators **out)
{
    if (!out) return ZCL_ERR(-1, "Missing Sinsemilla generator table output");
    pthread_once(&g_sins_once, init_sins_once);
    if (!g_sins_ok) return ZCL_ERR(-1, "Failed to decode Sinsemilla generators");
    *out = &g_sins;
    return ZCL_OK;
}

