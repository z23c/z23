/* purpose: Constant-time RedPallas spend-auth, binding signing and value commits. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_sign.h"
#include "ironwood_fq.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/blake2b.h"
#include <string.h>

static const uint8_t redpallas_personal[16] = {
    0x5a,0x63,0x61,0x73,0x68,0x5f,0x52,0x65,
    0x64,0x50,0x61,0x6c,0x6c,0x61,0x73,0x48
};
static const uint8_t spend_base[32] = {
    99,201,117,184,132,114,26,141,12,161,112,123,227,12,127,12,
    95,68,95,62,124,24,141,59,6,214,241,40,179,35,85,183
};
static const uint8_t value_base[32] = {
    103,67,249,58,110,189,167,42,140,124,90,43,127,163,4,254,
    50,178,155,79,112,106,168,247,66,15,61,142,122,89,112,47
};
static const uint8_t binding_base[32] = {
    145,90,60,136,104,198,195,14,47,128,144,238,69,215,110,64,
    72,32,141,234,91,35,102,79,187,9,164,15,85,68,244,7
};

static uint64_t ct_select_mask(uint64_t pick_b)
{
    uint64_t mask = UINT64_C(0) - pick_b;
    return *(const volatile uint64_t *)&mask;
}

static bool redpallas_hash(const uint8_t *a, size_t alen, const uint8_t b[32],
                           const uint8_t c[32], struct pallas_fq *out)
{
    struct blake2b_ctx ctx;
    uint8_t wide[64];
    bool ok = !blake2b_init_salt_personal(&ctx, 64, NULL, 0, NULL, redpallas_personal) &&
              !blake2b_update(&ctx, a, alen) &&
              !blake2b_update(&ctx, b, 32) &&
              !blake2b_update(&ctx, c, 32) &&
              !blake2b_final(&ctx, wide, 64);
    if (ok) pallas_fq_reduce_wide(out, wide);
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&ctx, sizeof ctx);
    return ok;
}

static struct zcl_result sign_compute_rs(const struct pallas_fq *sk,
                                         const struct pallas_point *base,
                                         const uint8_t vk_bytes[32],
                                         const uint8_t sighash[32],
                                         const uint8_t rng80[80],
                                         uint8_t sig[64])
{
    struct pallas_fq nonce, chal, prod, s_val;
    struct pallas_point r_pt;
    uint8_t nonce_bytes[32], r_bytes[32], s_bytes[32];
    struct zcl_result res = ZCL_OK;
    if (!redpallas_hash(rng80, 80, vk_bytes, sighash, &nonce))
        res = ZCL_ERR(-1, "RedPallas nonce hash failed");
    if (res.ok) {
        pallas_fq_write(nonce_bytes, &nonce);
        pallas_point_multiply(&r_pt, base, nonce_bytes);
        res = ironwood_pallas_encode_jacobian(&r_pt, true, r_bytes);
    }
    if (res.ok && !redpallas_hash(r_bytes, 32, vk_bytes, sighash, &chal))
        res = ZCL_ERR(-1, "RedPallas challenge hash failed");
    if (res.ok) {
        pallas_fq_mul(&prod, &chal, sk);
        pallas_fq_add(&s_val, &nonce, &prod);
        pallas_fq_write(s_bytes, &s_val);
        memcpy(sig, r_bytes, 32);
        memcpy(sig + 32, s_bytes, 32);
    }
    memory_cleanse(&nonce, sizeof nonce);
    memory_cleanse(&chal, sizeof chal);
    memory_cleanse(&prod, sizeof prod);
    memory_cleanse(&s_val, sizeof s_val);
    memory_cleanse(&r_pt, sizeof r_pt);
    memory_cleanse(nonce_bytes, sizeof nonce_bytes);
    memory_cleanse(r_bytes, sizeof r_bytes);
    memory_cleanse(s_bytes, sizeof s_bytes);
    return res;
}

static struct zcl_result sign_with_base(const uint8_t sk_bytes[32],
                                        const uint8_t sighash[32],
                                        const uint8_t rng80[80],
                                        const uint8_t base_bytes[32],
                                        bool allow_zero_sk,
                                        uint8_t sig[64])
{
    if (!sk_bytes || !sighash || !rng80 || !sig)
        return ZCL_ERR(-1, "Missing RedPallas signing input");
    struct pallas_fq sk;
    struct pallas_point base, vk_pt;
    uint8_t vk_bytes[32];
    struct zcl_result res = pallas_fq_read(&sk, sk_bytes);
    if (res.ok && !allow_zero_sk && pallas_fq_is_zero(&sk))
        res = ZCL_ERR(-1, "Zero RedPallas spend-auth key");
    if (res.ok) res = ironwood_pallas_decode_jacobian(base_bytes, &base);
    if (res.ok) {
        pallas_point_multiply(&vk_pt, &base, sk_bytes);
        res = ironwood_pallas_encode_jacobian(&vk_pt, allow_zero_sk, vk_bytes);
    }
    if (res.ok) res = sign_compute_rs(&sk, &base, vk_bytes, sighash, rng80, sig);
    memory_cleanse(&sk, sizeof sk);
    memory_cleanse(&vk_pt, sizeof vk_pt);
    return res;
}

struct zcl_result ironwood_spend_auth_randomize(const uint8_t ask[32],
                                                const uint8_t alpha[32],
                                                uint8_t rsk[32],
                                                uint8_t rk[32])
{
    if (!ask || !alpha || !rsk || !rk)
        return ZCL_ERR(-1, "Missing RedPallas randomization input");
    struct pallas_fq ask_s = {{0}}, alpha_s = {{0}}, sum_s = {{0}};
    struct pallas_point base, rk_pt = {0};
    uint8_t sum_bytes[32] = {0}, rk_bytes[32] = {0};
    struct zcl_result res = pallas_fq_read(&ask_s, ask);
    if (res.ok && pallas_fq_is_zero(&ask_s))
        res = ZCL_ERR(-1, "Zero RedPallas spend-auth key");
    if (res.ok) res = pallas_fq_read(&alpha_s, alpha);
    if (res.ok) {
        pallas_fq_add(&sum_s, &ask_s, &alpha_s);
        if (pallas_fq_is_zero(&sum_s))
            res = ZCL_ERR(-1, "Randomized RedPallas key is zero");
    }
    if (res.ok) res = ironwood_pallas_decode_jacobian(spend_base, &base);
    if (res.ok) {
        pallas_fq_write(sum_bytes, &sum_s);
        pallas_point_multiply(&rk_pt, &base, sum_bytes);
        res = ironwood_pallas_encode_jacobian(&rk_pt, false, rk_bytes);
    }
    if (res.ok) {
        memcpy(rsk, sum_bytes, 32);
        memcpy(rk, rk_bytes, 32);
    }
    memory_cleanse(&ask_s, sizeof ask_s);
    memory_cleanse(&alpha_s, sizeof alpha_s);
    memory_cleanse(&sum_s, sizeof sum_s);
    memory_cleanse(&rk_pt, sizeof rk_pt);
    memory_cleanse(sum_bytes, sizeof sum_bytes);
    memory_cleanse(rk_bytes, sizeof rk_bytes);
    return res;
}

struct zcl_result ironwood_spend_auth_sign(const uint8_t rsk[32],
                                           const uint8_t sighash[32],
                                           const uint8_t rng80[80],
                                           uint8_t sig[64])
{
    return sign_with_base(rsk, sighash, rng80, spend_base, false, sig);
}

struct zcl_result ironwood_binding_auth_sign(const uint8_t bsk[32],
                                             const uint8_t sighash[32],
                                             const uint8_t rng80[80],
                                             uint8_t sig[64])
{
    return sign_with_base(bsk, sighash, rng80, binding_base, true, sig);
}

struct zcl_result ironwood_value_commit(int64_t value_net,
                                        const uint8_t rcv[32],
                                        uint8_t cv[32])
{
    if (!rcv || !cv) return ZCL_ERR(-1, "Missing Ironwood value commit input");
    struct pallas_fq rcv_s = {{0}};
    struct pallas_point v_base, r_base, v_pt = {0}, r_pt = {0}, sum_pt = {0};
    struct pallas_fp neg_y = {{0}};
    uint8_t mag_scalar[32] = {0};
    struct zcl_result res = pallas_fq_read(&rcv_s, rcv);
    if (res.ok) res = ironwood_pallas_decode_jacobian(value_base, &v_base);
    if (res.ok) res = ironwood_pallas_decode_jacobian(binding_base, &r_base);
    if (res.ok) {
        uint64_t uval = (uint64_t)value_net;
        uint64_t is_neg = uval >> 63;
        uint64_t mask = ct_select_mask(is_neg);
        uint64_t mag = (uval ^ mask) - mask;
        zcl_write_u64_le(mag_scalar, mag);
        pallas_point_multiply(&v_pt, &v_base, mag_scalar);
        static const struct pallas_fp zero = {{0, 0, 0, 0}};
        pallas_fp_sub(&neg_y, &zero, &v_pt.y);
        for (size_t i = 0; i < 4; ++i)
            v_pt.y.limb[i] = (v_pt.y.limb[i] & ~mask) | (neg_y.limb[i] & mask);
        pallas_point_multiply(&r_pt, &r_base, rcv);
        pallas_point_add(&sum_pt, &v_pt, &r_pt);
        res = ironwood_pallas_encode_jacobian(&sum_pt, true, cv);
    }
    memory_cleanse(mag_scalar, sizeof mag_scalar);
    memory_cleanse(&neg_y, sizeof neg_y);
    memory_cleanse(&rcv_s, sizeof rcv_s);
    memory_cleanse(&v_pt, sizeof v_pt);
    memory_cleanse(&r_pt, sizeof r_pt);
    memory_cleanse(&sum_pt, sizeof sum_pt);
    return res;
}
