/* purpose: Derive Orchard/Ironwood spending, viewing and diversified payment keys. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_keys.h"
#include "services/ironwood_diversify_hash.h"
#include "services/ironwood_merkle_crh.h"
#include "services/ironwood_resident_params.h"
#include "ironwood_fq.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/blake2b.h"
#include "sapling/ff1.h"
#include <string.h>

static const uint8_t expand_personal[16] = {
    'Z','c','a','s','h','_','E','x','p','a','n','d','S','e','e','d'
};
/* Orchard SpendAuth basepoint (compressed Pallas). */
static const uint8_t spend_auth_g[32] = {
    99,201,117,184,132,114,26,141,12,161,112,123,227,12,127,12,
    95,68,95,62,124,24,141,59,6,214,241,40,179,35,85,183
};
/* Orchard CommitIvk-M (Q) and CommitIvk-r (R), GroupHash^P verified against NoteCommit. */
static const uint8_t commit_ivk_q[32] = {
    0xf2,0x82,0x0f,0x79,0x92,0x2f,0xcb,0x6b,0x32,0xa2,0x28,0x51,0x24,0xcc,0x1b,0x42,
    0xfa,0x41,0xa2,0x5a,0xb8,0x81,0xcc,0x7d,0x11,0xc8,0xa9,0x4a,0xf1,0x0c,0xbc,0x05
};
static const uint8_t commit_ivk_r[32] = {
    0x18,0xa1,0xf8,0x5f,0x6e,0x48,0x23,0x98,0xc7,0xed,0x1a,0xd3,0xe2,0x7f,0x95,0x02,
    0x48,0x89,0x80,0x40,0x0a,0x29,0x34,0x16,0x4e,0x13,0x70,0x50,0xcd,0x2c,0xa2,0xa5
};

static bool prf_expand(const uint8_t key[32], uint8_t tag,
                       const uint8_t *extra, size_t extra_len,
                       uint8_t out[64])
{
    struct blake2b_ctx ctx;
    bool ok = !blake2b_init_salt_personal(&ctx, 64, NULL, 0, NULL, expand_personal) &&
              !blake2b_update(&ctx, key, 32) &&
              !blake2b_update(&ctx, &tag, 1) &&
              (!extra_len || !blake2b_update(&ctx, extra, extra_len)) &&
              !blake2b_final(&ctx, out, 64);
    memory_cleanse(&ctx, sizeof ctx);
    return ok;
}

static bool fp_equal_ct(const struct pallas_fp *a, const struct pallas_fp *b)
{
    uint64_t d = 0;
    for (size_t i = 0; i < 4; ++i) d |= a->limb[i] ^ b->limb[i];
    return d == 0;
}

static bool jac_same_x(const struct pallas_point *a, const struct pallas_point *b)
{
    struct pallas_fp za2, zb2, xa, xb;
    pallas_fp_mul(&za2, &a->z, &a->z);
    pallas_fp_mul(&zb2, &b->z, &b->z);
    pallas_fp_mul(&xa, &a->x, &zb2);
    pallas_fp_mul(&xb, &b->x, &za2);
    return fp_equal_ct(&xa, &xb);
}

static bool jac_is_inf(const struct pallas_point *p)
{
    return (p->z.limb[0] | p->z.limb[1] | p->z.limb[2] | p->z.limb[3]) == 0;
}

static bool sinsemilla_incomplete_add(struct pallas_point *out,
                                      const struct pallas_point *a,
                                      const struct pallas_point *b)
{
    if (jac_is_inf(a) || jac_is_inf(b) || jac_same_x(a, b)) return false;
    pallas_point_add(out, a, b);
    return !jac_is_inf(out);
}

static void commit_ivk_pieces(const uint8_t ak_x[32], const uint8_t nk[32], uint16_t pieces[51])
{
    uint8_t bits[64] = {0};
    for (size_t i = 0; i < 255; ++i)
        bits[i / 8] |= (uint8_t)(((ak_x[i / 8] >> (i % 8)) & 1u) << (i % 8));
    for (size_t i = 0; i < 255; ++i) {
        size_t pos = 255 + i;
        bits[pos / 8] |= (uint8_t)(((nk[i / 8] >> (i % 8)) & 1u) << (pos % 8));
    }
    for (size_t i = 0; i < 51; ++i) {
        unsigned v = 0;
        for (size_t j = 0; j < 10; ++j) {
            size_t b = i * 10 + j;
            v |= ((bits[b / 8] >> (b % 8)) & 1u) << j;
        }
        pieces[i] = (uint16_t)v;
    }
    memory_cleanse(bits, sizeof bits);
}

static struct zcl_result commit_ivk_hash(const uint8_t *params, const uint16_t pieces[51],
                                         struct pallas_point *acc)
{
    struct pallas_point s_pt = {0}, tmp = {0};
    struct zcl_result r = ironwood_pallas_decode_jacobian(commit_ivk_q, acc);
    for (size_t i = 0; r.ok && i < 51; ++i) {
        r = ironwood_pallas_decode_jacobian(params + (pieces[i] + 1u) * 32u, &s_pt);
        if (r.ok && (!sinsemilla_incomplete_add(&tmp, acc, &s_pt) ||
                     !sinsemilla_incomplete_add(acc, &tmp, acc)))
            r = ZCL_ERR(-1, "CommitIvk Sinsemilla bottom");
    }
    memory_cleanse(&s_pt, sizeof s_pt);
    memory_cleanse(&tmp, sizeof tmp);
    return r;
}

static struct zcl_result commit_ivk_compute(const uint8_t ak[32], const uint8_t nk[32],
                                            const uint8_t rivk[32], uint8_t ivk_out[32])
{
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    struct zcl_result r = ironwood_merkle_parameters_validate(params, psize);
    struct pallas_point acc = {0}, r_base = {0}, blind = {0};
    uint16_t pieces[51] = {0};
    uint8_t encoded[32] = {0};
    if (r.ok) {
        commit_ivk_pieces(ak, nk, pieces);
        r = commit_ivk_hash(params, pieces, &acc);
    }
    if (r.ok) r = ironwood_pallas_decode_jacobian(commit_ivk_r, &r_base);
    if (r.ok) {
        pallas_point_multiply(&blind, &r_base, rivk);
        pallas_point_add(&acc, &acc, &blind);
        r = ironwood_pallas_encode_jacobian(&acc, true, encoded);
    }
    if (r.ok) {
        encoded[31] &= 0x7fu;
        uint8_t nonzero = 0;
        for (size_t i = 0; i < 32; ++i) nonzero |= encoded[i];
        if (!nonzero) r = ZCL_ERR(-1, "Derived zero Orchard IVK");
        else memcpy(ivk_out, encoded, 32);
    }
    memory_cleanse(pieces, sizeof pieces);
    memory_cleanse(&acc, sizeof acc);
    memory_cleanse(&blind, sizeof blind);
    memory_cleanse(encoded, sizeof encoded);
    return r;
}

static struct zcl_result validate_fvk_fields(const struct ironwood_fvk *fvk,
                                             const uint8_t rivk_use[32])
{
    if ((fvk->ak[31] & 0x80u) != 0)
        return ZCL_ERR(-1, "Invalid Orchard ak sign bit");
    struct pallas_point ak_pt = {0};
    struct pallas_fp nk_f = {{0}};
    struct pallas_fq rivk_s = {{0}};
    struct zcl_result r = ironwood_pallas_decode_jacobian(fvk->ak, &ak_pt);
    if (r.ok) r = pallas_fp_read(&nk_f, fvk->nk);
    if (r.ok) r = pallas_fq_read(&rivk_s, rivk_use);
    memory_cleanse(&ak_pt, sizeof ak_pt);
    memory_cleanse(&nk_f, sizeof nk_f);
    memory_cleanse(&rivk_s, sizeof rivk_s);
    return r;
}

static struct zcl_result derive_fvk_scope(const struct ironwood_fvk *fvk,
                                          const uint8_t rivk_use[32],
                                          uint8_t ivk[32], uint8_t dk[32], uint8_t ovk[32])
{
    if (!fvk || !rivk_use || !ivk || !dk || !ovk)
        return ZCL_ERR(-1, "Missing Ironwood FVK derivation input");
    struct zcl_result r = validate_fvk_fields(fvk, rivk_use);
    uint8_t ivk_tmp[32] = {0}, k_input[64] = {0}, k_out[64] = {0};
    if (r.ok) r = commit_ivk_compute(fvk->ak, fvk->nk, rivk_use, ivk_tmp);
    if (r.ok) {
        memcpy(k_input, fvk->ak, 32);
        memcpy(k_input + 32, fvk->nk, 32);
        if (!prf_expand(rivk_use, 0x82u, k_input, sizeof k_input, k_out))
            r = ZCL_ERR(-1, "Ironwood dk/ovk PRF failed");
    }
    if (r.ok) {
        memcpy(ivk, ivk_tmp, 32);
        memcpy(dk, k_out, 32);
        memcpy(ovk, k_out + 32, 32);
    }
    memory_cleanse(ivk_tmp, sizeof ivk_tmp);
    memory_cleanse(k_input, sizeof k_input);
    memory_cleanse(k_out, sizeof k_out);
    return r;
}

struct zcl_result ironwood_fvk_derive_external(const struct ironwood_fvk *fvk,
                                               uint8_t ivk[32], uint8_t dk[32], uint8_t ovk[32])
{
    if (!fvk) return ZCL_ERR(-1, "Missing Ironwood FVK");
    return derive_fvk_scope(fvk, fvk->rivk, ivk, dk, ovk);
}

struct zcl_result ironwood_fvk_derive_internal(const struct ironwood_fvk *fvk,
                                               uint8_t ivk[32], uint8_t dk[32], uint8_t ovk[32])
{
    if (!fvk) return ZCL_ERR(-1, "Missing Ironwood FVK");
    struct zcl_result r = validate_fvk_fields(fvk, fvk->rivk);
    uint8_t in[64] = {0}, wide[64] = {0}, rivk_int[32] = {0};
    struct pallas_fq s = {{0}};
    if (r.ok) {
        memcpy(in, fvk->ak, 32);
        memcpy(in + 32, fvk->nk, 32);
        if (!prf_expand(fvk->rivk, 0x83u, in, sizeof in, wide))
            r = ZCL_ERR(-1, "Ironwood internal rivk PRF failed");
    }
    if (r.ok) {
        pallas_fq_reduce_wide(&s, wide);
        pallas_fq_write(rivk_int, &s);
        r = derive_fvk_scope(fvk, rivk_int, ivk, dk, ovk);
    }
    memory_cleanse(in, sizeof in);
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(rivk_int, sizeof rivk_int);
    memory_cleanse(&s, sizeof s);
    return r;
}

static struct zcl_result derive_ask_and_ak(const uint8_t sk[32], uint8_t ask[32], uint8_t ak[32])
{
    uint8_t wide[64], ask_bytes[32], ak_bytes[32];
    struct pallas_fq ask_s;
    struct pallas_point g_pt, ak_pt;
    struct zcl_result r = ironwood_pallas_decode_jacobian(spend_auth_g, &g_pt);
    if (r.ok && !prf_expand(sk, 0x06u, NULL, 0, wide)) r = ZCL_ERR(-1, "Ironwood ask PRF failed");
    if (r.ok) {
        pallas_fq_reduce_wide(&ask_s, wide);
        if (pallas_fq_is_zero(&ask_s)) r = ZCL_ERR(-1, "Derived zero Orchard ask");
    }
    if (r.ok) {
        pallas_fq_write(ask_bytes, &ask_s);
        pallas_point_multiply(&ak_pt, &g_pt, ask_bytes);
        r = ironwood_pallas_encode_jacobian(&ak_pt, false, ak_bytes);
    }
    if (r.ok && (ak_bytes[31] & 0x80u) != 0) {
        pallas_fq_neg(&ask_s, &ask_s);
        pallas_fq_write(ask_bytes, &ask_s);
        ak_bytes[31] &= 0x7fu;
    }
    if (r.ok) {
        memcpy(ask, ask_bytes, 32);
        memcpy(ak, ak_bytes, 32);
    }
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(ask_bytes, sizeof ask_bytes);
    memory_cleanse(ak_bytes, sizeof ak_bytes);
    memory_cleanse(&ask_s, sizeof ask_s);
    memory_cleanse(&ak_pt, sizeof ak_pt);
    return r;
}

struct zcl_result ironwood_keyset_derive(const uint8_t sk[32], struct ironwood_keyset *out)
{
    if (!sk || !out) return ZCL_ERR(-1, "Missing Ironwood spending key input");
    struct ironwood_keyset ks = {0};
    uint8_t wide[64];
    struct pallas_fq rivk_s;
    struct pallas_fp nk_f;
    struct zcl_result r = derive_ask_and_ak(sk, ks.ask, ks.fvk.ak);
    if (r.ok && !prf_expand(sk, 0x07u, NULL, 0, wide)) r = ZCL_ERR(-1, "Ironwood nk PRF failed");
    if (r.ok) {
        pallas_fp_reduce_wide(&nk_f, wide);
        pallas_fp_write(ks.fvk.nk, &nk_f);
        if (!prf_expand(sk, 0x08u, NULL, 0, wide)) r = ZCL_ERR(-1, "Ironwood rivk PRF failed");
    }
    if (r.ok) {
        pallas_fq_reduce_wide(&rivk_s, wide);
        pallas_fq_write(ks.fvk.rivk, &rivk_s);
        memcpy(ks.sk, sk, 32);
        r = ironwood_fvk_derive_external(&ks.fvk, ks.ivk, ks.dk, ks.ovk);
    }
    if (r.ok) *out = ks;
    ironwood_keyset_wipe(&ks);
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&rivk_s, sizeof rivk_s);
    memory_cleanse(&nk_f, sizeof nk_f);
    return r;
}

struct zcl_result ironwood_address_derive(const uint8_t dk[32], const uint8_t ivk[32],
                                          uint64_t diversifier_index,
                                          struct ironwood_payment_address *out)
{
    if (!dk || !ivk || !out) return ZCL_ERR(-1, "Missing Ironwood address derivation input");
    struct pallas_fp ivk_f;
    struct zcl_result r = pallas_fp_read(&ivk_f, ivk);
    if (!r.ok) return r;
    if ((ivk_f.limb[0] | ivk_f.limb[1] | ivk_f.limb[2] | ivk_f.limb[3]) == 0) {
        memory_cleanse(&ivk_f, sizeof ivk_f);
        return ZCL_ERR(-1, "Zero Ironwood IVK");
    }
    uint8_t d[11] = {0}, gd[32];
    zcl_write_u64_le(d, diversifier_index);
    ff1_aes256_encrypt(dk, NULL, 0, d, 88);
    r = ironwood_diversify_hash_public(d, gd);
    struct pallas_point gd_pt, pkd_pt;
    uint8_t pk_d[32];
    if (r.ok) r = ironwood_pallas_decode_jacobian(gd, &gd_pt);
    if (r.ok) {
        pallas_point_multiply(&pkd_pt, &gd_pt, ivk);
        r = ironwood_pallas_encode_jacobian(&pkd_pt, false, pk_d);
    }
    if (r.ok) {
        memcpy(out->d, d, sizeof out->d);
        memcpy(out->pk_d, pk_d, sizeof out->pk_d);
    }
    memory_cleanse(&ivk_f, sizeof ivk_f);
    memory_cleanse(&pkd_pt, sizeof pkd_pt);
    memory_cleanse(pk_d, sizeof pk_d);
    return r;
}

void ironwood_keyset_wipe(struct ironwood_keyset *ks)
{
    if (ks) memory_cleanse(ks, sizeof *ks);
}

struct zcl_result ironwood_derive_pkd(const uint8_t ivk[32],
                                      const uint8_t d[11],
                                      uint8_t gd_out[32],
                                      uint8_t pk_d_out[32])
{
    if (!ivk || !d || !gd_out || !pk_d_out)
        return ZCL_ERR(-1, "ironwood_derive_pkd: null argument");
    struct pallas_fp ivk_f;
    struct zcl_result r = pallas_fp_read(&ivk_f, ivk);
    if (!r.ok) {
        memory_cleanse(&ivk_f, sizeof ivk_f);
        return r;
    }
    if ((ivk_f.limb[0] | ivk_f.limb[1] | ivk_f.limb[2] | ivk_f.limb[3]) == 0) {
        memory_cleanse(&ivk_f, sizeof ivk_f);
        return ZCL_ERR(-1, "ironwood_derive_pkd: zero IVK");
    }
    uint8_t gd[32], pkd[32];
    r = ironwood_diversify_hash_public(d, gd);
    struct pallas_point gd_pt, pkd_pt;
    if (r.ok) r = ironwood_pallas_decode_jacobian(gd, &gd_pt);
    if (r.ok) {
        pallas_point_multiply(&pkd_pt, &gd_pt, ivk);
        r = ironwood_pallas_encode_jacobian(&pkd_pt, false, pkd);
    }
    if (r.ok) {
        memcpy(gd_out, gd, 32);
        memcpy(pk_d_out, pkd, 32);
    }
    memory_cleanse(&ivk_f, sizeof ivk_f);
    memory_cleanse(&pkd_pt, sizeof pkd_pt);
    memory_cleanse(pkd, sizeof pkd);
    return r;
}
