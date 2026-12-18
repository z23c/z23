/* purpose: Pure C23 v6 Ironwood transaction builder (t->z, z->z, z->t, Sapling->z). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_tx_builder.h"
#include "services/ironwood_circuit.h"
#include "services/ironwood_diversify_hash.h"
#include "services/ironwood_keys.h"
#include "services/ironwood_nullifier.h"
#include "services/ironwood_public_recipient.h"
#include "services/ironwood_sign.h"
#include "ironwood_circuit_math.h"
#include "ironwood_fq.h"
#include "ironwood_pallas_field.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "core/serialize.h"
#include "crypto/blake2b.h"
#include "crypto/chacha20poly1305.h"
#include "keys/key.h"
#include "crypto/random_secret.h"
#include "primitives/transaction_v6_decode.h"
#include "primitives/transaction_v6_sighash.h"
#include "script/script.h"
#include <stdlib.h>
#include <string.h>

static const uint8_t k_expand_personal[16] = {
    'Z','c','a','s','h','_','E','x','p','a','n','d','S','e','e','d'
};
static const uint8_t k_ock_personal[16] = {
    'Z','c','a','s','h','_','O','r','c','h','a','r','d','o','c','k'
};
static const uint8_t k_note_q_x[32] = {
    93, 116, 168, 64, 9, 186, 14, 50, 42, 221, 70, 253, 90, 15, 150, 197,
    93, 237, 176, 121, 180, 242, 159, 247, 13, 205, 251, 86, 160, 7, 128, 23
};
static const uint8_t k_note_q_y[32] = {
    99, 172, 73, 115, 90, 10, 39, 135, 158, 94, 219, 129, 136, 18, 34, 136,
    44, 201, 244, 110, 217, 194, 190, 78, 131, 112, 198, 138, 147, 88, 160, 50
};

struct iw_act_wire {
    uint8_t cv[32], nf[32], rk[32], cmx[32], epk[32];
    uint8_t enc[580], out[80];
    uint8_t rsk[32], sig[64];
};

static struct zcl_result iw_rand_fq_nonzero(uint8_t out[32])
{
    for (int tries = 0; tries < 16; ++tries) {
        uint8_t wide[64];
        if (!zcl_random_secret_bytes(wide, sizeof wide, "ironwood_tx_scalar"))
            return ZCL_ERR(-1, "ironwood tx: CSPRNG failure");
        struct pallas_fq s;
        pallas_fq_reduce_wide(&s, wide);
        memory_cleanse(wide, sizeof wide);
        if (!pallas_fq_is_zero(&s)) {
            pallas_fq_write(out, &s);
            memory_cleanse(&s, sizeof s);
            return ZCL_OK;
        }
    }
    return ZCL_ERR(-1, "ironwood tx: failed to sample non-zero scalar");
}

static struct zcl_result iw_rand_fp(uint8_t out[32])
{
    uint8_t wide[64];
    if (!zcl_random_secret_bytes(wide, sizeof wide, "ironwood_tx_scalar"))
        return ZCL_ERR(-1, "ironwood tx: CSPRNG failure");
    struct pallas_fp f;
    pallas_fp_reduce_wide(&f, wide);
    pallas_fp_write(out, &f);
    memory_cleanse(&f, sizeof f);
    memory_cleanse(wide, sizeof wide);
    return ZCL_OK;
}

static bool iw_expand_seed_fp(const uint8_t seed[32], uint8_t tag,
                              const uint8_t rho[32], uint8_t out[32])
{
    struct blake2b_ctx ctx;
    uint8_t wide[64];
    bool ok = !blake2b_init_salt_personal(&ctx, 64, NULL, 0, NULL, k_expand_personal) &&
              !blake2b_update(&ctx, seed, 32) && !blake2b_update(&ctx, &tag, 1) &&
              !blake2b_update(&ctx, rho, 32) && !blake2b_final(&ctx, wide, 64);
    if (ok) {
        struct pallas_fp f;
        pallas_fp_reduce_wide(&f, wide);
        pallas_fp_write(out, &f);
        memory_cleanse(&f, sizeof f);
    }
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&ctx, sizeof ctx);
    return ok;
}

static bool iw_expand_seed_fq(const uint8_t seed[32], uint8_t tag,
                              const uint8_t rho[32], uint8_t out[32])
{
    struct blake2b_ctx ctx;
    uint8_t wide[64];
    bool ok = !blake2b_init_salt_personal(&ctx, 64, NULL, 0, NULL, k_expand_personal) &&
              !blake2b_update(&ctx, seed, 32) && !blake2b_update(&ctx, &tag, 1) &&
              !blake2b_update(&ctx, rho, 32) && !blake2b_final(&ctx, wide, 64);
    if (ok) {
        struct pallas_fq s;
        pallas_fq_reduce_wide(&s, wide);
        pallas_fq_write(out, &s);
        memory_cleanse(&s, sizeof s);
    }
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&ctx, sizeof ctx);
    return ok;
}

static bool iw_derive_rcm_v3(const uint8_t seed[32], const uint8_t gd[32],
                             const uint8_t pkd[32], uint64_t val,
                             const uint8_t rho[32], const uint8_t psi[32],
                             uint8_t rcm_out[32])
{
    const uint8_t tag = 0x0bu;
    uint8_t vb[8], wide[64];
    zcl_write_u64_le(vb, val);
    struct blake2b_ctx ctx;
    bool ok = !blake2b_init_salt_personal(&ctx, 64, NULL, 0, NULL, k_expand_personal) &&
              !blake2b_update(&ctx, seed, 32) && !blake2b_update(&ctx, &tag, 1) &&
              !blake2b_update(&ctx, gd, 32) && !blake2b_update(&ctx, pkd, 32) &&
              !blake2b_update(&ctx, vb, 8) && !blake2b_update(&ctx, rho, 32) &&
              !blake2b_update(&ctx, psi, 32) && !blake2b_final(&ctx, wide, 64);
    if (ok) {
        struct pallas_fq s;
        pallas_fq_reduce_wide(&s, wide);
        pallas_fq_write(rcm_out, &s);
        memory_cleanse(&s, sizeof s);
    }
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&ctx, sizeof ctx);
    return ok;
}

static void iw_append_bits(uint8_t *dst, size_t *off, const uint8_t *src, size_t nbits)
{
    for (size_t i = 0u; i < nbits; ++i, ++*off)
        dst[*off >> 3u] |= (uint8_t)(((src[i >> 3u] >> (i & 7u)) & 1u) << (*off & 7u));
}

static struct zcl_result iw_note_commit_affine(const uint8_t gd[32], const uint8_t pkd[32],
                                               uint64_t value, const uint8_t rho[32],
                                               const uint8_t psi[32], const uint8_t rcm[32],
                                               struct pallas_affine *cm_out)
{
    const struct ironwood_sinsemilla_generators *sg = NULL;
    const struct ironwood_fixed_base_table *nr = NULL;
    struct zcl_result r = ironwood_sinsemilla_table_get(&sg);
    if (!r.ok) return r;
    r = ironwood_fixed_base_get(IW_BASE_NOTE_COMMIT_R, &nr);
    if (!r.ok) return r;

    uint8_t bits[137] = {0}, vb[8];
    size_t off = 0u;
    zcl_write_u64_le(vb, value);
    iw_append_bits(bits, &off, gd, 256u);
    iw_append_bits(bits, &off, pkd, 256u);
    iw_append_bits(bits, &off, vb, 64u);
    iw_append_bits(bits, &off, rho, 255u);
    iw_append_bits(bits, &off, psi, 255u);

    struct pallas_affine acc = {0};
    (void)pallas_fp_read(&acc.x, k_note_q_x);
    (void)pallas_fp_read(&acc.y, k_note_q_y);
    for (size_t i = 0u; i < 109u; ++i) {
        unsigned w = 0u;
        for (size_t b = 0u; b < 10u; ++b) {
            size_t bi = i * 10u + b;
            w |= ((unsigned)(bits[bi >> 3u] >> (bi & 7u)) & 1u) << b;
        }
        struct pallas_affine tmp;
        pallas_affine_add_complete(&acc, &sg->s[w], &tmp);
        pallas_affine_add_complete(&tmp, &acc, &acc);
    }
    struct pallas_fq rcm_s;
    r = pallas_fq_read(&rcm_s, rcm);
    struct pallas_affine blind = {0};
    if (r.ok) r = pallas_affine_mul_fq(&nr->generator, &rcm_s, &blind);
    if (r.ok) pallas_affine_add_complete(&acc, &blind, cm_out);
    memory_cleanse(&rcm_s, sizeof rcm_s);
    memory_cleanse(&blind, sizeof blind);
    memory_cleanse(&acc, sizeof acc);
    memory_cleanse(bits, sizeof bits);
    memory_cleanse(vb, sizeof vb);
    return r;
}

static struct zcl_result iw_point_mul_encode(const uint8_t pt_enc[32], const uint8_t sc[32],
                                             uint8_t out_enc[32])
{
    struct pallas_affine base, prod;
    struct pallas_fq s;
    struct zcl_result r = pallas_point_decode_affine(pt_enc, &base);
    if (!r.ok) return r;
    r = pallas_fq_read(&s, sc);
    if (!r.ok) return r;
    r = pallas_affine_mul_fq(&base, &s, &prod);
    memory_cleanse(&s, sizeof s);
    if (!r.ok) return r;
    struct pallas_point jac;
    pallas_point_from_affine(&jac, &prod);
    return ironwood_pallas_encode_jacobian(&jac, false, out_enc);
}

static struct zcl_result iw_encrypt_outgoing(const uint8_t ovk[32], const uint8_t cv[32],
                                             const uint8_t cmx[32], const uint8_t epk[32],
                                             const uint8_t pk_d[32], const uint8_t esk[32],
                                             uint8_t out_ct[80])
{
    static const uint8_t nonce[12] = {0};
    struct blake2b_ctx ctx;
    uint8_t key[32], plain[64];
    memcpy(plain, pk_d, 32u);
    memcpy(plain + 32u, esk, 32u);
    bool ok = !blake2b_init_salt_personal(&ctx, 32, NULL, 0, NULL, k_ock_personal) &&
              !blake2b_update(&ctx, ovk, 32) && !blake2b_update(&ctx, cv, 32) &&
              !blake2b_update(&ctx, cmx, 32) && !blake2b_update(&ctx, epk, 32) &&
              !blake2b_final(&ctx, key, 32) &&
              chacha20poly1305_encrypt(plain, sizeof plain, NULL, 0, nonce, key, out_ct);
    memory_cleanse(key, sizeof key);
    memory_cleanse(plain, sizeof plain);
    memory_cleanse(&ctx, sizeof ctx);
    return ok ? ZCL_OK : ZCL_ERR(-1, "ironwood tx: outgoing encryption failed");
}

static struct zcl_result iw_derive_internal_rivk(const struct ironwood_fvk *fvk,
                                                 uint8_t rivk_out[32])
{
    struct blake2b_ctx h;
    uint8_t wide[64], tag = 0x83u;
    struct pallas_fq s = {0};
    bool ok = !blake2b_init_salt_personal(&h, 64, NULL, 0, NULL, k_expand_personal) &&
              !blake2b_update(&h, fvk->rivk, 32) && !blake2b_update(&h, &tag, 1) &&
              !blake2b_update(&h, fvk->ak, 32) && !blake2b_update(&h, fvk->nk, 32) &&
              !blake2b_final(&h, wide, 64);
    if (ok) {
        pallas_fq_reduce_wide(&s, wide);
        pallas_fq_write(rivk_out, &s);
    }
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&s, sizeof s);
    memory_cleanse(&h, sizeof h);
    return ok ? ZCL_OK : ZCL_ERR(-1, "ironwood tx: internal rivk PRF failed");
}

static struct zcl_result iw_prepare_spend_keys(const struct ironwood_tx_spend *sp,
                                               struct ironwood_keyset *ks,
                                               uint8_t rivk_use[32], uint8_t d[11],
                                               uint8_t pk_d[32], uint8_t rho[32],
                                               uint8_t rseed[32],
                                               struct ironwood_action_witness_input *wi)
{
    uint8_t ivk[32], dk[32], ovk[32], gd_tmp[32], dummy_sk[32];
    struct zcl_result r = ZCL_OK;
    if (sp) {
        r = ironwood_keyset_derive(sp->sk, ks);
        if (r.ok && sp->internal) r = iw_derive_internal_rivk(&ks->fvk, rivk_use);
        else if (r.ok) memcpy(rivk_use, ks->fvk.rivk, 32u);
        memcpy(d, sp->diversifier, 11u);
        memcpy(pk_d, sp->pk_d, 32u);
        memcpy(rho, sp->rho, 32u);
        memcpy(rseed, sp->rseed, 32u);
        memcpy(wi->path, sp->path, sizeof wi->path);
        wi->pos = sp->pos;
        wi->v_old = sp->value;
    } else {
        if (!zcl_random_secret_bytes(dummy_sk, 32u, "ironwood_dummy_sk") ||
            !zcl_random_secret_bytes(d, 11u, "ironwood_dummy_d") ||
            !zcl_random_secret_bytes(rseed, 32u, "ironwood_rseed"))
            return ZCL_ERR(-1, "ironwood tx: dummy spend RNG failed");
        r = ironwood_keyset_derive(dummy_sk, ks);
        if (r.ok) r = iw_rand_fp(rho);
        if (r.ok) r = ironwood_derive_pkd(ks->ivk, d, gd_tmp, pk_d);
        memcpy(rivk_use, ks->fvk.rivk, 32u);
        memset(wi->path, 0, sizeof wi->path);
        wi->pos = 0u;
        wi->v_old = 0u;
        memory_cleanse(dummy_sk, sizeof dummy_sk);
    }
    memory_cleanse(ivk, sizeof ivk);
    memory_cleanse(dk, sizeof dk);
    memory_cleanse(ovk, sizeof ovk);
    return r;
}

static struct zcl_result iw_prepare_spend(const struct ironwood_tx_spend *sp,
                                          struct ironwood_action_witness_input *wi,
                                          uint8_t ask_out[32], uint8_t nf_out[32])
{
    struct ironwood_keyset ks = {0};
    uint8_t d[11], pk_d[32], gd[32], rho[32], rseed[32], psi[32], rcm[32], rivk_use[32];
    struct zcl_result r = iw_prepare_spend_keys(sp, &ks, rivk_use, d, pk_d, rho, rseed, wi);
    if (r.ok) r = ironwood_diversify_hash_public(d, gd);
    if (r.ok && (!iw_expand_seed_fp(rseed, 0x09u, rho, psi) ||
                 !iw_derive_rcm_v3(rseed, gd, pk_d, wi->v_old, rho, psi, rcm)))
        r = ZCL_ERR(-1, "ironwood tx: spend V3 seed derivation failed");

    struct pallas_affine gd_a, pkd_a, ak_a, cm_a;
    if (r.ok) r = pallas_point_decode_affine(gd, &gd_a);
    if (r.ok) r = pallas_point_decode_affine(pk_d, &pkd_a);
    if (r.ok) r = pallas_point_decode_affine(ks.fvk.ak, &ak_a);
    if (r.ok) r = iw_note_commit_affine(gd, pk_d, wi->v_old, rho, psi, rcm, &cm_a);
    if (r.ok) {
        struct ironwood_note_commitment_public ncp = {.value = wi->v_old};
        memcpy(ncp.gd, gd, 32u);
        memcpy(ncp.pkd, pk_d, 32u);
        memcpy(ncp.rho, rho, 32u);
        memcpy(ncp.psi, psi, 32u);
        memcpy(ncp.rcm, rcm, 32u);
        r = ironwood_derive_nullifier(ks.fvk.nk, &ncp, nf_out);
        memory_cleanse(&ncp, sizeof ncp);
    }
    if (r.ok) {
        pallas_fp_write(wi->g_d_old_x, &gd_a.x);
        pallas_fp_write(wi->g_d_old_y, &gd_a.y);
        pallas_fp_write(wi->pk_d_old_x, &pkd_a.x);
        pallas_fp_write(wi->pk_d_old_y, &pkd_a.y);
        pallas_fp_write(wi->cm_old_x, &cm_a.x);
        pallas_fp_write(wi->cm_old_y, &cm_a.y);
        pallas_fp_write(wi->ak_x, &ak_a.x);
        pallas_fp_write(wi->ak_y, &ak_a.y);
        memcpy(wi->rho_old, rho, 32u);
        memcpy(wi->psi_old, psi, 32u);
        memcpy(wi->rcm_old, rcm, 32u);
        memcpy(wi->nk, ks.fvk.nk, 32u);
        memcpy(wi->rivk, rivk_use, 32u);
        memcpy(ask_out, ks.ask, 32u);
    }
    ironwood_keyset_wipe(&ks);
    memory_cleanse(rivk_use, sizeof rivk_use);
    memory_cleanse(rseed, sizeof rseed);
    memory_cleanse(psi, sizeof psi);
    memory_cleanse(rcm, sizeof rcm);
    return r;
}

static struct zcl_result iw_output_target_init(const struct ironwood_tx_output *out_req,
                                               uint8_t d[11], uint8_t pk_d[32], uint8_t ovk[32],
                                               struct ironwood_public_recipient_note *note)
{
    if (out_req) {
        memcpy(d, out_req->diversifier, 11u);
        memcpy(pk_d, out_req->pk_d, 32u);
        note->value = out_req->value;
        memcpy(note->memo, out_req->memo, 512u);
        if (out_req->has_ovk) {
            memcpy(ovk, out_req->ovk, 32u);
            return ZCL_OK;
        }
        return zcl_random_secret_bytes(ovk, 32u, "ironwood_ovk")
            ? ZCL_OK : ZCL_ERR(-1, "ironwood tx: ovk RNG failed");
    }
    uint8_t dsk[32], gd_tmp[32];
    struct ironwood_keyset dks = {0};
    if (!zcl_random_secret_bytes(dsk, 32u, "ironwood_dummy_sk") ||
        !zcl_random_secret_bytes(d, 11u, "ironwood_dummy_d") ||
        !zcl_random_secret_bytes(ovk, 32u, "ironwood_ovk"))
        return ZCL_ERR(-1, "ironwood tx: dummy output RNG failed");
    struct zcl_result r = ironwood_keyset_derive(dsk, &dks);
    if (r.ok) r = ironwood_derive_pkd(dks.ivk, d, gd_tmp, pk_d);
    ironwood_keyset_wipe(&dks);
    memory_cleanse(dsk, sizeof dsk);
    note->value = 0u;
    return r;
}

static struct zcl_result iw_output_draw_seed(const uint8_t rho_new[32],
                                             uint8_t rseed[32], uint8_t esk[32])
{
    for (int tries = 0; tries < 16; ++tries) {
        if (!zcl_random_secret_bytes(rseed, 32u, "ironwood_rseed"))
            return ZCL_ERR(-1, "ironwood tx: rseed RNG failed");
        struct pallas_fq esk_s;
        if (iw_expand_seed_fq(rseed, 0x04u, rho_new, esk) &&
            pallas_fq_read(&esk_s, esk).ok && !pallas_fq_is_zero(&esk_s)) {
            memory_cleanse(&esk_s, sizeof esk_s);
            return ZCL_OK;
        }
    }
    return ZCL_ERR(-1, "ironwood tx: failed to derive non-zero esk");
}

static struct zcl_result iw_output_commit_encrypt(const uint8_t gd[32], const uint8_t pk_d[32],
                                                  const uint8_t rho_new[32], const uint8_t psi[32],
                                                  const uint8_t rcm[32], const uint8_t esk[32],
                                                  const uint8_t ovk[32], const uint8_t cv[32],
                                                  const struct ironwood_public_recipient_note *note,
                                                  struct ironwood_action_witness_input *wi,
                                                  struct iw_act_wire *aw)
{
    uint8_t shared[32] = {0};
    struct pallas_affine gd_a, pkd_a, cm_a;
    struct zcl_result r = pallas_point_decode_affine(gd, &gd_a);
    if (r.ok) r = pallas_point_decode_affine(pk_d, &pkd_a);
    if (r.ok) r = iw_note_commit_affine(gd, pk_d, note->value, rho_new, psi, rcm, &cm_a);
    if (r.ok) r = iw_point_mul_encode(gd, esk, aw->epk);
    if (r.ok) r = iw_point_mul_encode(pk_d, esk, shared);
    if (r.ok) {
        pallas_fp_write(aw->cmx, &cm_a.x);
        r = ironwood_public_recipient_encrypt(note, shared, aw->epk, aw->enc);
    }
    if (r.ok) r = iw_encrypt_outgoing(ovk, cv, aw->cmx, aw->epk, pk_d, esk, aw->out);
    if (r.ok) {
        pallas_fp_write(wi->g_d_new_x, &gd_a.x);
        pallas_fp_write(wi->g_d_new_y, &gd_a.y);
        pallas_fp_write(wi->pk_d_new_x, &pkd_a.x);
        pallas_fp_write(wi->pk_d_new_y, &pkd_a.y);
        wi->v_new = note->value;
        memcpy(wi->psi_new, psi, 32u);
        memcpy(wi->rcm_new, rcm, 32u);
    }
    memory_cleanse(shared, sizeof shared);
    return r;
}

static struct zcl_result iw_prepare_output(const struct ironwood_tx_output *out_req,
                                           const uint8_t rho_new[32],
                                           const uint8_t cv[32],
                                           struct ironwood_action_witness_input *wi,
                                           struct iw_act_wire *aw)
{
    uint8_t d[11], pk_d[32], gd[32], rseed[32], psi[32], rcm[32], esk[32], ovk[32];
    struct ironwood_public_recipient_note note = {0};
    struct zcl_result r = iw_output_target_init(out_req, d, pk_d, ovk, &note);
    if (r.ok) r = ironwood_diversify_hash_public(d, gd);
    if (r.ok) r = iw_output_draw_seed(rho_new, rseed, esk);
    if (r.ok && (!iw_expand_seed_fp(rseed, 0x09u, rho_new, psi) ||
                 !iw_derive_rcm_v3(rseed, gd, pk_d, note.value, rho_new, psi, rcm)))
        r = ZCL_ERR(-1, "ironwood tx: output V3 seed derivation failed");
    if (r.ok) {
        memcpy(note.diversifier, d, 11u);
        memcpy(note.rseed, rseed, 32u);
        r = iw_output_commit_encrypt(gd, pk_d, rho_new, psi, rcm, esk, ovk, cv, &note, wi, aw);
    }
    memory_cleanse(&note, sizeof note);
    memory_cleanse(rseed, sizeof rseed);
    memory_cleanse(psi, sizeof psi);
    memory_cleanse(rcm, sizeof rcm);
    memory_cleanse(esk, sizeof esk);
    memory_cleanse(ovk, sizeof ovk);
    return r;
}

enum { IW_TX_MAX_ACTIONS = 256u, IW_TX_MAX_T_IO = 1024u, IW_TX_MAX_SAP_SPENDS = 256u };

struct iw_wire_buf {
    uint8_t *data;
    size_t pos;
    size_t cap;
    bool ok;
};

static void iw_wb_put(struct iw_wire_buf *b, const void *src, size_t n)
{
    if (!b->ok || n > b->cap - b->pos) { b->ok = false; return; }
    if (n > 0u) { memcpy(b->data + b->pos, src, n); b->pos += n; }
}

static void iw_wb_u8(struct iw_wire_buf *b, uint8_t v)
{
    iw_wb_put(b, &v, 1u);
}

static void iw_wb_u32(struct iw_wire_buf *b, uint32_t v)
{
    uint8_t tmp[4];
    zcl_write_u32_le(tmp, v);
    iw_wb_put(b, tmp, 4u);
}

static void iw_wb_u64(struct iw_wire_buf *b, uint64_t v)
{
    uint8_t tmp[8];
    zcl_write_u64_le(tmp, v);
    iw_wb_put(b, tmp, 8u);
}

static void iw_wb_compact(struct iw_wire_buf *b, uint64_t v)
{
    uint8_t tmp[5];
    size_t n;
    if (v < 253u) { tmp[0] = (uint8_t)v; n = 1u; }
    else if (v <= 0xFFFFu) { tmp[0] = 253u; zcl_write_u16_le(tmp + 1u, (uint16_t)v); n = 3u; }
    else { tmp[0] = 254u; zcl_write_u32_le(tmp + 1u, (uint32_t)v); n = 5u; }
    iw_wb_put(b, tmp, n);
}

static size_t iw_wire_estimate(const struct ironwood_tx_build_request *req, size_t n_act,
                               size_t proof_len)
{
    size_t sz = 512u + proof_len + n_act * (820u + 64u);
    for (size_t i = 0u; i < req->n_t_inputs; ++i) sz += 220u;
    for (size_t i = 0u; i < req->n_t_outputs; ++i) sz += 16u + req->t_outputs[i].script_len;
    if (req->n_sapling_spends > 0u) sz += 128u + req->n_sapling_spends * (96u + 192u + 64u);
    return sz;
}

static void iw_encode_transparent_wire(struct iw_wire_buf *b,
                                       const struct ironwood_tx_build_request *req,
                                       const struct script *t_sigs)
{
    iw_wb_compact(b, req->n_t_inputs);
    for (size_t i = 0u; i < req->n_t_inputs; ++i) {
        iw_wb_put(b, req->t_inputs[i].prev_hash, 32u);
        iw_wb_u32(b, req->t_inputs[i].prev_n);
        size_t slen = t_sigs ? t_sigs[i].size : 0u;
        iw_wb_compact(b, slen);
        if (slen > 0u) iw_wb_put(b, t_sigs[i].data, slen);
        iw_wb_u32(b, req->t_inputs[i].sequence);
    }
    iw_wb_compact(b, req->n_t_outputs);
    for (size_t i = 0u; i < req->n_t_outputs; ++i) {
        iw_wb_u64(b, (uint64_t)req->t_outputs[i].value);
        iw_wb_compact(b, req->t_outputs[i].script_len);
        iw_wb_put(b, req->t_outputs[i].script_pub_key, req->t_outputs[i].script_len);
    }
}

static void iw_encode_sapling_wire(struct iw_wire_buf *b,
                                   const struct ironwood_tx_build_request *req,
                                   const uint8_t (*sap_sigs)[64],
                                   const uint8_t sap_bind[64])
{
    iw_wb_compact(b, req->n_sapling_spends);
    for (size_t i = 0u; i < req->n_sapling_spends; ++i) {
        iw_wb_put(b, req->sapling_spends[i].cv.data, 32u);
        iw_wb_put(b, req->sapling_spends[i].nullifier.data, 32u);
        iw_wb_put(b, req->sapling_spends[i].rk.data, 32u);
    }
    iw_wb_u8(b, 0u);
    if (req->n_sapling_spends > 0u) {
        iw_wb_u64(b, (uint64_t)req->sapling_value_balance);
        iw_wb_put(b, req->sapling_spends[0].anchor.data, 32u);
        for (size_t i = 0u; i < req->n_sapling_spends; ++i)
            iw_wb_put(b, req->sapling_spends[i].zkproof, 192u);
        for (size_t i = 0u; i < req->n_sapling_spends; ++i)
            iw_wb_put(b, sap_sigs[i], 64u);
        iw_wb_put(b, sap_bind, 64u);
    }
}

static bool iw_encode_v6_wire(const struct ironwood_tx_build_request *req,
                              const struct script *t_sigs,
                              const uint8_t (*sap_sigs)[64],
                              const uint8_t sap_bind[64],
                              const struct iw_act_wire *acts, size_t n_act,
                              int64_t iw_val_bal, uint8_t flags,
                              const uint8_t *proof, size_t proof_len,
                              const uint8_t iw_bind[64],
                              uint8_t *out, size_t cap, size_t *len_out)
{
    static const uint8_t magic[8] = {6u, 0u, 0u, 128u, 0x98u, 0xb6u, 0x84u, 0xd8u};
    struct iw_wire_buf b = {.data = out, .pos = 0u, .cap = cap, .ok = true};
    iw_wb_put(&b, magic, 8u);
    iw_wb_u32(&b, req->branch_id);
    iw_wb_u32(&b, req->lock_time);
    iw_wb_u32(&b, req->expiry_height);
    iw_encode_transparent_wire(&b, req, t_sigs);
    iw_encode_sapling_wire(&b, req, sap_sigs, sap_bind);

    iw_wb_u8(&b, 0u); /* 0 orchard actions */
    iw_wb_compact(&b, n_act);
    for (size_t i = 0u; i < n_act; ++i) {
        iw_wb_put(&b, acts[i].cv, 32u);
        iw_wb_put(&b, acts[i].nf, 32u);
        iw_wb_put(&b, acts[i].rk, 32u);
        iw_wb_put(&b, acts[i].cmx, 32u);
        iw_wb_put(&b, acts[i].epk, 32u);
        iw_wb_put(&b, acts[i].enc, 580u);
        iw_wb_put(&b, acts[i].out, 80u);
    }
    iw_wb_u8(&b, flags);
    iw_wb_u64(&b, (uint64_t)iw_val_bal);
    iw_wb_put(&b, req->anchor, 32u);
    iw_wb_compact(&b, proof_len);
    iw_wb_put(&b, proof, proof_len);
    for (size_t i = 0u; i < n_act; ++i) iw_wb_put(&b, acts[i].sig, 64u);
    iw_wb_put(&b, iw_bind, 64u);
    *len_out = b.ok ? b.pos : 0u;
    return b.ok;
}

static struct zcl_result iw_sign_p2pkh_inputs(const struct ironwood_tx_build_request *req,
                                              const struct transaction *tx_unsigned,
                                              const struct transaction_v6_prevout *prevs,
                                              struct script *t_sigs)
{
    struct sighash_type all = {.raw = SIGHASH_ALL};
    for (size_t i = 0u; i < req->n_t_inputs; ++i) {
        struct script spk;
        script_set(&spk, req->t_inputs[i].script_pub_key, req->t_inputs[i].script_len);
        struct uint256 digest;
        if (!transaction_v6_sighash(tx_unsigned, prevs, req->n_t_inputs, (unsigned int)i,
                                    all, &spk, req->t_inputs[i].value, req->branch_id, &digest))
            return ZCL_ERR(-1, "ironwood tx: v6 transparent sighash failed");
        struct privkey sk = {0};
        memcpy(sk.vch, req->t_inputs[i].privkey, 32u);
        sk.fValid = true;
        sk.fCompressed = req->t_inputs[i].compressed;
        struct pubkey pk;
        privkey_get_pubkey(&sk, &pk);
        uint8_t sig[SIGNATURE_SIZE + 1];
        size_t siglen = 0u;
        bool ok = privkey_sign(&sk, &digest, sig, &siglen);
        memory_cleanse(&sk, sizeof sk);
        if (!ok) return ZCL_ERR(-1, "ironwood tx: transparent ECDSA sign failed");
        sig[siglen++] = 0x01u;
        t_sigs[i].size = 0u;
        t_sigs[i].data[t_sigs[i].size++] = (uint8_t)siglen;
        memcpy(&t_sigs[i].data[t_sigs[i].size], sig, siglen);
        t_sigs[i].size += siglen;
        t_sigs[i].data[t_sigs[i].size++] = (uint8_t)pk.size;
        memcpy(&t_sigs[i].data[t_sigs[i].size], pk.vch, pk.size);
        t_sigs[i].size += pk.size;
    }
    return ZCL_OK;
}

static struct zcl_result iw_action_value_net(uint64_t v_old, uint64_t v_new,
                                             int64_t bal, int64_t *v_net_out)
{
    if (v_old > (uint64_t)MAX_MONEY || v_new > (uint64_t)MAX_MONEY)
        return ZCL_ERR(-1, "ironwood tx: action value exceeds MAX_MONEY");
    int64_t v_net = (int64_t)v_old - (int64_t)v_new;
    if ((v_net > 0 && bal > MAX_MONEY - v_net) || (v_net < 0 && bal < -MAX_MONEY - v_net))
        return ZCL_ERR(-1, "ironwood tx: bundle value balance out of range");
    *v_net_out = v_net;
    return ZCL_OK;
}

static struct zcl_result iw_build_actions(const struct ironwood_tx_build_request *req,
                                          size_t n_act,
                                          struct ironwood_action_witness_input *w_in,
                                          struct iw_act_wire *acts,
                                          int64_t *iw_bal_out,
                                          uint8_t bsk_out[32])
{
    struct pallas_fq bsk = {0};
    int64_t bal = 0;
    for (size_t i = 0u; i < n_act; ++i) {
        const struct ironwood_tx_spend *sp = (i < req->n_iw_spends) ? &req->iw_spends[i] : NULL;
        const struct ironwood_tx_output *ot = (i < req->n_iw_outputs) ? &req->iw_outputs[i] : NULL;
        uint8_t ask[32], alpha[32], rcv[32];
        int64_t v_net = 0;
        struct zcl_result r = iw_prepare_spend(sp, &w_in[i], ask, acts[i].nf);
        if (r.ok) r = iw_rand_fq_nonzero(alpha);
        if (r.ok) r = ironwood_spend_auth_randomize(ask, alpha, acts[i].rsk, acts[i].rk);
        if (r.ok) r = iw_rand_fq_nonzero(rcv);
        if (r.ok) r = iw_action_value_net(w_in[i].v_old, ot ? ot->value : 0u, bal, &v_net);
        if (r.ok) r = ironwood_value_commit(v_net, rcv, acts[i].cv);
        if (r.ok) r = iw_prepare_output(ot, acts[i].nf, acts[i].cv, &w_in[i], &acts[i]);
        if (r.ok) {
            struct pallas_fq rcv_s;
            r = pallas_fq_read(&rcv_s, rcv);
            if (r.ok) pallas_fq_add(&bsk, &bsk, &rcv_s);
            memory_cleanse(&rcv_s, sizeof rcv_s);
            memcpy(w_in[i].alpha, alpha, 32u);
            memcpy(w_in[i].rcv, rcv, 32u);
            memcpy(w_in[i].anchor, req->anchor, 32u);
            w_in[i].enable_spends = req->enable_spends;
            w_in[i].enable_outputs = req->enable_outputs;
            w_in[i].disable_cross_address = false;
            bal += v_net;
        }
        memory_cleanse(ask, sizeof ask);
        memory_cleanse(alpha, sizeof alpha);
        memory_cleanse(rcv, sizeof rcv);
        if (!r.ok) {
            memory_cleanse(&bsk, sizeof bsk);
            return r;
        }
    }
    pallas_fq_write(bsk_out, &bsk);
    memory_cleanse(&bsk, sizeof bsk);
    *iw_bal_out = bal;
    return ZCL_OK;
}

static struct zcl_result iw_sign_shielded(const struct ironwood_tx_build_request *req,
                                          const struct transaction *tx_unsigned,
                                          const struct transaction_v6_prevout *prevs,
                                          struct iw_act_wire *acts, size_t n_act,
                                          const uint8_t bsk[32],
                                          uint8_t (*sap_sigs)[64], uint8_t sap_bind[64],
                                          uint8_t iw_bind[64])
{
    struct sighash_type all = {.raw = SIGHASH_ALL};
    struct uint256 sighash;
    if (!transaction_v6_sighash(tx_unsigned, req->n_t_inputs ? prevs : NULL, req->n_t_inputs,
                                NOT_AN_INPUT, all, NULL, 0, req->branch_id, &sighash))
        return ZCL_ERR(-1, "ironwood tx: v6 shielded sighash failed");
    uint8_t rng80[80];
    for (size_t i = 0u; i < n_act; ++i) {
        if (!zcl_random_secret_bytes(rng80, sizeof rng80, "ironwood_redpallas"))
            return ZCL_ERR(-1, "ironwood tx: spend-auth RNG failed");
        struct zcl_result r = ironwood_spend_auth_sign(acts[i].rsk, sighash.data, rng80, acts[i].sig);
        memory_cleanse(rng80, sizeof rng80);
        if (!r.ok) return r;
    }
    if (!zcl_random_secret_bytes(rng80, sizeof rng80, "ironwood_redpallas"))
        return ZCL_ERR(-1, "ironwood tx: binding-sig RNG failed");
    struct zcl_result r = ironwood_binding_auth_sign(bsk, sighash.data, rng80, iw_bind);
    memory_cleanse(rng80, sizeof rng80);
    if (!r.ok) return r;
    if (req->n_sapling_spends > 0u) {
        if (!req->sapling_sign_fn)
            return ZCL_ERR(-1, "ironwood tx: missing Sapling signing callback");
        r = req->sapling_sign_fn(req->sapling_sign_user, sighash.data, sap_sigs, sap_bind);
    }
    return r;
}

static struct zcl_result iw_decode_v6_wire(const uint8_t *wire, size_t wire_len,
                                           struct transaction *tx_out, const char *err_msg)
{
    struct byte_stream bs;
    stream_init_from_data(&bs, wire, wire_len);
    transaction_init(tx_out);
    if (!transaction_v6_decode_prefix(tx_out, &bs, wire_len)) {
        transaction_free(tx_out);
        return ZCL_ERR(-1, "%s", err_msg);
    }
    return ZCL_OK;
}

static void iw_fill_prevouts(const struct ironwood_tx_build_request *req,
                             struct transaction_v6_prevout *prevs)
{
    for (size_t i = 0u; i < req->n_t_inputs; ++i) {
        prevs[i] = (struct transaction_v6_prevout){
            .amount = req->t_inputs[i].value,
            .script = req->t_inputs[i].script_pub_key,
            .script_size = req->t_inputs[i].script_len,
        };
    }
}

static struct zcl_result iw_finalize_tx(const struct ironwood_tx_build_request *req,
                                        struct iw_act_wire *acts, size_t n_act,
                                        int64_t iw_bal, uint8_t flags,
                                        const uint8_t *proof, size_t proof_len,
                                        const uint8_t bsk[32],
                                        struct transaction *tx_out)
{
    size_t wire_cap = iw_wire_estimate(req, n_act, proof_len);
    uint8_t *wire = zcl_calloc(wire_cap, 1u, "iw_v6_wire");
    struct script *t_sigs = zcl_calloc(req->n_t_inputs ? req->n_t_inputs : 1u, sizeof *t_sigs, "iw_tsigs");
    struct transaction_v6_prevout *prevs = zcl_calloc(req->n_t_inputs ? req->n_t_inputs : 1u, sizeof *prevs, "iw_prevs");
    uint8_t (*sap_sigs)[64] = zcl_calloc(req->n_sapling_spends ? req->n_sapling_spends : 1u, 64u, "iw_sapsigs");
    uint8_t sap_bind[64] = {0}, iw_bind[64] = {0};
    struct transaction tx_tmp = {0};
    struct zcl_result r = (!wire || !t_sigs || !prevs || !sap_sigs) ? ZCL_ERR(-1, "ironwood tx: out of memory") : ZCL_OK;
    if (r.ok) {
        iw_fill_prevouts(req, prevs);
        size_t len = 0u;
        if (!iw_encode_v6_wire(req, NULL, sap_sigs, sap_bind, acts, n_act,
                               iw_bal, flags, proof, proof_len, iw_bind, wire, wire_cap, &len))
            r = ZCL_ERR(-1, "ironwood tx: unsigned v6 wire buffer overflow");
        else
            r = iw_decode_v6_wire(wire, len, &tx_tmp, "ironwood tx: unsigned v6 decode failed");
    }
    if (r.ok && req->n_t_inputs > 0u) r = iw_sign_p2pkh_inputs(req, &tx_tmp, prevs, t_sigs);
    if (r.ok) r = iw_sign_shielded(req, &tx_tmp, prevs, acts, n_act, bsk, sap_sigs, sap_bind, iw_bind);
    transaction_free(&tx_tmp);
    if (r.ok) {
        size_t len = 0u;
        if (!iw_encode_v6_wire(req, t_sigs, sap_sigs, sap_bind, acts, n_act,
                               iw_bal, flags, proof, proof_len, iw_bind, wire, wire_cap, &len))
            r = ZCL_ERR(-1, "ironwood tx: signed v6 wire buffer overflow");
        else
            r = iw_decode_v6_wire(wire, len, tx_out, "ironwood tx: signed v6 decode failed");
    }
    free(sap_sigs);
    free(prevs);
    free(t_sigs);
    free(wire);
    return r;
}

static struct zcl_result iw_prove_and_finalize(const struct ironwood_tx_build_request *req,
                                               size_t n_act,
                                               struct ironwood_action_witness_input *w_in,
                                               struct iw_act_wire *acts,
                                               uint8_t *proof, size_t proof_cap,
                                               struct transaction *tx_out)
{
    uint8_t bsk[32] = {0};
    int64_t iw_bal = 0;
    size_t proof_len = 0u;
    struct zcl_result r = iw_build_actions(req, n_act, w_in, acts, &iw_bal, bsk);
    if (r.ok) r = ironwood_circuit_prove_bundle(w_in, n_act, proof, proof_cap, &proof_len);
    uint8_t flags = (uint8_t)((req->enable_spends ? 1u : 0u) |
                              (req->enable_outputs ? 2u : 0u) | 4u);
    if (r.ok) r = iw_finalize_tx(req, acts, n_act, iw_bal, flags, proof, proof_len, bsk, tx_out);
    memory_cleanse(bsk, sizeof bsk);
    return r;
}

struct zcl_result ironwood_tx_build(const struct ironwood_tx_build_request *req,
                                    struct transaction *tx_out)
{
    if (!req || !tx_out || !req->branch_id ||
        req->n_t_inputs > IW_TX_MAX_T_IO || req->n_t_outputs > IW_TX_MAX_T_IO ||
        req->n_sapling_spends > IW_TX_MAX_SAP_SPENDS)
        return ZCL_ERR(-1, "ironwood tx: invalid build request");
    size_t n_act = req->n_iw_spends > req->n_iw_outputs ? req->n_iw_spends : req->n_iw_outputs;
    if (n_act < 2u) n_act = 2u;
    if (n_act > IW_TX_MAX_ACTIONS)
        return ZCL_ERR(-1, "ironwood tx: action count exceeds limit");

    struct ironwood_action_witness_input *w_in = zcl_calloc(n_act, sizeof *w_in, "iw_tx_win");
    struct iw_act_wire *acts = zcl_calloc(n_act, sizeof *acts, "iw_tx_acts");
    size_t proof_cap = 2720u + 2272u * n_act;
    uint8_t *proof = zcl_calloc(proof_cap, 1u, "iw_tx_proof");
    struct zcl_result r = (!w_in || !acts || !proof)
        ? ZCL_ERR(-1, "ironwood tx: alloc failed")
        : iw_prove_and_finalize(req, n_act, w_in, acts, proof, proof_cap, tx_out);

    if (acts) memory_cleanse(acts, n_act * sizeof *acts);
    if (w_in) memory_cleanse(w_in, n_act * sizeof *w_in);
    free(proof);
    free(acts);
    free(w_in);
    return r;
}

