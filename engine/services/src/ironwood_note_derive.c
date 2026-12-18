/* purpose: Derive prepared public Ironwood V3 note fields from a test seed. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_note_commitment.h"
#include "services/ironwood_public_recipient.h"
#include "services/ironwood_diversify_hash.h"
#include "ironwood_pallas_agreement.h"
#include "ironwood_pasta_internal.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/blake2b.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <string.h>

static const uint8_t personal[16] = {
    'Z','c','a','s','h','_','E','x','p','a','n','d','S','e','e','d'
};
static bool reduce_wide(const uint8_t wide[64], bool scalar, uint8_t out[32])
{
    BN_CTX *ctx = BN_CTX_new();
    EC_GROUP *vesta = NULL;
    BIGNUM *modulus = NULL, *value = BN_lebin2bn(wide, 64, NULL), *reduced = BN_new();
    if (scalar && ctx && ironwood_pasta_group(IRONWOOD_VESTA, ctx, &vesta).ok) {
        modulus = BN_new();
        if (modulus && EC_GROUP_get_curve(vesta, modulus, NULL, NULL, ctx) != 1) {
            BN_free(modulus); modulus = NULL;
        }
    } else if (!scalar) modulus = ironwood_pasta_fp_modulus();
    bool ok = ctx && modulus && value && reduced && BN_nnmod(reduced, value, modulus, ctx) == 1 &&
        BN_bn2lebinpad(reduced, out, 32) == 32;
    BN_clear_free(reduced); BN_clear_free(value); BN_free(modulus); EC_GROUP_free(vesta); BN_CTX_free(ctx);
    return ok;
}
static bool expand_seed(const uint8_t seed[32], uint8_t tag, const uint8_t rho[32],
                        bool scalar, uint8_t out[32])
{
    struct blake2b_ctx hash;
    uint8_t wide[64];
    bool ok = !blake2b_init_salt_personal(&hash,64,NULL,0,NULL,personal) &&
        !blake2b_update(&hash,seed,32) && !blake2b_update(&hash,&tag,1) &&
        !blake2b_update(&hash,rho,32) && !blake2b_final(&hash,wide,64) &&
        reduce_wide(wide, scalar, out);
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&hash, sizeof hash);
    return ok;
}
static bool derive_rcm(const struct ironwood_note_commitment_public *in,
                       const uint8_t seed[32], uint8_t out[32])
{
    const uint8_t tag = 0x0b;
    uint8_t value[8], wide[64];
    struct blake2b_ctx hash;
    zcl_write_u64_le(value, in->value);
    bool ok = !blake2b_init_salt_personal(&hash,64,NULL,0,NULL,personal) &&
        !blake2b_update(&hash,seed,32) && !blake2b_update(&hash,&tag,1) &&
        !blake2b_update(&hash,in->gd,32) && !blake2b_update(&hash,in->pkd,32) &&
        !blake2b_update(&hash,value,8) && !blake2b_update(&hash,in->rho,32) &&
        !blake2b_update(&hash,in->psi,32) && !blake2b_final(&hash,wide,64) &&
        reduce_wide(wide, true, out);
    memory_cleanse(wide, sizeof wide);
    memory_cleanse(&hash, sizeof hash);
    return ok;
}
static bool derive_esk(const uint8_t seed[32], const uint8_t rho[32], uint8_t esk[32])
{
    uint8_t any = 0;
    if (!expand_seed(seed, 0x04, rho, true, esk)) return false;
    for (size_t i = 0; i < 32; ++i) any |= esk[i];
    return any != 0;
}
static struct zcl_result derive_fields(const struct ironwood_note_commitment_public *in,
    const uint8_t rseed[32], struct ironwood_note_commitment_public *out, uint8_t esk[32])
{
    if (!in || !rseed || !out || !ironwood_pasta_fp_canonical(in->rho).ok)
        return ZCL_ERR(-1, "Invalid public note derivation input");
    uint8_t affine[64];
    if (!ironwood_pasta_point(in->gd, IRONWOOD_PALLAS, false, affine).ok ||
        !ironwood_pasta_point(in->pkd, IRONWOOD_PALLAS, false, affine).ok ||
        !derive_esk(rseed, in->rho, esk))
        return ZCL_ERR(-1, "Invalid public note point or seed");
    struct ironwood_note_commitment_public next = *in;
    bool ok = expand_seed(rseed, 0x09, in->rho, false, next.psi) && derive_rcm(&next, rseed, next.rcm);
    if (ok) *out = next;
    memory_cleanse(&next, sizeof next);
    return ok ? ZCL_OK : ZCL_ERR(-1, "Cannot derive public note fields");
}

struct zcl_result ironwood_note_derive_public(const struct ironwood_note_commitment_public *in,
    const uint8_t rseed[32], struct ironwood_note_commitment_public *out)
{
    uint8_t esk[32];
    struct zcl_result result = derive_fields(in, rseed, out, esk);
    memory_cleanse(esk, sizeof esk);
    return result;
}

struct zcl_result ironwood_public_recipient_output_build(
    const struct ironwood_public_recipient_note *note, const uint8_t pk_d[32],
    const uint8_t rho[32], struct ironwood_public_recipient_output *out)
{
    if (!note || !pk_d || !rho || !out) return ZCL_ERR(-1, "Missing public V3 note input");
    struct ironwood_note_commitment_public fields = {.value = note->value};
    struct ironwood_public_sender_agreement sender;
    struct ironwood_public_recipient_output next;
    uint8_t esk[32];
    memcpy(fields.pkd, pk_d, sizeof fields.pkd);
    memcpy(fields.rho, rho, sizeof fields.rho);
    struct zcl_result result = ironwood_diversify_hash_public(note->diversifier, fields.gd);
    if (result.ok) result = derive_fields(&fields, note->rseed, &fields, esk);
    if (result.ok) result = ironwood_note_commitment_compute_public(&fields, next.cmx);
    if (result.ok) result = ironwood_research_sender_agree_gd(esk, fields.gd, fields.pkd, &sender);
    if (result.ok) result = ironwood_public_recipient_encrypt(note, sender.shared, sender.epk, next.enc_ciphertext);
    if (result.ok) {
        memcpy(next.epk, sender.epk, sizeof next.epk);
        *out = next;
    }
    memory_cleanse(esk, sizeof esk);
    memory_cleanse(&sender, sizeof sender);
    memory_cleanse(&fields, sizeof fields);
    return result;
}
