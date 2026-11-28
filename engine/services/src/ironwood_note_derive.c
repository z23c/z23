/* purpose: Derive prepared public Ironwood V3 note fields from a test seed. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_note_commitment.h"
#include "ironwood_pasta_internal.h"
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
    BN_free(reduced); BN_free(value); BN_free(modulus); EC_GROUP_free(vesta); BN_CTX_free(ctx);
    return ok;
}
static bool expand_seed(const uint8_t seed[32], uint8_t tag, const uint8_t rho[32],
                        bool scalar, uint8_t out[32])
{
    struct blake2b_ctx hash;
    uint8_t wide[64];
    return !blake2b_init_salt_personal(&hash,64,NULL,0,NULL,personal) &&
        !blake2b_update(&hash,seed,32) && !blake2b_update(&hash,&tag,1) &&
        !blake2b_update(&hash,rho,32) && !blake2b_final(&hash,wide,64) &&
        reduce_wide(wide, scalar, out);
}
static bool derive_rcm(const struct ironwood_note_commitment_public *in,
                       const uint8_t seed[32], uint8_t out[32])
{
    const uint8_t tag = 0x0b;
    uint8_t value[8], wide[64];
    struct blake2b_ctx hash;
    zcl_write_u64_le(value, in->value);
    return !blake2b_init_salt_personal(&hash,64,NULL,0,NULL,personal) &&
        !blake2b_update(&hash,seed,32) && !blake2b_update(&hash,&tag,1) &&
        !blake2b_update(&hash,in->gd,32) && !blake2b_update(&hash,in->pkd,32) &&
        !blake2b_update(&hash,value,8) && !blake2b_update(&hash,in->rho,32) &&
        !blake2b_update(&hash,in->psi,32) && !blake2b_final(&hash,wide,64) &&
        reduce_wide(wide, true, out);
}
static bool seed_valid(const uint8_t seed[32], const uint8_t rho[32])
{
    uint8_t esk[32], any = 0;
    if (!expand_seed(seed, 0x04, rho, true, esk)) return false;
    for (size_t i = 0; i < sizeof esk; ++i) any |= esk[i];
    return any != 0;
}
struct zcl_result ironwood_note_derive_public(const struct ironwood_note_commitment_public *in,
    const uint8_t rseed[32], struct ironwood_note_commitment_public *out)
{
    if (!in || !rseed || !out || !ironwood_pasta_fp_canonical(in->rho).ok)
        return ZCL_ERR(-1, "Invalid public note derivation input");
    uint8_t affine[64];
    if (!ironwood_pasta_point(in->gd, IRONWOOD_PALLAS, false, affine).ok ||
        !ironwood_pasta_point(in->pkd, IRONWOOD_PALLAS, false, affine).ok ||
        !seed_valid(rseed, in->rho))
        return ZCL_ERR(-1, "Invalid public note point or seed");
    struct ironwood_note_commitment_public next = *in;
    if (!expand_seed(rseed, 0x09, in->rho, false, next.psi) || !derive_rcm(&next, rseed, next.rcm))
        return ZCL_ERR(-1, "Cannot derive public note fields");
    *out = next;
    return ZCL_OK;
}
