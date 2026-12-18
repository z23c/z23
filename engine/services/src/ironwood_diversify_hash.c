/* purpose: Derive public Orchard diversifier hash-to-field inputs. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_diversify_hash.h"
#include "ironwood_pasta_internal.h"
#include "crypto/blake2b.h"
#include <openssl/bn.h>
#include <string.h>

/* pasta_curves 0.6.0 hash_to_field("pallas", "z.cash:Orchard-gd", ...). */
static const uint8_t dst[] = "z.cash:Orchard-gd-pallas_XMD:BLAKE2b_SSWU_RO_";
static bool finish_hash(struct blake2b_ctx *ctx, uint8_t out[64])
{
    const uint8_t length = sizeof dst - 1;
    return !blake2b_update(ctx, dst, sizeof dst - 1) &&
        !blake2b_update(ctx, &length, 1) && !blake2b_final(ctx, out, 64);
}
static bool expand(const uint8_t *message, size_t size, uint8_t blocks[2][64])
{
    const uint8_t zero[128] = {0}, suffix[3] = {0, 128, 0};
    uint8_t b0[64], mixed[64], round = 1;
    struct blake2b_ctx ctx;
    if (blake2b_init(&ctx,64) || blake2b_update(&ctx,zero,sizeof zero) ||
        (size && blake2b_update(&ctx,message,size)) || blake2b_update(&ctx,suffix,sizeof suffix) ||
        !finish_hash(&ctx,b0) || blake2b_init(&ctx,64) ||
        blake2b_update(&ctx,b0,64) || blake2b_update(&ctx,&round,1) || !finish_hash(&ctx,blocks[0]))
        return false;
    for (size_t i = 0; i < 64; ++i) mixed[i] = b0[i] ^ blocks[0][i];
    round = 2;
    return !blake2b_init(&ctx,64) && !blake2b_update(&ctx,mixed,64) &&
        !blake2b_update(&ctx,&round,1) && finish_hash(&ctx,blocks[1]);
}
static bool reduce(const uint8_t block[64], uint8_t out[32])
{
    uint8_t little[64];
    for (size_t i = 0; i < 64; ++i) little[i] = block[63-i];
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = ironwood_pasta_fp_modulus(), *n = BN_lebin2bn(little,64,NULL), *r = BN_new();
    bool ok = ctx && p && n && r && BN_nnmod(r,n,p,ctx) == 1 && BN_bn2lebinpad(r,out,32) == 32;
    BN_free(r); BN_free(n); BN_free(p); BN_CTX_free(ctx);
    return ok;
}
struct zcl_result ironwood_diversify_field_public(const uint8_t *message, size_t size,
                                                   uint8_t out[2][32])
{
    if (!out || (size != 0 && size != 11) || (size && !message))
        return ZCL_ERR(-1, "Invalid public diversifier input");
    uint8_t blocks[2][64], next[2][32];
    if (!expand(message,size,blocks) || !reduce(blocks[0],next[0]) || !reduce(blocks[1],next[1]))
        return ZCL_ERR(-1, "Cannot derive public diversifier field elements");
    memcpy(out,next,sizeof next);
    return ZCL_OK;
}
