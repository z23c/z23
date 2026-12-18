/* purpose: Map public Orchard diversifiers to Pallas points. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_diversify_hash.h"
#include "ironwood_pasta_internal.h"
#include "base/serialize_le.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <string.h>
/* Canonical Fp limbs from pasta_curves 0.6.0 Ep::ISOGENY_CONSTANTS. */
static const uint64_t iso_constants[13][4] = {
    {0x775f6034aaaaaaabULL, 0x4081775473d8375bULL, 0xe38e38e38e38e38eULL, 0x0e38e38e38e38e38ULL},
    {0x8cf863b02814fb76ULL, 0x0f93b82ee4b99495ULL, 0x267c7ffa51cf412aULL, 0x3509afd51872d88eULL},
    {0x0eb64faef37ea4f7ULL, 0x380af066cfeb6d69ULL, 0x98c7d7ac3d98fd13ULL, 0x17329b9ec5253753ULL},
    {0xeebec06955555580ULL, 0x8102eea8e7b06eb6ULL, 0xc71c71c71c71c71cULL, 0x1c71c71c71c71c71ULL},
    {0xc47f2ab668bcd71fULL, 0x9c434ac1c96b6980ULL, 0x5a607fcce0494a79ULL, 0x1d572e7ddc099cffULL},
    {0x2aa3af1eae5b6604ULL, 0xb4abf9fb9a1fc81cULL, 0x1d13bf2a7f22b105ULL, 0x325669becaecd5d1ULL},
    {0x5ad985b5e38e38e4ULL, 0x7642b01ad461bad2ULL, 0x4bda12f684bda12fULL, 0x1a12f684bda12f68ULL},
    {0xc67c31d8140a7dbbULL, 0x07c9dc17725cca4aULL, 0x133e3ffd28e7a095ULL, 0x1a84d7ea8c396c47ULL},
    {0x02e2be87d225b234ULL, 0x1765e924f7459378ULL, 0x303216cce1db9ff1ULL, 0x3fb98ff0d2ddcaddULL},
    {0x93e53ab371c71c4fULL, 0x0ac03e8e134eb3e4ULL, 0x7b425ed097b425edULL, 0x025ed097b425ed09ULL},
    {0x5a28279b1d1b42aeULL, 0x5941a3a4a97aa1b3ULL, 0x0790bfb3506defb6ULL, 0x0c02c5bcca0e6b7fULL},
    {0x4d90ab820b12320aULL, 0xd976bbfabbc5661dULL, 0x573b3d7f7d681310ULL, 0x17033d3c60c68173ULL},
    {0x992d30ecfffffde5ULL, 0x224698fc094cf91bULL, 0x0000000000000000ULL, 0x4000000000000000ULL},
};
static const uint8_t iso_a[32] = {0x4b,0x01,0x7a,0x65,0x0b,0x4b,0xbb,0x92,0x9f,0xa5,0x27,0x1a,0x58,0x34,0x41,0xb7,0x42,0x07,0x37,0x58,0x72,0x2d,0xbe,0x49,0x9c,0x8c,0xea,0xb0,0x2e,0x4a,0x35,0x18};
struct iso_work { BN_CTX *ctx; BIGNUM *p,*a,*b,*x,*y,*t,*nx,*dx,*ny,*dy,*c[13]; EC_GROUP *iso,*pallas; EC_POINT *p0,*p1,*sum,*result; bool started; };
static bool iso_init(struct iso_work *w)
{
    w->ctx=BN_CTX_new(); w->p=ironwood_pasta_fp_modulus(); if (!w->ctx || !w->p) return false;
    BN_CTX_start(w->ctx); w->started=true;
    w->a=BN_CTX_get(w->ctx); w->b=BN_CTX_get(w->ctx); w->x=BN_CTX_get(w->ctx); w->y=BN_CTX_get(w->ctx);
    w->t=BN_CTX_get(w->ctx); w->nx=BN_CTX_get(w->ctx); w->dx=BN_CTX_get(w->ctx); w->ny=BN_CTX_get(w->ctx); w->dy=BN_CTX_get(w->ctx);
    for (size_t i=0;i<13;++i) w->c[i]=BN_CTX_get(w->ctx);
    if (!w->c[12] || !BN_lebin2bn(iso_a,32,w->a) || BN_set_word(w->b,1265)!=1) return false;
    for (size_t i = 0; i < 13; ++i) {
        uint8_t bytes[32];
        for (size_t j = 0; j < 4; ++j)
            zcl_write_u64_le(bytes + 8 * j, iso_constants[i][j]);
        if (!BN_lebin2bn(bytes, 32, w->c[i]))
            return false; // raw-return-ok:public-api-returns-diagnostic
    }
    w->iso=EC_GROUP_new_curve_GFp(w->p,w->a,w->b,w->ctx);
    if (!w->iso || !ironwood_pasta_group(IRONWOOD_PALLAS,w->ctx,&w->pallas).ok) return false;
    w->p0=EC_POINT_new(w->iso); w->p1=EC_POINT_new(w->iso); w->sum=EC_POINT_new(w->iso); w->result=EC_POINT_new(w->pallas);
    return w->p0 && w->p1 && w->sum && w->result;
}
static void iso_free(struct iso_work *w)
{
    EC_POINT_free(w->p0); EC_POINT_free(w->p1); EC_POINT_free(w->sum); EC_POINT_free(w->result);
    EC_GROUP_free(w->iso); EC_GROUP_free(w->pallas); if(w->started) BN_CTX_end(w->ctx);
    BN_CTX_free(w->ctx); BN_free(w->p);
}
static bool iso_load(struct iso_work *w, EC_POINT *point, const uint8_t xy[64])
{
    return BN_lebin2bn(xy,32,w->x) && BN_lebin2bn(xy+32,32,w->y) &&
        EC_POINT_set_affine_coordinates(w->iso,point,w->x,w->y,w->ctx)==1;
}
static bool iso_poly(struct iso_work *w, BIGNUM *out, unsigned first, unsigned count, bool leading_one)
{
    if (BN_set_word(out, leading_one ? 1 : 0) != 1)
        return false; // raw-return-ok:public-api-returns-diagnostic
    for (unsigned i=0;i<count;++i)
        if (BN_mod_mul(out,out,w->x,w->p,w->ctx)!=1 || BN_mod_add(out,out,w->c[first+i],w->p,w->ctx)!=1) return false;
    return true;
}
static bool iso_finish(struct iso_work *w, uint8_t out[32])
{
    return BN_mod_mul(w->ny,w->ny,w->y,w->p,w->ctx)==1 &&
        BN_mod_inverse(w->t,w->dx,w->p,w->ctx) &&
        BN_mod_mul(w->nx,w->nx,w->t,w->p,w->ctx)==1 &&
        BN_mod_inverse(w->t,w->dy,w->p,w->ctx) &&
        BN_mod_mul(w->ny,w->ny,w->t,w->p,w->ctx)==1 &&
        EC_POINT_set_affine_coordinates(w->pallas,w->result,w->nx,w->ny,w->ctx)==1 &&
        BN_bn2lebinpad(w->nx,out,32)==32;
}
/* Returns -1 on error, 0 for identity, 1 for an encoded nonidentity point. */
static int iso_apply(struct iso_work *w, uint8_t out[32])
{
    int infinity=EC_POINT_is_at_infinity(w->iso,w->sum);
    if (infinity < 0) return -1; // raw-return-ok:public-api-returns-diagnostic
    if (infinity == 1) return 0;
    if (EC_POINT_get_affine_coordinates(w->iso,w->sum,w->x,w->y,w->ctx)!=1 ||
        !iso_poly(w,w->nx,0,4,false) || !iso_poly(w,w->dx,4,2,true) ||
        !iso_poly(w,w->ny,6,4,false) || !iso_poly(w,w->dy,10,3,true))
        return -1; // raw-return-ok:public-api-returns-diagnostic
    if (BN_is_zero(w->dx) || BN_is_zero(w->dy)) return 0;
    if (!iso_finish(w,out)) return -1; // raw-return-ok:public-api-returns-diagnostic
    if (BN_is_odd(w->ny)) out[31] |= 0x80;
    return 1;
}
static int iso_message(const uint8_t *message, size_t size, uint8_t out[32])
{
    uint8_t fields[2][32],xy0[64],xy1[64]; struct iso_work w={0}; int status=-1;
    if (!ironwood_diversify_field_public(message,size,fields).ok ||
        !ironwood_diversify_swu_public(fields[0],xy0).ok || !ironwood_diversify_swu_public(fields[1],xy1).ok ||
        !iso_init(&w) || !iso_load(&w,w.p0,xy0) || !iso_load(&w,w.p1,xy1) ||
        EC_POINT_add(w.iso,w.sum,w.p0,w.p1,w.ctx)!=1) goto done;
    status=iso_apply(&w,out);
done: iso_free(&w); return status;
}
struct zcl_result ironwood_diversify_hash_public(const uint8_t input[11], uint8_t out[32])
{
    if (!input || !out) return ZCL_ERR(-1,"Invalid public diversifier");
    uint8_t next[32]; int status=iso_message(input,11,next);
    if (status==0) status=iso_message(NULL,0,next);
    if (status!=1) return ZCL_ERR(-1,"Cannot map public diversifier");
    memcpy(out,next,32); return ZCL_OK;
}
