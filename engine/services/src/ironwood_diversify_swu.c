/* purpose: Map public Pasta field elements to the Iso-Pallas curve. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_diversify_hash.h"
#include "ironwood_pasta_internal.h"
#include <stdbool.h>
#include <stdint.h>
#include <openssl/bn.h>
#include <string.h>
struct swu_work { BN_CTX *ctx; bool started; BIGNUM *p,*u,*a,*z,*b,*zu,*ta,*x,*g,*y,*t,*d; };
static bool swu_init(struct swu_work *w, const uint8_t input[32])
{
    static const uint8_t a_le[32]={0x4b,0x01,0x7a,0x65,0x0b,0x4b,0xbb,0x92,0x9f,0xa5,0x27,0x1a,0x58,0x34,0x41,0xb7,0x42,0x07,0x37,0x58,0x72,0x2d,0xbe,0x49,0x9c,0x8c,0xea,0xb0,0x2e,0x4a,0x35,0x18};
    w->ctx=BN_CTX_new(); w->p=ironwood_pasta_fp_modulus();
    if (!w->ctx || !w->p) return false;
    BN_CTX_start(w->ctx); w->started=true;
    w->u=BN_CTX_get(w->ctx); w->a=BN_CTX_get(w->ctx); w->z=BN_CTX_get(w->ctx); w->b=BN_CTX_get(w->ctx);
    w->zu=BN_CTX_get(w->ctx); w->ta=BN_CTX_get(w->ctx); w->x=BN_CTX_get(w->ctx); w->g=BN_CTX_get(w->ctx);
    w->y=BN_CTX_get(w->ctx); w->t=BN_CTX_get(w->ctx); w->d=BN_CTX_get(w->ctx);
    return w->d && BN_lebin2bn(input,32,w->u) && BN_cmp(w->u,w->p)<0 && BN_lebin2bn(a_le,32,w->a) &&
        BN_set_word(w->z,13)==1 && BN_mod_sub(w->z,w->p,w->z,w->p,w->ctx)==1 && BN_set_word(w->b,1265)==1;
}
static void swu_free(struct swu_work *w)
{
    if (w->ctx) {if (w->started) BN_CTX_end(w->ctx); BN_CTX_free(w->ctx);}
    BN_free(w->p);
}
static bool swu_x1(struct swu_work *w)
{
    BN_CTX *c=w->ctx; BIGNUM *p=w->p;
    if (BN_set_word(w->d,1)!=1 || BN_mod_sqr(w->zu,w->u,p,c)!=1 || BN_mod_mul(w->zu,w->zu,w->z,p,c)!=1 ||
        BN_mod_sqr(w->ta,w->zu,p,c)!=1 || BN_mod_add(w->ta,w->ta,w->zu,p,c)!=1 ||
        BN_mod_add(w->x,w->ta,w->d,p,c)!=1 || BN_mod_mul(w->x,w->x,w->b,p,c)!=1)
        return false;
    if (BN_is_zero(w->ta)) { if (BN_mod_add(w->d,w->z,w->ta,p,c)!=1) return false; }
    else if (BN_mod_sub(w->d,p,w->ta,p,c)!=1) return false;
    return BN_mod_mul(w->d,w->d,w->a,p,c)==1 && BN_mod_inverse(w->t,w->d,p,c) &&
        BN_mod_mul(w->x,w->x,w->t,p,c)==1;
}
static bool swu_curve_value(struct swu_work *w)
{
    return BN_mod_sqr(w->g,w->x,w->p,w->ctx)==1 && BN_mod_mul(w->g,w->g,w->x,w->p,w->ctx)==1 &&
        BN_mod_mul(w->t,w->a,w->x,w->p,w->ctx)==1 && BN_mod_add(w->g,w->g,w->t,w->p,w->ctx)==1 &&
        BN_mod_add(w->g,w->g,w->b,w->p,w->ctx)==1;
}
static bool swu_y(struct swu_work *w)
{
    if (!swu_curve_value(w)) return false;
    int legendre=BN_kronecker(w->g,w->p,w->ctx);
    if (legendre == -2) return false;
    if (legendre == -1 && (BN_mod_mul(w->x,w->x,w->zu,w->p,w->ctx)!=1 || !swu_curve_value(w))) return false;
    if (!BN_mod_sqrt(w->y,w->g,w->p,w->ctx)) return false; // raw-return-ok:public-api-returns-diagnostic
    if (BN_is_odd(w->u)!=BN_is_odd(w->y) && BN_mod_sub(w->y,w->p,w->y,w->p,w->ctx)!=1) return false;
    return true;
}
/* Input canonical Fp LE, x/y canonical Fp LE; on failure the
 * full 64-byte output remains unchanged. Not suitable for private inputs. */
struct zcl_result ironwood_diversify_swu_public(const uint8_t input[32], uint8_t output[64])
{
    if (!input || !output) return ZCL_ERR(-1, "Invalid public SWU input");
    struct swu_work w = {0}; uint8_t next[64];
    bool ok = swu_init(&w,input) && swu_x1(&w) && swu_y(&w) &&
        BN_bn2lebinpad(w.x,next,32)==32 && BN_bn2lebinpad(w.y,next+32,32)==32;
    swu_free(&w);
    if (ok) memcpy(output,next,sizeof next);
    return ok ? ZCL_OK : ZCL_ERR(-1, "Cannot map public SWU input");
}
