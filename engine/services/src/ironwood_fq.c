/* purpose: Fixed-width Pallas scalar-field arithmetic and point helpers. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_fq.h"
#include "ironwood_pasta_internal.h"
#include "base/cleanse.h"
#include <stddef.h>
#include <string.h>

__extension__ typedef unsigned __int128 wide_u128;

/* Pallas scalar order q (= Vesta Fp) from pasta_curves 0.6.0. */
static const uint64_t fq_modulus[4] = {
    UINT64_C(0x8c46eb2100000001), UINT64_C(0x224698fc0994a8dd),
    UINT64_C(0x0000000000000000), UINT64_C(0x4000000000000000)
};
static const uint64_t fq_mont_inv_neg = UINT64_C(0x8c46eb20ffffffff);
static const uint64_t fq_mont_r1[4] = {
    UINT64_C(0x5b2b3e9cfffffffd), UINT64_C(0x992c350be3420567),
    UINT64_C(0xffffffffffffffff), UINT64_C(0x3fffffffffffffff)
};
static const uint64_t fq_mont_r2[4] = {
    UINT64_C(0xfc9678ff0000000f), UINT64_C(0x67bb433d891a16e3),
    UINT64_C(0x7fae231004ccf590), UINT64_C(0x096d41af7ccfdaa9)
};
static const uint64_t fp_modulus[4] = {
    UINT64_C(0x992d30ed00000001), UINT64_C(0x224698fc094cf91b),
    UINT64_C(0x0000000000000000), UINT64_C(0x4000000000000000)
};
static const struct pallas_fp fp_mont_r1 = {{
    UINT64_C(0x34786d38fffffffd), UINT64_C(0x992c350be41914ad),
    UINT64_C(0xffffffffffffffff), UINT64_C(0x3fffffffffffffff)
}};

static uint64_t sub_limbs(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < 4; ++i) {
        wide_u128 d = (wide_u128)a[i] - b[i] - borrow;
        out[i] = (uint64_t)d;
        borrow = (uint64_t)(d >> 127);
    }
    return borrow;
}

static uint64_t ct_mask(uint64_t pick_b)
{
    uint64_t mask = UINT64_C(0) - pick_b;
    return *(const volatile uint64_t *)&mask;
}

static void ct_select(uint64_t out[4], const uint64_t a[4], const uint64_t b[4], uint64_t pick_b)
{
    uint64_t mask = ct_mask(pick_b);
    for (size_t i = 0; i < 4; ++i) out[i] = (a[i] & ~mask) | (b[i] & mask);
}

static void load_le_limbs(uint64_t out[4], const uint8_t bytes[32])
{
    for (size_t i = 0; i < 4; ++i) out[i] = 0;
    for (size_t i = 0; i < 32; ++i) out[i / 8] |= (uint64_t)bytes[i] << (8 * (i % 8));
}

static void reduce_u256_mod(uint64_t out[4], const uint8_t bytes[32], const uint64_t mod[4])
{
    uint64_t cur[4], diff[4];
    load_le_limbs(cur, bytes);
    for (size_t step = 0; step < 4; ++step) {
        uint64_t borrow = sub_limbs(diff, cur, mod);
        ct_select(cur, cur, diff, borrow ^ UINT64_C(1));
    }
    for (size_t i = 0; i < 4; ++i) out[i] = cur[i];
    memory_cleanse(cur, sizeof cur);
    memory_cleanse(diff, sizeof diff);
}

struct zcl_result pallas_fq_read(struct pallas_fq *out, const uint8_t bytes[32])
{
    if (!out || !bytes) return ZCL_ERR(-1, "Invalid Pallas scalar input");
    struct pallas_fq x = {{0}};
    uint64_t ignored[4];
    load_le_limbs(x.limb, bytes);
    uint64_t borrow = sub_limbs(ignored, x.limb, fq_modulus);
    memory_cleanse(ignored, sizeof ignored);
    if (!borrow) {
        memory_cleanse(&x, sizeof x);
        return ZCL_ERR(-1, "Noncanonical Pallas scalar");
    }
    *out = x;
    memory_cleanse(&x, sizeof x);
    return ZCL_OK;
}

void pallas_fq_write(uint8_t out[32], const struct pallas_fq *a)
{
    struct pallas_fq snap = *a;
    for (size_t i = 0; i < 32; ++i) out[i] = (uint8_t)(snap.limb[i / 8] >> (8 * (i % 8)));
    memory_cleanse(&snap, sizeof snap);
}

void pallas_fq_add(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b)
{
    uint64_t sum[4], reduced[4], carry = 0;
    for (size_t i = 0; i < 4; ++i) {
        wide_u128 t = (wide_u128)a->limb[i] + b->limb[i] + carry;
        sum[i] = (uint64_t)t;
        carry = (uint64_t)(t >> 64);
    }
    uint64_t borrow = sub_limbs(reduced, sum, fq_modulus);
    ct_select(out->limb, sum, reduced, borrow ^ UINT64_C(1));
    memory_cleanse(sum, sizeof sum);
    memory_cleanse(reduced, sizeof reduced);
}

void pallas_fq_sub(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b)
{
    uint64_t diff[4], carry = 0;
    uint64_t mask = ct_mask(sub_limbs(diff, a->limb, b->limb));
    for (size_t i = 0; i < 4; ++i) {
        wide_u128 t = (wide_u128)diff[i] + (fq_modulus[i] & mask) + carry;
        out->limb[i] = (uint64_t)t;
        carry = (uint64_t)(t >> 64);
    }
    memory_cleanse(diff, sizeof diff);
}

uint64_t pallas_fq_is_zero(const struct pallas_fq *a)
{
    uint64_t d = a->limb[0] | a->limb[1] | a->limb[2] | a->limb[3];
    return ((d | (UINT64_C(0) - d)) >> 63) ^ UINT64_C(1);
}

void pallas_fq_neg(struct pallas_fq *out, const struct pallas_fq *a)
{
    static const struct pallas_fq zero = {{0, 0, 0, 0}};
    pallas_fq_sub(out, &zero, a);
}

static void fq_mont_mul(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t t[5] = {0, 0, 0, 0, 0};
    for (size_t i = 0; i < 4; ++i) {
        wide_u128 c = 0;
        for (size_t j = 0; j < 4; ++j) {
            wide_u128 v = (wide_u128)a[i] * b[j] + t[j] + c;
            t[j] = (uint64_t)v;
            c = v >> 64;
        }
        t[4] += (uint64_t)c;
        uint64_t m = t[0] * fq_mont_inv_neg;
        wide_u128 r = (wide_u128)m * fq_modulus[0] + t[0];
        c = r >> 64;
        for (size_t j = 1; j < 4; ++j) {
            wide_u128 v = (wide_u128)m * fq_modulus[j] + t[j] + c;
            t[j - 1] = (uint64_t)v;
            c = v >> 64;
        }
        wide_u128 top = (wide_u128)t[4] + c;
        t[3] = (uint64_t)top;
        t[4] = (uint64_t)(top >> 64);
    }
    uint64_t reduced[4];
    uint64_t borrow = sub_limbs(reduced, t, fq_modulus);
    ct_select(out, t, reduced, borrow ^ UINT64_C(1));
    memory_cleanse(t, sizeof t);
    memory_cleanse(reduced, sizeof reduced);
}

void pallas_fq_mul(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b)
{
    struct { uint64_t lhs[4], rhs[4], tmp[4]; } scratch;
    for (size_t i = 0; i < 4; ++i) {
        scratch.lhs[i] = a->limb[i];
        scratch.rhs[i] = b->limb[i];
    }
    fq_mont_mul(scratch.tmp, scratch.lhs, scratch.rhs);
    fq_mont_mul(out->limb, scratch.tmp, fq_mont_r2);
    memory_cleanse(&scratch, sizeof scratch);
}

void pallas_fq_reduce_wide(struct pallas_fq *out, const uint8_t wide[64])
{
    struct pallas_fq lo, hi, shifted, r1;
    for (size_t i = 0; i < 4; ++i) r1.limb[i] = fq_mont_r1[i];
    reduce_u256_mod(lo.limb, wide, fq_modulus);
    reduce_u256_mod(hi.limb, wide + 32, fq_modulus);
    pallas_fq_mul(&shifted, &hi, &r1);
    pallas_fq_add(out, &lo, &shifted);
    memory_cleanse(&lo, sizeof lo);
    memory_cleanse(&hi, sizeof hi);
    memory_cleanse(&shifted, sizeof shifted);
}

void pallas_fp_reduce_wide(struct pallas_fp *out, const uint8_t wide[64])
{
    struct pallas_fp lo, hi, shifted;
    reduce_u256_mod(lo.limb, wide, fp_modulus);
    reduce_u256_mod(hi.limb, wide + 32, fp_modulus);
    pallas_fp_mul(&shifted, &hi, &fp_mont_r1);
    pallas_fp_add(out, &lo, &shifted);
    memory_cleanse(&lo, sizeof lo);
    memory_cleanse(&hi, sizeof hi);
    memory_cleanse(&shifted, sizeof shifted);
}

struct zcl_result ironwood_pallas_decode_jacobian(const uint8_t encoded[32],
                                                  struct pallas_point *out)
{
    if (!encoded || !out) return ZCL_ERR(-1, "Missing Pallas point input");
    uint8_t affine[64];
    struct zcl_result r = ironwood_pasta_point(encoded, IRONWOOD_PALLAS, false, affine);
    if (!r.ok) return r;
    struct pallas_point pt = { .z = {{1, 0, 0, 0}} };
    r = pallas_fp_read(&pt.x, affine);
    if (r.ok) r = pallas_fp_read(&pt.y, affine + 32);
    if (r.ok) *out = pt;
    memory_cleanse(affine, sizeof affine);
    memory_cleanse(&pt, sizeof pt);
    return r;
}

struct zcl_result ironwood_pallas_encode_jacobian(const struct pallas_point *point,
                                                  bool allow_identity,
                                                  uint8_t out[32])
{
    if (!point || !out) return ZCL_ERR(-1, "Missing Pallas point encoding input");
    uint64_t z_or = point->z.limb[0] | point->z.limb[1] | point->z.limb[2] | point->z.limb[3];
    if (z_or == 0) {
        if (!allow_identity) return ZCL_ERR(-1, "Unexpected Pallas identity point");
        memset(out, 0, 32);
        return ZCL_OK;
    }
    struct {
        struct pallas_fp inv, sq, cube, x, y;
        uint8_t encoded[32], ybytes[32];
    } s = {0};
    struct zcl_result r = pallas_fp_invert(&s.inv, &point->z);
    if (r.ok) {
        pallas_fp_mul(&s.sq, &s.inv, &s.inv);
        pallas_fp_mul(&s.cube, &s.sq, &s.inv);
        pallas_fp_mul(&s.x, &point->x, &s.sq);
        pallas_fp_mul(&s.y, &point->y, &s.cube);
        pallas_fp_write(s.encoded, &s.x);
        pallas_fp_write(s.ybytes, &s.y);
        s.encoded[31] |= (uint8_t)((s.ybytes[0] & 1u) << 7);
        memcpy(out, s.encoded, sizeof s.encoded);
    }
    memory_cleanse(&s, sizeof s);
    return r;
}

static void fq_pow_limbs(struct pallas_fq *out, const struct pallas_fq *base,
                         const uint64_t exp[4])
{
    struct pallas_fq res = {{1, 0, 0, 0}}, acc = *base;
    for (int w = 0; w < 4; ++w) {
        uint64_t bits = exp[w];
        for (int b = 0; b < 64; ++b) {
            if ((bits >> b) & 1u) pallas_fq_mul(&res, &res, &acc);
            pallas_fq_mul(&acc, &acc, &acc);
        }
    }
    *out = res;
}

struct zcl_result pallas_fq_invert(struct pallas_fq *out, const struct pallas_fq *a)
{
    if (!out || !a) return ZCL_ERR(-1, "pallas_fq_invert: null argument");
    if (pallas_fq_is_zero(a)) return ZCL_ERR(-1, "pallas_fq_invert: zero element");
    /* q - 2 = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb20ffffffff */
    static const uint64_t q_minus_2[4] = {
        0x8c46eb20ffffffffULL, 0x224698fc0994a8ddULL,
        0x0000000000000000ULL, 0x4000000000000000ULL
    };
    fq_pow_limbs(out, a, q_minus_2);
    return ZCL_OK;
}

static bool fq_eq(const struct pallas_fq *a, const struct pallas_fq *b)
{
    return ((a->limb[0] ^ b->limb[0]) | (a->limb[1] ^ b->limb[1]) |
            (a->limb[2] ^ b->limb[2]) | (a->limb[3] ^ b->limb[3])) == 0;
}

static bool fq_is_one(const struct pallas_fq *a)
{
    static const struct pallas_fq one = {{1, 0, 0, 0}};
    return fq_eq(a, &one);
}

struct zcl_result pallas_fq_sqrt(struct pallas_fq *out, const struct pallas_fq *a)
{
    if (!out || !a) return ZCL_ERR(-1, "pallas_fq_sqrt: non-residue");
    if (pallas_fq_is_zero(a)) { memset(out, 0, sizeof *out); return ZCL_OK; }
    /* q - 1 = 2^32 * T, where T = (q - 1) >> 32, and (T + 1) / 2 */
    static const uint64_t t_exp[4] = {
        0x0994a8dd8c46eb21ULL, 0x00000000224698fcULL,
        0x0000000000000000ULL, 0x0000000040000000ULL
    };
    static const uint64_t t_plus_1_half[4] = {
        0x04ca546ec6237591ULL, 0x0000000011234c7eULL,
        0x0000000000000000ULL, 0x0000000020000000ULL
    };
    struct pallas_fq five = {{5, 0, 0, 0}}, c, r, t;
    fq_pow_limbs(&c, &five, t_exp);
    fq_pow_limbs(&r, a, t_plus_1_half);
    fq_pow_limbs(&t, a, t_exp);
    unsigned m = 32u;
    while (!fq_is_one(&t)) {
        struct pallas_fq tmp = t;
        unsigned i = 0;
        while (!fq_is_one(&tmp) && i < m) {
            pallas_fq_mul(&tmp, &tmp, &tmp);
            i++;
        }
        if (i == m) return ZCL_ERR(-1, "pallas_fq_sqrt: non-residue");
        struct pallas_fq b = c;
        for (unsigned j = 0; j + 1 < m - i; ++j) pallas_fq_mul(&b, &b, &b);
        pallas_fq_mul(&r, &r, &b);
        pallas_fq_mul(&c, &b, &b);
        pallas_fq_mul(&t, &t, &c);
        m = i;
    }
    struct pallas_fq check;
    pallas_fq_mul(&check, &r, &r);
    if (!fq_eq(&check, a)) return ZCL_ERR(-1, "pallas_fq_sqrt: non-residue");
    *out = r;
    return ZCL_OK;
}
