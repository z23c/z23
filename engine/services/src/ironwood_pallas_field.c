/* purpose: Fixed-width Pallas base-field arithmetic for isolated research. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_pallas_field.h"
#include "base/cleanse.h"
#include <stddef.h>
/* Fp from pasta_curves 0.6.0 fields/fp.rs, canonical little-endian limbs. */
static const uint64_t modulus[4] = {
    UINT64_C(0x992d30ed00000001), UINT64_C(0x224698fc094cf91b),
    UINT64_C(0), UINT64_C(0x4000000000000000)
};
__extension__ typedef unsigned __int128 wide;
static uint64_t subtract(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < 4; ++i) {
        wide d = (wide)a[i] - b[i] - borrow;
        out[i] = (uint64_t)d;
        borrow = (uint64_t)(d >> 127);
    }
    return borrow;
}
/* A 0/all-ones selection mask, read through volatile. With its bits known, a
 * compiler folds `(a & ~mask) | (b & mask)` into a select, and a select on a
 * secret bit can become a branch (clang -O3 does this on the scalar bit in
 * pallas_fp_mul), which makes the work depend on the secret. A volatile read
 * has unknown bits, so the selection is emitted as the arithmetic written here. */
static uint64_t secret_mask(uint64_t pick_b)
{
    uint64_t mask = UINT64_C(0) - pick_b;
    return *(const volatile uint64_t *)&mask;
}
static void select_limbs(uint64_t out[4], const uint64_t a[4], const uint64_t b[4], uint64_t pick_b)
{
    uint64_t mask = secret_mask(pick_b);
    for (size_t i = 0; i < 4; ++i) out[i] = (a[i] & ~mask) | (b[i] & mask);
}
struct zcl_result pallas_fp_read(struct pallas_fp *out, const uint8_t bytes[32])
{
    if (!out || !bytes) return ZCL_ERR(-1, "Invalid Pallas field input");
    struct pallas_fp x = {{0}}; uint64_t ignored[4];
    for (size_t i = 0; i < 32; ++i) x.limb[i / 8] |= (uint64_t)bytes[i] << (8 * (i % 8));
    if (!subtract(ignored, x.limb, modulus)) return ZCL_ERR(-1, "Noncanonical Pallas field element");
    *out = x;
    return ZCL_OK;
}
void pallas_fp_write(uint8_t out[32], const struct pallas_fp *a)
{
    const struct pallas_fp snapshot = *a;
    for (size_t i = 0; i < 32; ++i) out[i] = (uint8_t)(snapshot.limb[i / 8] >> (8 * (i % 8)));
}
void pallas_fp_add(struct pallas_fp *out, const struct pallas_fp *a, const struct pallas_fp *b)
{
    uint64_t sum[4], reduced[4], carry = 0;
    for (size_t i = 0; i < 4; ++i) {
        wide t = (wide)a->limb[i] + b->limb[i] + carry;
        sum[i] = (uint64_t)t; carry = (uint64_t)(t >> 64);
    }
    /* Canonical inputs have sum < 2p < 2^256, so carry is zero. */
    uint64_t borrow = subtract(reduced, sum, modulus);
    select_limbs(out->limb, sum, reduced, borrow ^ UINT64_C(1));
}
void pallas_fp_sub(struct pallas_fp *out, const struct pallas_fp *a, const struct pallas_fp *b)
{
    uint64_t difference[4], carry = 0;
    uint64_t mask = secret_mask(subtract(difference, a->limb, b->limb));
    for (size_t i = 0; i < 4; ++i) {
        wide t = (wide)difference[i] + (modulus[i] & mask) + carry;
        out->limb[i] = (uint64_t)t; carry = (uint64_t)(t >> 64);
    }
}
/* Montgomery constants for Fp (pasta_curves 0.6.0 fields/fp.rs):
 * -p^{-1} mod 2^64 and R^2 = 2^512 mod p. */
static const uint64_t mont_inv_neg = UINT64_C(0x992d30ecffffffff);
static const uint64_t mont_r2[4] = {
    UINT64_C(0x8c78ecb30000000f), UINT64_C(0xd7d30dbd8b0de0e7),
    UINT64_C(0x7797a99bc3c95d18), UINT64_C(0x096d41af7b9cb714)
};

/* Constant-time CIOS Montgomery multiplication: out = a * b * 2^{-256} mod p.
 * Because a, b < p < 2^254.01 < 2^255, the reduced sum stays < 2p < 2^255
 * (top carry word t[4] == 0 after the 4 rounds) and one conditional
 * subtraction via volatile-masked select_limbs canonicalizes the result. */
static void mont_mul(uint64_t out[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t t[5] = {0, 0, 0, 0, 0};
    for (size_t i = 0; i < 4; ++i) {
        wide c = 0;
        for (size_t j = 0; j < 4; ++j) {
            wide v = (wide)a[i] * b[j] + t[j] + c;
            t[j] = (uint64_t)v;
            c = v >> 64;
        }
        t[4] += (uint64_t)c;
        uint64_t m = t[0] * mont_inv_neg;
        wide r = (wide)m * modulus[0] + t[0];
        c = r >> 64;
        for (size_t j = 1; j < 4; ++j) {
            wide v = (wide)m * modulus[j] + t[j] + c;
            t[j - 1] = (uint64_t)v;
            c = v >> 64;
        }
        wide top = (wide)t[4] + c;
        t[3] = (uint64_t)top;
        t[4] = (uint64_t)(top >> 64);
    }
    uint64_t reduced[4];
    uint64_t borrow = subtract(reduced, t, modulus);
    select_limbs(out, t, reduced, borrow ^ UINT64_C(1));
    memory_cleanse(t, sizeof t);
    memory_cleanse(reduced, sizeof reduced);
}

void pallas_fp_mul(struct pallas_fp *out, const struct pallas_fp *a, const struct pallas_fp *b)
{
    /* Canonical product: mont_mul(mont_mul(a, b), R^2) = (a*b*R^-1)*R^2*R^-1 = a*b mod p. */
    struct { uint64_t lhs[4], rhs[4], tmp[4]; } scratch;
    for (size_t i = 0; i < 4; ++i) {
        scratch.lhs[i] = a->limb[i];
        scratch.rhs[i] = b->limb[i];
    }
    mont_mul(scratch.tmp, scratch.lhs, scratch.rhs);
    mont_mul(out->limb, scratch.tmp, mont_r2);
    memory_cleanse(&scratch, sizeof scratch);
}
struct zcl_result pallas_fp_invert(struct pallas_fp *out, const struct pallas_fp *a)
{
    /* Fermat: a^(p-2). The exponent is a public constant;
     * every input takes the same 256 squares and public-exponent multiplies. */
    static const uint64_t exp[4] = {
        UINT64_C(0x992d30ecffffffff), UINT64_C(0x224698fc094cf91b),
        UINT64_C(0), UINT64_C(0x4000000000000000)
    };
    if (!out || !a) return ZCL_ERR(-1, "Invalid Pallas inversion input");
    struct pallas_fp acc = {{1, 0, 0, 0}}, base = *a;
    for (size_t i = 256; i-- > 0;) {
        struct pallas_fp squared;
        pallas_fp_mul(&squared, &acc, &acc);
        acc = squared;
        if ((exp[i / 64] >> (i % 64)) & 1) pallas_fp_mul(&acc, &acc, &base);
    }
    if ((base.limb[0] | base.limb[1] | base.limb[2] | base.limb[3]) == 0)
        return ZCL_ERR(-1, "Pallas zero has no inverse");
    *out = acc;
    return ZCL_OK;
}
