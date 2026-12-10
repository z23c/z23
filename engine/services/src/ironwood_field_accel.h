/* purpose: Hardware-accelerated Montgomery Pasta Fp/Fq arithmetic and SIMD RPN evaluator
 *          for Ironwood Halo2 proving (x86-64 BMI2+ADX / AVX2 / AVX-512 IFMA, Apple ARM64 + NEON). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_ENGINE_SERVICES_IRONWOOD_FIELD_ACCEL_H
#define ZCL_ENGINE_SERVICES_IRONWOOD_FIELD_ACCEL_H

#include "ironwood_pallas_field.h"
#include "ironwood_fq.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Parsed PostNu6_3 RPN bytecode op shared between prover and SIMD batch evaluators. */
enum iw_rpn_kind {
    IW_RPN_CONST = 0u,
    IW_RPN_FIXED = 1u,
    IW_RPN_ADVICE = 2u,
    IW_RPN_SPECIAL = 3u,
    IW_RPN_NEG = 4u,
    IW_RPN_ADD = 5u,
    IW_RPN_MUL = 6u,
    IW_RPN_EMIT = 7u
};

struct iw_rpn_op {
    uint8_t kind;
    uint16_t idx;
};

struct iw_rpn_program {
    struct iw_rpn_op *ops;
    size_t op_count;
    struct pallas_fp *consts;       /* canonical */
    struct pallas_fp *consts_mont;  /* Montgomery form (x * 2^256 mod p) */
    size_t const_count;
};

/* Human-readable name of the active prover acceleration tier (honest runtime state). */
const char *iw_accel_tier_name(void);

/* Ensure CPU feature detection and startup KAT self-tests have completed. */
void iw_accel_init(void);

/* ---- Pasta Fp (Pallas base / Vesta scalar) internal Montgomery arithmetic ---- */

static inline void iw_fp_m_add(struct pallas_fp *out,
                               const struct pallas_fp *a,
                               const struct pallas_fp *b)
{
    __extension__ typedef unsigned __int128 u128;
    static const uint64_t p[4] = {
        UINT64_C(0x992d30ed00000001), UINT64_C(0x224698fc094cf91b),
        UINT64_C(0), UINT64_C(0x4000000000000000)
    };
    u128 c = (u128)a->limb[0] + b->limb[0];
    uint64_t s0 = (uint64_t)c;
    c = (c >> 64) + a->limb[1] + b->limb[1];
    uint64_t s1 = (uint64_t)c;
    c = (c >> 64) + a->limb[2] + b->limb[2];
    uint64_t s2 = (uint64_t)c;
    uint64_t s3 = (uint64_t)(c >> 64) + a->limb[3] + b->limb[3];

    u128 d = (u128)s0 - p[0];
    uint64_t r0 = (uint64_t)d, br = (uint64_t)(d >> 127);
    d = (u128)s1 - p[1] - br;
    uint64_t r1 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)s2 - br;
    uint64_t r2 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)s3 - p[3] - br;
    uint64_t r3 = (uint64_t)d; br = (uint64_t)(d >> 127);

    if (br) {
        out->limb[0] = s0; out->limb[1] = s1; out->limb[2] = s2; out->limb[3] = s3;
    } else {
        out->limb[0] = r0; out->limb[1] = r1; out->limb[2] = r2; out->limb[3] = r3;
    }
}

static inline void iw_fp_m_sub(struct pallas_fp *out,
                               const struct pallas_fp *a,
                               const struct pallas_fp *b)
{
    __extension__ typedef unsigned __int128 u128;
    static const uint64_t p[4] = {
        UINT64_C(0x992d30ed00000001), UINT64_C(0x224698fc094cf91b),
        UINT64_C(0), UINT64_C(0x4000000000000000)
    };
    u128 d = (u128)a->limb[0] - b->limb[0];
    uint64_t r0 = (uint64_t)d, br = (uint64_t)(d >> 127);
    d = (u128)a->limb[1] - b->limb[1] - br;
    uint64_t r1 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)a->limb[2] - b->limb[2] - br;
    uint64_t r2 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)a->limb[3] - b->limb[3] - br;
    uint64_t r3 = (uint64_t)d; br = (uint64_t)(d >> 127);

    if (br) {
        u128 c = (u128)r0 + p[0];
        out->limb[0] = (uint64_t)c;
        c = (c >> 64) + r1 + p[1];
        out->limb[1] = (uint64_t)c;
        c = (c >> 64) + r2;
        out->limb[2] = (uint64_t)c;
        out->limb[3] = (uint64_t)(c >> 64) + r3 + p[3];
    } else {
        out->limb[0] = r0; out->limb[1] = r1; out->limb[2] = r2; out->limb[3] = r3;
    }
}

static inline void iw_fp_m_neg(struct pallas_fp *out, const struct pallas_fp *a)
{
    static const struct pallas_fp zero = {{0, 0, 0, 0}};
    if ((a->limb[0] | a->limb[1] | a->limb[2] | a->limb[3]) == 0u) {
        *out = zero;
        return;
    }
    static const struct pallas_fp p = {{
        UINT64_C(0x992d30ed00000001), UINT64_C(0x224698fc094cf91b),
        UINT64_C(0), UINT64_C(0x4000000000000000)
    }};
    iw_fp_m_sub(out, &p, a);
}

void iw_fp_m_mul(struct pallas_fp *out, const struct pallas_fp *a, const struct pallas_fp *b);
void iw_fp_to_mont(struct pallas_fp *out, const struct pallas_fp *a);
void iw_fp_from_mont(struct pallas_fp *out, const struct pallas_fp *a);
void iw_fp_arr_to_mont(struct pallas_fp *dst, const struct pallas_fp *src, size_t n);
void iw_fp_arr_from_mont(struct pallas_fp *dst, const struct pallas_fp *src, size_t n);

/* ---- Pasta Fq (Vesta base / Pallas scalar) internal Montgomery arithmetic ---- */

static inline void iw_fq_m_add(struct pallas_fq *out,
                               const struct pallas_fq *a,
                               const struct pallas_fq *b)
{
    __extension__ typedef unsigned __int128 u128;
    static const uint64_t q[4] = {
        UINT64_C(0x8c46eb2100000001), UINT64_C(0x224698fc0994a8dd),
        UINT64_C(0), UINT64_C(0x4000000000000000)
    };
    u128 c = (u128)a->limb[0] + b->limb[0];
    uint64_t s0 = (uint64_t)c;
    c = (c >> 64) + a->limb[1] + b->limb[1];
    uint64_t s1 = (uint64_t)c;
    c = (c >> 64) + a->limb[2] + b->limb[2];
    uint64_t s2 = (uint64_t)c;
    uint64_t s3 = (uint64_t)(c >> 64) + a->limb[3] + b->limb[3];

    u128 d = (u128)s0 - q[0];
    uint64_t r0 = (uint64_t)d, br = (uint64_t)(d >> 127);
    d = (u128)s1 - q[1] - br;
    uint64_t r1 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)s2 - br;
    uint64_t r2 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)s3 - q[3] - br;
    uint64_t r3 = (uint64_t)d; br = (uint64_t)(d >> 127);

    if (br) {
        out->limb[0] = s0; out->limb[1] = s1; out->limb[2] = s2; out->limb[3] = s3;
    } else {
        out->limb[0] = r0; out->limb[1] = r1; out->limb[2] = r2; out->limb[3] = r3;
    }
}

static inline void iw_fq_m_sub(struct pallas_fq *out,
                               const struct pallas_fq *a,
                               const struct pallas_fq *b)
{
    __extension__ typedef unsigned __int128 u128;
    static const uint64_t q[4] = {
        UINT64_C(0x8c46eb2100000001), UINT64_C(0x224698fc0994a8dd),
        UINT64_C(0), UINT64_C(0x4000000000000000)
    };
    u128 d = (u128)a->limb[0] - b->limb[0];
    uint64_t r0 = (uint64_t)d, br = (uint64_t)(d >> 127);
    d = (u128)a->limb[1] - b->limb[1] - br;
    uint64_t r1 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)a->limb[2] - b->limb[2] - br;
    uint64_t r2 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (u128)a->limb[3] - b->limb[3] - br;
    uint64_t r3 = (uint64_t)d; br = (uint64_t)(d >> 127);

    if (br) {
        u128 c = (u128)r0 + q[0];
        out->limb[0] = (uint64_t)c;
        c = (c >> 64) + r1 + q[1];
        out->limb[1] = (uint64_t)c;
        c = (c >> 64) + r2;
        out->limb[2] = (uint64_t)c;
        out->limb[3] = (uint64_t)(c >> 64) + r3 + q[3];
    } else {
        out->limb[0] = r0; out->limb[1] = r1; out->limb[2] = r2; out->limb[3] = r3;
    }
}

static inline void iw_fq_m_neg(struct pallas_fq *out, const struct pallas_fq *a)
{
    static const struct pallas_fq zero = {{0, 0, 0, 0}};
    if ((a->limb[0] | a->limb[1] | a->limb[2] | a->limb[3]) == 0u) {
        *out = zero;
        return;
    }
    static const struct pallas_fq q = {{
        UINT64_C(0x8c46eb2100000001), UINT64_C(0x224698fc0994a8dd),
        UINT64_C(0), UINT64_C(0x4000000000000000)
    }};
    iw_fq_m_sub(out, &q, a);
}

static inline bool iw_fq_is_zero_fast(const struct pallas_fq *a)
{
    return (a->limb[0] | a->limb[1] | a->limb[2] | a->limb[3]) == 0u;
}

void iw_fq_m_mul(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b);
void iw_fq_to_mont(struct pallas_fq *out, const struct pallas_fq *a);
void iw_fq_from_mont(struct pallas_fq *out, const struct pallas_fq *a);
struct zcl_result iw_fq_m_invert(struct pallas_fq *out, const struct pallas_fq *a);

/* ---- SIMD batched RPN evaluator (all inputs/outputs in Mont256 form) ----
 * Evaluates `prog` on `count` rows (1..8) simultaneously using AVX-512 IFMA (8-wide),
 * AVX2 (4-wide), ARM64 NEON (4-wide), or portable Mont256 scalar.
 * Row inputs are transposed [slot][lane] arrays of `count` elements in Mont256 form. */
struct zcl_result iw_rpn_eval_fold_batch(const struct iw_rpn_program *prog,
                                         const struct pallas_fp (*fixed_slots)[8],
                                         const struct pallas_fp (*adv_slots)[8],
                                         const struct pallas_fp (*special_slots)[8],
                                         const struct pallas_fp *y_mont,
                                         struct pallas_fp acc_mont[8],
                                         size_t count);

/* Differential self-test exercising all compiled scalar & SIMD tiers against portable reference. */
struct zcl_result iw_accel_self_test(void);

/* Internal coordination between scalar field accel and SIMD RPN evaluator TUs. */
void iw_rpn_init(void);
const char *iw_rpn_tier_name(void);
struct zcl_result iw_rpn_self_test(void);

#endif
