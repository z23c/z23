/* purpose: SIMD-accelerated batched RPN quotient evaluator for Ironwood Halo2 proving
 *          (x86-64 AVX-512 IFMA 8-wide, x86-64 AVX2 4-wide, Apple Silicon / ARM64 NEON 4-wide). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_field_accel.h"
#include "crypto/simd_dispatch.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#elif defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif

__extension__ typedef unsigned __int128 iw_rpn_u128;

static const uint64_t k_rpn_fp_mod[4] = {
    UINT64_C(0x992d30ed00000001), UINT64_C(0x224698fc094cf91b),
    UINT64_C(0x0000000000000000), UINT64_C(0x4000000000000000)
};

/* ---- SIMD batched RPN evaluation constants (radix-2^52 and radix-2^29) ---- */

#if defined(__x86_64__) || defined(_M_X64)

static const uint64_t k_p52[5] = {
    UINT64_C(0xd30ed00000001), UINT64_C(0xfc094cf91b992),
    UINT64_C(0x224698), UINT64_C(0x0), UINT64_C(0x400000000000)
};
static const uint64_t k_2p52[5] = {
    UINT64_C(0xa61da00000002), UINT64_C(0xf81299f237325),
    UINT64_C(4492593), UINT64_C(0x0), UINT64_C(0x800000000000)
};
static const uint64_t k_p52_inv = UINT64_C(0xd30ecffffffff);
static const uint64_t k_m256_to_260[5] = {
    UINT64_C(0x97cecfffffc01), UINT64_C(0xd6d5688ab6e46),
    UINT64_C(0xfffff7707e2a8), UINT64_C(0xfffffffffffff), UINT64_C(0x3fffffffffff)
};
static const uint64_t k_m260_to_256[5] = {
    UINT64_C(0x86d38fffffffd), UINT64_C(0xbe41914ad347),
    UINT64_C(0xfffffff992c35), UINT64_C(0xfffffffffffff), UINT64_C(0x3fffffffffff)
};

#endif

#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__)

static const uint64_t k_p29[9] = {
    UINT64_C(0x1), UINT64_C(0x9698768), UINT64_C(0x133e46e6),
    UINT64_C(0xd31f812), UINT64_C(0x224), UINT64_C(0x0),
    UINT64_C(0x0), UINT64_C(0x0), UINT64_C(0x400000)
};
static const uint64_t k_2p29[9] = {
    UINT64_C(0x2), UINT64_C(0x12d30ed0), UINT64_C(0x67c8dcc),
    UINT64_C(0x1a63f025), UINT64_C(1096), UINT64_C(0x0),
    UINT64_C(0x0), UINT64_C(0x0), UINT64_C(0x800000)
};
static const uint64_t k_m256_to_261[9] = {
    UINT64_C(0x1ffff001), UINT64_C(0x10f30767), UINT64_C(0xecfe231),
    UINT64_C(0xdb0ce73), UINT64_C(0x1fddbb8b), UINT64_C(0x1fffffff),
    UINT64_C(0x1fffffff), UINT64_C(0x1fffffff), UINT64_C(0x3fffff)
};
static const uint64_t k_m261_to_256[9] = {
    UINT64_C(0x1ffffffd), UINT64_C(0x3c369c7), UINT64_C(0x6452b4d),
    UINT64_C(0x186a17c8), UINT64_C(0x1ffff992), UINT64_C(0x1fffffff),
    UINT64_C(0x1fffffff), UINT64_C(0x1fffffff), UINT64_C(0x3fffff)
};

/* Pack/unpack helpers between 4x64 limbs and radix-2^B limbs (unrolled by compiler). */
static inline void fp_split_radix(uint64_t *out, const struct pallas_fp *a,
                                  unsigned limbs, unsigned bits)
{
    const uint64_t mask = (UINT64_C(1) << bits) - 1u;
    for (unsigned i = 0; i < limbs; ++i) {
        unsigned bit = i * bits;
        unsigned w = bit >> 6;
        unsigned sh = bit & 63u;
        uint64_t v = (w < 4u) ? (a->limb[w] >> sh) : 0u;
        if (sh + bits > 64u && w + 1u < 4u)
            v |= a->limb[w + 1u] << (64u - sh);
        out[i] = v & mask;
    }
}

static inline void fp_join_radix(struct pallas_fp *out, const uint64_t *in,
                                 unsigned limbs, unsigned bits)
{
    uint64_t t[4] = { 0u, 0u, 0u, 0u };
    for (unsigned i = 0; i < limbs; ++i) {
        unsigned bit = i * bits;
        unsigned w = bit >> 6;
        unsigned sh = bit & 63u;
        if (w < 4u) t[w] |= in[i] << sh;
        if (sh + bits > 64u && w + 1u < 4u)
            t[w + 1u] |= in[i] >> (64u - sh);
    }
    /* Input is in [0, 2p), so at most one subtraction canonicalizes to [0, p). */
    iw_rpn_u128 d = (iw_rpn_u128)t[0] - k_rpn_fp_mod[0];
    uint64_t r0 = (uint64_t)d, br = (uint64_t)(d >> 127);
    d = (iw_rpn_u128)t[1] - k_rpn_fp_mod[1] - br;
    uint64_t r1 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (iw_rpn_u128)t[2] - br;
    uint64_t r2 = (uint64_t)d; br = (uint64_t)(d >> 127);
    d = (iw_rpn_u128)t[3] - k_rpn_fp_mod[3] - br;
    uint64_t r3 = (uint64_t)d; br = (uint64_t)(d >> 127);
    if (br) {
        out->limb[0] = t[0]; out->limb[1] = t[1]; out->limb[2] = t[2]; out->limb[3] = t[3];
    } else {
        out->limb[0] = r0; out->limb[1] = r1; out->limb[2] = r2; out->limb[3] = r3;
    }
}

static inline void fp_to_29(uint64_t out[9], const struct pallas_fp *a)
{
    fp_split_radix(out, a, 9u, 29u);
}

static inline void fp_from_29(struct pallas_fp *out, const uint64_t in[9])
{
    fp_join_radix(out, in, 9u, 29u);
}

#endif

/* ---- x86-64 AVX-512 IFMA 8-wide RPN evaluator (5x52-bit limbs, [0, 2p)) ---- */

#if defined(__x86_64__) || defined(_M_X64)

typedef struct { __m512i v[5]; } fp52x8;

static inline void fp_to_52(uint64_t out[5], const struct pallas_fp *a)
{
    fp_split_radix(out, a, 5u, 52u);
}

static inline void fp_from_52(struct pallas_fp *out, const uint64_t in[5])
{
    fp_join_radix(out, in, 5u, 52u);
}

__attribute__((target("avx512f,avx512ifma")))
static inline void fp52x8_mul(fp52x8 *out, const fp52x8 *a, const fp52x8 *b)
{
    const __m512i mask = _mm512_set1_epi64((long long)UINT64_C(0xfffffffffffff));
    const __m512i zero = _mm512_setzero_si512();
    const __m512i pinv = _mm512_set1_epi64((long long)k_p52_inv);
    const __m512i p0 = _mm512_set1_epi64((long long)k_p52[0]);
    const __m512i p1 = _mm512_set1_epi64((long long)k_p52[1]);
    const __m512i p2 = _mm512_set1_epi64((long long)k_p52[2]);
    const __m512i p4 = _mm512_set1_epi64((long long)k_p52[4]);

    __m512i t0 = zero, t1 = zero, t2 = zero, t3 = zero, t4 = zero;
    for (int i = 0; i < 5; ++i) {
        __m512i bi = b->v[i];
        __m512i t5 = zero;
        t0 = _mm512_madd52lo_epu64(t0, a->v[0], bi);
        t1 = _mm512_madd52hi_epu64(t1, a->v[0], bi);
        t1 = _mm512_madd52lo_epu64(t1, a->v[1], bi);
        t2 = _mm512_madd52hi_epu64(t2, a->v[1], bi);
        t2 = _mm512_madd52lo_epu64(t2, a->v[2], bi);
        t3 = _mm512_madd52hi_epu64(t3, a->v[2], bi);
        t3 = _mm512_madd52lo_epu64(t3, a->v[3], bi);
        t4 = _mm512_madd52hi_epu64(t4, a->v[3], bi);
        t4 = _mm512_madd52lo_epu64(t4, a->v[4], bi);
        t5 = _mm512_madd52hi_epu64(t5, a->v[4], bi);

        __m512i m = _mm512_madd52lo_epu64(zero, t0, pinv);
        t0 = _mm512_madd52lo_epu64(t0, m, p0);
        t1 = _mm512_madd52hi_epu64(t1, m, p0);
        t1 = _mm512_madd52lo_epu64(t1, m, p1);
        t2 = _mm512_madd52hi_epu64(t2, m, p1);
        t2 = _mm512_madd52lo_epu64(t2, m, p2);
        t3 = _mm512_madd52hi_epu64(t3, m, p2);
        /* p52[3] == 0 skipped */
        t4 = _mm512_madd52lo_epu64(t4, m, p4);
        t5 = _mm512_madd52hi_epu64(t5, m, p4);

        __m512i c = _mm512_srli_epi64(t0, 52);
        __m512i s = _mm512_add_epi64(t1, c); t0 = _mm512_and_si512(s, mask); c = _mm512_srli_epi64(s, 52);
        s = _mm512_add_epi64(t2, c);         t1 = _mm512_and_si512(s, mask); c = _mm512_srli_epi64(s, 52);
        s = _mm512_add_epi64(t3, c);         t2 = _mm512_and_si512(s, mask); c = _mm512_srli_epi64(s, 52);
        s = _mm512_add_epi64(t4, c);         t3 = _mm512_and_si512(s, mask); c = _mm512_srli_epi64(s, 52);
        t4 = _mm512_add_epi64(t5, c);
    }
    out->v[0] = t0; out->v[1] = t1; out->v[2] = t2; out->v[3] = t3; out->v[4] = t4;
}

__attribute__((target("avx512f,avx512ifma")))
static inline void fp52x8_add(fp52x8 *out, const fp52x8 *a, const fp52x8 *b)
{
    const __m512i mask = _mm512_set1_epi64((long long)UINT64_C(0xfffffffffffff));
    __m512i s[5], d[5];
    __m512i c = _mm512_setzero_si512();
    for (int i = 0; i < 5; ++i) {
        __m512i sum = _mm512_add_epi64(_mm512_add_epi64(a->v[i], b->v[i]), c);
        s[i] = _mm512_and_si512(sum, mask);
        c = _mm512_srli_epi64(sum, 52);
    }
    __m512i br = _mm512_setzero_si512();
    for (int i = 0; i < 5; ++i) {
        __m512i p2 = _mm512_set1_epi64((long long)k_2p52[i]);
        __m512i diff = _mm512_sub_epi64(_mm512_sub_epi64(s[i], p2), br);
        d[i] = _mm512_and_si512(diff, mask);
        br = _mm512_srli_epi64(diff, 63);
    }
    /* Keep s when final borrow != 0 (i.e. s < 2p), else reduced d = s - 2p. */
    __mmask8 keep_s = _mm512_test_epi64_mask(br, br);
    for (int i = 0; i < 5; ++i) out->v[i] = _mm512_mask_blend_epi64(keep_s, d[i], s[i]);
}

__attribute__((target("avx512f,avx512ifma")))
static inline void fp52x8_neg(fp52x8 *out, const fp52x8 *a)
{
    const __m512i mask = _mm512_set1_epi64((long long)UINT64_C(0xfffffffffffff));
    const __m512i zero = _mm512_setzero_si512();
    __m512i any = _mm512_or_si512(_mm512_or_si512(a->v[0], a->v[1]),
                                  _mm512_or_si512(_mm512_or_si512(a->v[2], a->v[3]), a->v[4]));
    __mmask8 nz = _mm512_test_epi64_mask(any, any);
    __m512i br = zero;
    for (int i = 0; i < 5; ++i) {
        __m512i p2 = _mm512_set1_epi64((long long)k_2p52[i]);
        __m512i diff = _mm512_sub_epi64(_mm512_sub_epi64(p2, a->v[i]), br);
        __m512i val = _mm512_and_si512(diff, mask);
        br = _mm512_srli_epi64(diff, 63);
        out->v[i] = _mm512_maskz_mov_epi64(nz, val);
    }
}

__attribute__((target("avx512f,avx512ifma")))
static inline void fp52x8_load_m256(fp52x8 *out, const struct pallas_fp src[8], size_t count,
                                    const fp52x8 *conv)
{
    uint64_t tmp[5][8] = {{0}};
    for (size_t lane = 0; lane < count; ++lane) {
        uint64_t l[5];
        fp_to_52(l, &src[lane]);
        for (int i = 0; i < 5; ++i) tmp[i][lane] = l[i];
    }
    fp52x8 raw;
    for (int i = 0; i < 5; ++i) raw.v[i] = _mm512_loadu_si512((const void *)tmp[i]);
    fp52x8_mul(out, &raw, conv);
}

__attribute__((target("avx512f,avx512ifma")))
static inline void fp52x8_bcast_m256(fp52x8 *out, const struct pallas_fp *a, const fp52x8 *conv)
{
    uint64_t l[5];
    fp_to_52(l, a);
    fp52x8 raw;
    for (int i = 0; i < 5; ++i) raw.v[i] = _mm512_set1_epi64((long long)l[i]);
    fp52x8_mul(out, &raw, conv);
}

__attribute__((target("avx512f,avx512ifma")))
static inline void fp52x8_load_cached(fp52x8 *cache, uint8_t *valid, uint16_t idx,
                                      const struct pallas_fp (*slots)[8], size_t count,
                                      const fp52x8 *conv, fp52x8 *dst)
{
    if (!valid[idx]) {
        fp52x8_load_m256(&cache[idx], slots[idx], count, conv);
        valid[idx] = 1;
    }
    *dst = cache[idx];
}

__attribute__((target("avx512f,avx512ifma")))
static struct zcl_result iw_rpn_eval_avx512(const struct iw_rpn_program *prog,
                                            const struct pallas_fp (*fixed_slots)[8],
                                            const struct pallas_fp (*adv_slots)[8],
                                            const struct pallas_fp (*special_slots)[8],
                                            const struct pallas_fp *y_mont,
                                            struct pallas_fp acc_mont[8],
                                            size_t count)
{
    fp52x8 conv_in, conv_out, yv, accv;
    for (int i = 0; i < 5; ++i) {
        conv_in.v[i] = _mm512_set1_epi64((long long)k_m256_to_260[i]);
        conv_out.v[i] = _mm512_set1_epi64((long long)k_m260_to_256[i]);
    }
    fp52x8_bcast_m256(&yv, y_mont, &conv_in);
    fp52x8_load_m256(&accv, acc_mont, count, &conv_in);

    fp52x8 fcache[29], acache[25], scache[47];
    uint8_t fvalid[29] = {0}, avalid[25] = {0}, svalid[47] = {0};

    fp52x8 stack[128];
    size_t depth = 0;
    for (size_t i = 0; i < prog->op_count; ++i) {
        struct iw_rpn_op op = prog->ops[i];
        switch (op.kind) {
        case IW_RPN_CONST:
            fp52x8_bcast_m256(&stack[depth++], &prog->consts_mont[op.idx], &conv_in);
            break;
        case IW_RPN_FIXED:
            fp52x8_load_cached(fcache, fvalid, op.idx, fixed_slots, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_ADVICE:
            fp52x8_load_cached(acache, avalid, op.idx, adv_slots, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_SPECIAL:
            fp52x8_load_cached(scache, svalid, op.idx, special_slots, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_NEG:
            fp52x8_neg(&stack[depth - 1], &stack[depth - 1]);
            break;
        case IW_RPN_ADD:
            fp52x8_add(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case IW_RPN_MUL:
            fp52x8_mul(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case IW_RPN_EMIT: {
            fp52x8 t;
            fp52x8_mul(&t, &accv, &yv);
            fp52x8_add(&accv, &t, &stack[--depth]);
            break;
        }
        default:
            return ZCL_ERR(-1, "Invalid parsed RPN opcode");
        }
    }
    fp52x8 res_m256;
    fp52x8_mul(&res_m256, &accv, &conv_out);
    uint64_t out_lanes[5][8];
    for (int i = 0; i < 5; ++i) _mm512_storeu_si512((void *)out_lanes[i], res_m256.v[i]);
    for (size_t lane = 0; lane < count; ++lane) {
        uint64_t l[5];
        for (int i = 0; i < 5; ++i) l[i] = out_lanes[i][lane];
        fp_from_52(&acc_mont[lane], l);
    }
    return ZCL_OK;
}

/* ---- x86-64 AVX2 4-wide RPN evaluator (9x29-bit limbs, [0, 2p)) ---- */

typedef struct { __m256i v[9]; } fp29x4;

__attribute__((target("avx2")))
static inline void fp29x4_mul(fp29x4 *out, const fp29x4 *a, const fp29x4 *b)
{
    const __m256i mask = _mm256_set1_epi64x((long long)UINT64_C(0x1fffffff));
    const __m256i zero = _mm256_setzero_si256();
    const __m256i p1 = _mm256_set1_epi64x((long long)k_p29[1]);
    const __m256i p2 = _mm256_set1_epi64x((long long)k_p29[2]);
    const __m256i p3 = _mm256_set1_epi64x((long long)k_p29[3]);
    const __m256i p4 = _mm256_set1_epi64x((long long)k_p29[4]);

    __m256i t[9];
    for (int j = 0; j < 9; ++j) t[j] = zero;

    for (int i = 0; i < 9; ++i) {
        __m256i bi = b->v[i];
        for (int j = 0; j < 9; ++j)
            t[j] = _mm256_add_epi64(t[j], _mm256_mul_epu32(a->v[j], bi));

        /* p29[0] == 1 => -p^{-1} mod 2^29 == -1 => m = (0 - t[0]) & 0x1fffffff */
        __m256i m = _mm256_and_si256(_mm256_sub_epi64(zero, t[0]), mask);
        t[0] = _mm256_add_epi64(t[0], m);
        t[1] = _mm256_add_epi64(t[1], _mm256_mul_epu32(m, p1));
        t[2] = _mm256_add_epi64(t[2], _mm256_mul_epu32(m, p2));
        t[3] = _mm256_add_epi64(t[3], _mm256_mul_epu32(m, p3));
        t[4] = _mm256_add_epi64(t[4], _mm256_mul_epu32(m, p4));
        /* p29[5..7] == 0; p29[8] == 1 << 22 */
        t[8] = _mm256_add_epi64(t[8], _mm256_slli_epi64(m, 22));

        __m256i c = _mm256_srli_epi64(t[0], 29);
        for (int j = 1; j < 9; ++j) {
            __m256i s = _mm256_add_epi64(t[j], c);
            t[j - 1] = _mm256_and_si256(s, mask);
            c = _mm256_srli_epi64(s, 29);
        }
        t[8] = c;
    }
    for (int j = 0; j < 9; ++j) out->v[j] = t[j];
}

__attribute__((target("avx2")))
static inline void fp29x4_add(fp29x4 *out, const fp29x4 *a, const fp29x4 *b)
{
    const __m256i mask = _mm256_set1_epi64x((long long)UINT64_C(0x1fffffff));
    const __m256i zero = _mm256_setzero_si256();
    __m256i s[9], d[9];
    __m256i c = zero;
    for (int i = 0; i < 9; ++i) {
        __m256i sum = _mm256_add_epi64(_mm256_add_epi64(a->v[i], b->v[i]), c);
        s[i] = _mm256_and_si256(sum, mask);
        c = _mm256_srli_epi64(sum, 29);
    }
    __m256i br = zero;
    for (int i = 0; i < 9; ++i) {
        __m256i p2 = _mm256_set1_epi64x((long long)k_2p29[i]);
        __m256i diff = _mm256_sub_epi64(_mm256_sub_epi64(s[i], p2), br);
        d[i] = _mm256_and_si256(diff, mask);
        br = _mm256_srli_epi64(diff, 63);
    }
    /* keep_s = 0xfff...fff when br == 1 (s < 2p), else 0 (use d = s - 2p). */
    __m256i keep_s = _mm256_sub_epi64(zero, br);
    for (int i = 0; i < 9; ++i)
        out->v[i] = _mm256_or_si256(_mm256_and_si256(s[i], keep_s),
                                    _mm256_andnot_si256(keep_s, d[i]));
}

__attribute__((target("avx2")))
static inline void fp29x4_neg(fp29x4 *out, const fp29x4 *a)
{
    const __m256i mask = _mm256_set1_epi64x((long long)UINT64_C(0x1fffffff));
    const __m256i zero = _mm256_setzero_si256();
    __m256i any = zero;
    for (int i = 0; i < 9; ++i) any = _mm256_or_si256(any, a->v[i]);
    __m256i is_zero = _mm256_cmpeq_epi64(any, zero);
    __m256i br = zero;
    for (int i = 0; i < 9; ++i) {
        __m256i p2 = _mm256_set1_epi64x((long long)k_2p29[i]);
        __m256i diff = _mm256_sub_epi64(_mm256_sub_epi64(p2, a->v[i]), br);
        __m256i val = _mm256_and_si256(diff, mask);
        br = _mm256_srli_epi64(diff, 63);
        out->v[i] = _mm256_andnot_si256(is_zero, val);
    }
}

__attribute__((target("avx2")))
static inline void fp29x4_load_m256(fp29x4 *out, const struct pallas_fp *src, size_t count,
                                    const fp29x4 *conv)
{
    uint64_t tmp[9][4] = {{0}};
    for (size_t lane = 0; lane < count; ++lane) {
        uint64_t l[9];
        fp_to_29(l, &src[lane]);
        for (int i = 0; i < 9; ++i) tmp[i][lane] = l[i];
    }
    fp29x4 raw;
    for (int i = 0; i < 9; ++i) raw.v[i] = _mm256_loadu_si256((const __m256i *)tmp[i]);
    fp29x4_mul(out, &raw, conv);
}

__attribute__((target("avx2")))
static inline void fp29x4_bcast_m256(fp29x4 *out, const struct pallas_fp *a, const fp29x4 *conv)
{
    uint64_t l[9];
    fp_to_29(l, a);
    fp29x4 raw;
    for (int i = 0; i < 9; ++i) raw.v[i] = _mm256_set1_epi64x((long long)l[i]);
    fp29x4_mul(out, &raw, conv);
}

__attribute__((target("avx2")))
static inline void fp29x4_load_cached(fp29x4 *cache, uint8_t *valid, uint16_t idx,
                                      const struct pallas_fp (*slots)[8], size_t offset,
                                      size_t count, const fp29x4 *conv, fp29x4 *dst)
{
    if (!valid[idx]) {
        fp29x4_load_m256(&cache[idx], &slots[idx][offset], count, conv);
        valid[idx] = 1;
    }
    *dst = cache[idx];
}

__attribute__((target("avx2")))
static struct zcl_result iw_rpn_eval_avx2_chunk(const struct iw_rpn_program *prog,
                                                const struct pallas_fp (*fixed_slots)[8],
                                                const struct pallas_fp (*adv_slots)[8],
                                                const struct pallas_fp (*special_slots)[8],
                                                const struct pallas_fp *y_mont,
                                                struct pallas_fp *acc_mont,
                                                size_t offset, size_t count)
{
    fp29x4 conv_in, conv_out, yv, accv;
    for (int i = 0; i < 9; ++i) {
        conv_in.v[i] = _mm256_set1_epi64x((long long)k_m256_to_261[i]);
        conv_out.v[i] = _mm256_set1_epi64x((long long)k_m261_to_256[i]);
    }
    fp29x4_bcast_m256(&yv, y_mont, &conv_in);
    fp29x4_load_m256(&accv, acc_mont + offset, count, &conv_in);

    fp29x4 fcache[29], acache[25], scache[47];
    uint8_t fvalid[29] = {0}, avalid[25] = {0}, svalid[47] = {0};

    fp29x4 stack[128];
    size_t depth = 0;
    for (size_t i = 0; i < prog->op_count; ++i) {
        struct iw_rpn_op op = prog->ops[i];
        switch (op.kind) {
        case IW_RPN_CONST:
            fp29x4_bcast_m256(&stack[depth++], &prog->consts_mont[op.idx], &conv_in);
            break;
        case IW_RPN_FIXED:
            fp29x4_load_cached(fcache, fvalid, op.idx, fixed_slots, offset, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_ADVICE:
            fp29x4_load_cached(acache, avalid, op.idx, adv_slots, offset, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_SPECIAL:
            fp29x4_load_cached(scache, svalid, op.idx, special_slots, offset, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_NEG:
            fp29x4_neg(&stack[depth - 1], &stack[depth - 1]);
            break;
        case IW_RPN_ADD:
            fp29x4_add(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case IW_RPN_MUL:
            fp29x4_mul(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case IW_RPN_EMIT: {
            fp29x4 t;
            fp29x4_mul(&t, &accv, &yv);
            fp29x4_add(&accv, &t, &stack[--depth]);
            break;
        }
        default:
            return ZCL_ERR(-1, "Invalid parsed RPN opcode");
        }
    }
    fp29x4 res_m256;
    fp29x4_mul(&res_m256, &accv, &conv_out);
    uint64_t out_lanes[9][4];
    for (int i = 0; i < 9; ++i) _mm256_storeu_si256((__m256i *)out_lanes[i], res_m256.v[i]);
    for (size_t lane = 0; lane < count; ++lane) {
        uint64_t l[9];
        for (int i = 0; i < 9; ++i) l[i] = out_lanes[i][lane];
        fp_from_29(&acc_mont[offset + lane], l);
    }
    return ZCL_OK;
}

__attribute__((target("avx2")))
static struct zcl_result iw_rpn_eval_avx2(const struct iw_rpn_program *prog,
                                          const struct pallas_fp (*fixed_slots)[8],
                                          const struct pallas_fp (*adv_slots)[8],
                                          const struct pallas_fp (*special_slots)[8],
                                          const struct pallas_fp *y_mont,
                                          struct pallas_fp acc_mont[8],
                                          size_t count)
{
    size_t first = count > 4u ? 4u : count;
    struct zcl_result r = iw_rpn_eval_avx2_chunk(prog, fixed_slots, adv_slots, special_slots,
                                                 y_mont, acc_mont, 0u, first);
    if (r.ok && count > 4u) {
        r = iw_rpn_eval_avx2_chunk(prog, fixed_slots, adv_slots, special_slots,
                                   y_mont, acc_mont, 4u, count - 4u);
    }
    return r;
}

#endif /* x86_64 */

/* ---- Apple Silicon / ARM64 NEON 4-wide RPN evaluator (paired uint64x2_t, 9x29-bit) ---- */

#if defined(__aarch64__)

typedef struct { uint64x2_t lo[9]; uint64x2_t hi[9]; } fp29_neon4;

static inline void fp29_neon4_mul(fp29_neon4 *out, const fp29_neon4 *a, const fp29_neon4 *b)
{
    const uint64x2_t mask = vdupq_n_u64(UINT64_C(0x1fffffff));
    const uint64x2_t zero = vdupq_n_u64(0u);
    const uint32x2_t p1 = vdup_n_u32((uint32_t)k_p29[1]);
    const uint32x2_t p2 = vdup_n_u32((uint32_t)k_p29[2]);
    const uint32x2_t p3 = vdup_n_u32((uint32_t)k_p29[3]);
    const uint32x2_t p4 = vdup_n_u32((uint32_t)k_p29[4]);

    uint64x2_t tlo[9], thi[9];
    for (int j = 0; j < 9; ++j) { tlo[j] = zero; thi[j] = zero; }

    for (int i = 0; i < 9; ++i) {
        uint32x2_t bilo = vmovn_u64(b->lo[i]);
        uint32x2_t bihi = vmovn_u64(b->hi[i]);
        for (int j = 0; j < 9; ++j) {
            tlo[j] = vmlal_u32(tlo[j], vmovn_u64(a->lo[j]), bilo);
            thi[j] = vmlal_u32(thi[j], vmovn_u64(a->hi[j]), bihi);
        }
        uint64x2_t mlo64 = vandq_u64(vsubq_u64(zero, tlo[0]), mask);
        uint64x2_t mhi64 = vandq_u64(vsubq_u64(zero, thi[0]), mask);
        uint32x2_t mlo = vmovn_u64(mlo64);
        uint32x2_t mhi = vmovn_u64(mhi64);

        tlo[0] = vaddq_u64(tlo[0], mlo64);
        thi[0] = vaddq_u64(thi[0], mhi64);
        tlo[1] = vmlal_u32(tlo[1], mlo, p1); thi[1] = vmlal_u32(thi[1], mhi, p1);
        tlo[2] = vmlal_u32(tlo[2], mlo, p2); thi[2] = vmlal_u32(thi[2], mhi, p2);
        tlo[3] = vmlal_u32(tlo[3], mlo, p3); thi[3] = vmlal_u32(thi[3], mhi, p3);
        tlo[4] = vmlal_u32(tlo[4], mlo, p4); thi[4] = vmlal_u32(thi[4], mhi, p4);
        tlo[8] = vaddq_u64(tlo[8], vshlq_n_u64(mlo64, 22));
        thi[8] = vaddq_u64(thi[8], vshlq_n_u64(mhi64, 22));

        uint64x2_t clo = vshrq_n_u64(tlo[0], 29);
        uint64x2_t chi = vshrq_n_u64(thi[0], 29);
        for (int j = 1; j < 9; ++j) {
            uint64x2_t slo = vaddq_u64(tlo[j], clo);
            uint64x2_t shi = vaddq_u64(thi[j], chi);
            tlo[j - 1] = vandq_u64(slo, mask);
            thi[j - 1] = vandq_u64(shi, mask);
            clo = vshrq_n_u64(slo, 29);
            chi = vshrq_n_u64(shi, 29);
        }
        tlo[8] = clo;
        thi[8] = chi;
    }
    for (int j = 0; j < 9; ++j) { out->lo[j] = tlo[j]; out->hi[j] = thi[j]; }
}

static inline void fp29_neon2_add(uint64x2_t out[9], const uint64x2_t a[9], const uint64x2_t b[9])
{
    const uint64x2_t mask = vdupq_n_u64(UINT64_C(0x1fffffff));
    const uint64x2_t zero = vdupq_n_u64(0u);
    uint64x2_t s[9], d[9], c = zero, br = zero;
    for (int i = 0; i < 9; ++i) {
        uint64x2_t sum = vaddq_u64(vaddq_u64(a[i], b[i]), c);
        s[i] = vandq_u64(sum, mask);
        c = vshrq_n_u64(sum, 29);
    }
    for (int i = 0; i < 9; ++i) {
        uint64x2_t p2 = vdupq_n_u64(k_2p29[i]);
        uint64x2_t diff = vsubq_u64(vsubq_u64(s[i], p2), br);
        d[i] = vandq_u64(diff, mask);
        br = vshrq_n_u64(diff, 63);
    }
    uint64x2_t keep_s = vsubq_u64(zero, br);
    for (int i = 0; i < 9; ++i) out[i] = vbslq_u64(keep_s, s[i], d[i]);
}

static inline void fp29_neon2_neg(uint64x2_t out[9], const uint64x2_t a[9])
{
    const uint64x2_t mask = vdupq_n_u64(UINT64_C(0x1fffffff));
    const uint64x2_t zero = vdupq_n_u64(0u);
    uint64x2_t any = zero;
    for (int i = 0; i < 9; ++i) any = vorrq_u64(any, a[i]);
    uint64x2_t is_zero = vceqq_u64(any, zero);
    uint64x2_t br = zero;
    for (int i = 0; i < 9; ++i) {
        uint64x2_t p2 = vdupq_n_u64(k_2p29[i]);
        uint64x2_t diff = vsubq_u64(vsubq_u64(p2, a[i]), br);
        uint64x2_t val = vandq_u64(diff, mask);
        br = vshrq_n_u64(diff, 63);
        out[i] = vbicq_u64(val, is_zero);
    }
}

static inline void fp29_neon4_add(fp29_neon4 *out, const fp29_neon4 *a, const fp29_neon4 *b)
{
    fp29_neon2_add(out->lo, a->lo, b->lo);
    fp29_neon2_add(out->hi, a->hi, b->hi);
}

static inline void fp29_neon4_neg(fp29_neon4 *out, const fp29_neon4 *a)
{
    fp29_neon2_neg(out->lo, a->lo);
    fp29_neon2_neg(out->hi, a->hi);
}

static inline void fp29_neon4_load_m256(fp29_neon4 *out, const struct pallas_fp *src, size_t count,
                                        const fp29_neon4 *conv)
{
    uint64_t tmp[9][4] = {{0}};
    for (size_t lane = 0; lane < count; ++lane) {
        uint64_t l[9];
        fp_to_29(l, &src[lane]);
        for (int i = 0; i < 9; ++i) tmp[i][lane] = l[i];
    }
    fp29_neon4 raw;
    for (int i = 0; i < 9; ++i) {
        raw.lo[i] = vld1q_u64(&tmp[i][0]);
        raw.hi[i] = vld1q_u64(&tmp[i][2]);
    }
    fp29_neon4_mul(out, &raw, conv);
}

static inline void fp29_neon4_bcast_m256(fp29_neon4 *out, const struct pallas_fp *a,
                                         const fp29_neon4 *conv)
{
    uint64_t l[9];
    fp_to_29(l, a);
    fp29_neon4 raw;
    for (int i = 0; i < 9; ++i) {
        raw.lo[i] = vdupq_n_u64(l[i]);
        raw.hi[i] = raw.lo[i];
    }
    fp29_neon4_mul(out, &raw, conv);
}

static inline void fp29_neon4_load_cached(fp29_neon4 *cache, uint8_t *valid, uint16_t idx,
                                          const struct pallas_fp (*slots)[8], size_t offset,
                                          size_t count, const fp29_neon4 *conv, fp29_neon4 *dst)
{
    if (!valid[idx]) {
        fp29_neon4_load_m256(&cache[idx], &slots[idx][offset], count, conv);
        valid[idx] = 1;
    }
    *dst = cache[idx];
}

static struct zcl_result iw_rpn_eval_neon_chunk(const struct iw_rpn_program *prog,
                                                const struct pallas_fp (*fixed_slots)[8],
                                                const struct pallas_fp (*adv_slots)[8],
                                                const struct pallas_fp (*special_slots)[8],
                                                const struct pallas_fp *y_mont,
                                                struct pallas_fp *acc_mont,
                                                size_t offset, size_t count)
{
    fp29_neon4 conv_in, conv_out, yv, accv;
    for (int i = 0; i < 9; ++i) {
        conv_in.lo[i] = conv_in.hi[i] = vdupq_n_u64(k_m256_to_261[i]);
        conv_out.lo[i] = conv_out.hi[i] = vdupq_n_u64(k_m261_to_256[i]);
    }
    fp29_neon4_bcast_m256(&yv, y_mont, &conv_in);
    fp29_neon4_load_m256(&accv, acc_mont + offset, count, &conv_in);

    fp29_neon4 fcache[29], acache[25], scache[47];
    uint8_t fvalid[29] = {0}, avalid[25] = {0}, svalid[47] = {0};

    fp29_neon4 stack[128];
    size_t depth = 0;
    for (size_t i = 0; i < prog->op_count; ++i) {
        struct iw_rpn_op op = prog->ops[i];
        switch (op.kind) {
        case IW_RPN_CONST:
            fp29_neon4_bcast_m256(&stack[depth++], &prog->consts_mont[op.idx], &conv_in);
            break;
        case IW_RPN_FIXED:
            fp29_neon4_load_cached(fcache, fvalid, op.idx, fixed_slots, offset, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_ADVICE:
            fp29_neon4_load_cached(acache, avalid, op.idx, adv_slots, offset, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_SPECIAL:
            fp29_neon4_load_cached(scache, svalid, op.idx, special_slots, offset, count, &conv_in, &stack[depth++]);
            break;
        case IW_RPN_NEG:
            fp29_neon4_neg(&stack[depth - 1], &stack[depth - 1]);
            break;
        case IW_RPN_ADD:
            fp29_neon4_add(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case IW_RPN_MUL:
            fp29_neon4_mul(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
            --depth;
            break;
        case IW_RPN_EMIT: {
            fp29_neon4 t;
            fp29_neon4_mul(&t, &accv, &yv);
            fp29_neon4_add(&accv, &t, &stack[--depth]);
            break;
        }
        default:
            return ZCL_ERR(-1, "Invalid parsed RPN opcode");
        }
    }
    fp29_neon4 res_m256;
    fp29_neon4_mul(&res_m256, &accv, &conv_out);
    uint64_t out_lanes[9][4];
    for (int i = 0; i < 9; ++i) {
        vst1q_u64(&out_lanes[i][0], res_m256.lo[i]);
        vst1q_u64(&out_lanes[i][2], res_m256.hi[i]);
    }
    for (size_t lane = 0; lane < count; ++lane) {
        uint64_t l[9];
        for (int i = 0; i < 9; ++i) l[i] = out_lanes[i][lane];
        fp_from_29(&acc_mont[offset + lane], l);
    }
    return ZCL_OK;
}

static struct zcl_result iw_rpn_eval_neon(const struct iw_rpn_program *prog,
                                          const struct pallas_fp (*fixed_slots)[8],
                                          const struct pallas_fp (*adv_slots)[8],
                                          const struct pallas_fp (*special_slots)[8],
                                          const struct pallas_fp *y_mont,
                                          struct pallas_fp acc_mont[8],
                                          size_t count)
{
    size_t first = count > 4u ? 4u : count;
    struct zcl_result r = iw_rpn_eval_neon_chunk(prog, fixed_slots, adv_slots, special_slots,
                                                 y_mont, acc_mont, 0u, first);
    if (r.ok && count > 4u) {
        r = iw_rpn_eval_neon_chunk(prog, fixed_slots, adv_slots, special_slots,
                                   y_mont, acc_mont, 4u, count - 4u);
    }
    return r;
}

#endif /* __aarch64__ */

/* Validate RPN program stack depth, slot indices, and slot pointers once before evaluation. */
static bool iw_rpn_push_valid(struct iw_rpn_op op, const struct iw_rpn_program *prog,
                              const struct pallas_fp (*fixed_slots)[8],
                              const struct pallas_fp (*adv_slots)[8],
                              const struct pallas_fp (*special_slots)[8],
                              size_t *depth)
{
    if (*depth >= 128u) return false;
    bool ok = false;
    if (op.kind == IW_RPN_CONST)        ok = op.idx < prog->const_count;
    else if (op.kind == IW_RPN_FIXED)   ok = fixed_slots && op.idx < 29u;
    else if (op.kind == IW_RPN_ADVICE)  ok = adv_slots && op.idx < 25u;
    else if (op.kind == IW_RPN_SPECIAL) ok = special_slots && op.idx < 47u;
    if (ok) ++(*depth);
    return ok;
}

static bool iw_rpn_op_valid(struct iw_rpn_op op, const struct iw_rpn_program *prog,
                            const struct pallas_fp (*fixed_slots)[8],
                            const struct pallas_fp (*adv_slots)[8],
                            const struct pallas_fp (*special_slots)[8],
                            size_t *depth)
{
    if (op.kind == IW_RPN_CONST || op.kind == IW_RPN_FIXED ||
        op.kind == IW_RPN_ADVICE || op.kind == IW_RPN_SPECIAL)
        return iw_rpn_push_valid(op, prog, fixed_slots, adv_slots, special_slots, depth);
    if (op.kind == IW_RPN_NEG) return *depth >= 1u;
    if (op.kind == IW_RPN_ADD || op.kind == IW_RPN_MUL) {
        if (*depth < 2u) return false;
        --(*depth);
        return true;
    }
    if (op.kind == IW_RPN_EMIT) {
        if (*depth < 1u) return false;
        --(*depth);
        return true;
    }
    return false;
}

static struct zcl_result iw_rpn_validate(const struct iw_rpn_program *prog,
                                         const struct pallas_fp (*fixed_slots)[8],
                                         const struct pallas_fp (*adv_slots)[8],
                                         const struct pallas_fp (*special_slots)[8])
{
    size_t depth = 0u;
    for (size_t i = 0; i < prog->op_count; ++i) {
        if (!iw_rpn_op_valid(prog->ops[i], prog, fixed_slots, adv_slots, special_slots, &depth))
            return ZCL_ERR(-1, "Invalid RPN op or stack/slot bounds");
    }
    return depth == 0u ? ZCL_OK : ZCL_ERR(-1, "Non-empty RPN stack");
}

/* ---- Scalar Mont256 RPN evaluator (portable fallback & KAT oracle) ---- */

static struct zcl_result iw_rpn_eval_scalar(const struct iw_rpn_program *prog,
                                            const struct pallas_fp (*fixed_slots)[8],
                                            const struct pallas_fp (*adv_slots)[8],
                                            const struct pallas_fp (*special_slots)[8],
                                            const struct pallas_fp *y_mont,
                                            struct pallas_fp acc_mont[8],
                                            size_t count)
{
    struct pallas_fp stack[128];
    for (size_t lane = 0; lane < count; ++lane) {
        struct pallas_fp acc = acc_mont[lane];
        size_t depth = 0;
        for (size_t i = 0; i < prog->op_count; ++i) {
            struct iw_rpn_op op = prog->ops[i];
            switch (op.kind) {
            case IW_RPN_CONST: stack[depth++] = prog->consts_mont[op.idx]; break;
            case IW_RPN_FIXED: stack[depth++] = fixed_slots[op.idx][lane]; break;
            case IW_RPN_ADVICE: stack[depth++] = adv_slots[op.idx][lane]; break;
            case IW_RPN_SPECIAL: stack[depth++] = special_slots[op.idx][lane]; break;
            case IW_RPN_NEG: iw_fp_m_neg(&stack[depth - 1], &stack[depth - 1]); break;
            case IW_RPN_ADD:
                iw_fp_m_add(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
                --depth;
                break;
            case IW_RPN_MUL:
                iw_fp_m_mul(&stack[depth - 2], &stack[depth - 2], &stack[depth - 1]);
                --depth;
                break;
            case IW_RPN_EMIT: {
                struct pallas_fp t;
                iw_fp_m_mul(&t, &acc, y_mont);
                iw_fp_m_add(&acc, &t, &stack[--depth]);
                break;
            }
            default:
                return ZCL_ERR(-1, "Invalid parsed RPN opcode");
            }
        }
        acc_mont[lane] = acc;
    }
    return ZCL_OK;
}

/* ---- Runtime SIMD dispatch & startup KAT self-tests ---- */

typedef struct zcl_result (*iw_rpn_fn)(const struct iw_rpn_program *prog,
                                       const struct pallas_fp (*fixed_slots)[8],
                                       const struct pallas_fp (*adv_slots)[8],
                                       const struct pallas_fp (*special_slots)[8],
                                       const struct pallas_fp *y_mont,
                                       struct pallas_fp acc_mont[8],
                                       size_t count);

static _Atomic(iw_rpn_fn) g_rpn_eval = iw_rpn_eval_scalar;
static const char *g_rpn_tier = "";
static pthread_once_t g_rpn_once = PTHREAD_ONCE_INIT;

static bool kat_rpn(iw_rpn_fn fn)
{
    struct iw_rpn_op ops[] = {
        { IW_RPN_FIXED, 0 }, { IW_RPN_ADVICE, 0 }, { IW_RPN_NEG, 0 }, { IW_RPN_ADD, 0 },
        { IW_RPN_CONST, 0 }, { IW_RPN_SPECIAL, 0 }, { IW_RPN_ADD, 0 },
        { IW_RPN_MUL, 0 }, { IW_RPN_EMIT, 0 },
        { IW_RPN_ADVICE, 0 }, { IW_RPN_ADVICE, 0 }, { IW_RPN_MUL, 0 },
        { IW_RPN_FIXED, 0 }, { IW_RPN_ADD, 0 }, { IW_RPN_EMIT, 0 }
    };
    struct pallas_fp c_raw = {{ UINT64_C(0x123456789abcdef1), UINT64_C(0x224698fc00001234), 0, UINT64_C(0x1234567800000000) }};
    struct pallas_fp c_m;
    iw_fp_to_mont(&c_m, &c_raw);
    struct iw_rpn_program prog = {
        .ops = ops, .op_count = sizeof ops / sizeof ops[0],
        .consts = &c_raw, .consts_mont = &c_m, .const_count = 1u
    };

    struct pallas_fp fixed[1][8], adv[1][8], spec[1][8], acc_ref[8], acc_got[8];
    struct pallas_fp y_m;
    struct pallas_fp y_raw = {{ UINT64_C(0x9876543210abcdef), UINT64_C(0x1020304050607080), 0, UINT64_C(0x2000000000000001) }};
    iw_fp_to_mont(&y_m, &y_raw);

    for (size_t i = 0; i < 8; ++i) {
        struct pallas_fp f = {{ i == 0 ? 0u : (uint64_t)(i * 0x1111111111111111ULL), (uint64_t)(i * 7u), 0, (uint64_t)(i & 3u) << 60 }};
        struct pallas_fp a = {{ (uint64_t)(i * 0x3333333333333333ULL + 5u), (uint64_t)(i * 13u), 0, UINT64_C(0x1000000000000000) }};
        struct pallas_fp s = {{ k_rpn_fp_mod[0] - 1u - i, k_rpn_fp_mod[1], 0, k_rpn_fp_mod[3] }};
        struct pallas_fp ac = {{ i == 1 ? 0u : (uint64_t)(i + 99u), 0, 0, 0 }};
        iw_fp_to_mont(&fixed[0][i], &f);
        iw_fp_to_mont(&adv[0][i], &a);
        iw_fp_to_mont(&spec[0][i], &s);
        iw_fp_to_mont(&acc_ref[i], &ac);
        acc_got[i] = acc_ref[i];
    }
    if (!iw_rpn_validate(&prog, fixed, adv, spec).ok) return false; /* raw-return-ok: startup-kat */
    if (!iw_rpn_eval_scalar(&prog, fixed, adv, spec, &y_m, acc_ref, 8u).ok) return false; /* raw-return-ok: startup-kat */
    if (!fn(&prog, fixed, adv, spec, &y_m, acc_got, 8u).ok) return false; /* raw-return-ok: startup-kat */
    return memcmp(acc_ref, acc_got, sizeof acc_ref) == 0;
}

static void iw_rpn_init_once(void)
{
    iw_rpn_fn rpn_fn = iw_rpn_eval_scalar;
    const char *tier = "";
#if defined(__x86_64__) || defined(_M_X64)
    struct simd_cpu_words w;
    simd_cpu_words_probe(&w);
    if (simd_avx512_ifma_usable(&w) && kat_rpn(iw_rpn_eval_avx512)) {
        rpn_fn = iw_rpn_eval_avx512;
        tier = "AVX-512 IFMA";
    } else if (simd_avx2_usable(&w) && kat_rpn(iw_rpn_eval_avx2)) {
        rpn_fn = iw_rpn_eval_avx2;
        tier = "AVX2";
    }
#elif defined(__aarch64__)
    if (kat_rpn(iw_rpn_eval_neon)) {
        rpn_fn = iw_rpn_eval_neon;
        tier = "NEON";
    }
#endif
    atomic_store_explicit(&g_rpn_eval, rpn_fn, memory_order_relaxed);
    g_rpn_tier = tier;
}

void iw_rpn_init(void)
{
    pthread_once(&g_rpn_once, iw_rpn_init_once);
}

const char *iw_rpn_tier_name(void)
{
    iw_rpn_init();
    return g_rpn_tier;
}

struct zcl_result iw_rpn_self_test(void)
{
    iw_rpn_init();
    iw_rpn_fn rpn_fn = atomic_load_explicit(&g_rpn_eval, memory_order_relaxed);
    if (!kat_rpn(rpn_fn))
        return ZCL_ERR(-1, "Active SIMD RPN evaluator failed KAT");
#if defined(__x86_64__) || defined(_M_X64)
    if (simd_host_has_avx2() && rpn_fn != iw_rpn_eval_avx2 && !kat_rpn(iw_rpn_eval_avx2))
        return ZCL_ERR(-1, "AVX2 RPN evaluator failed KAT");
#endif
    return ZCL_OK;
}

struct zcl_result iw_rpn_eval_fold_batch(const struct iw_rpn_program *prog,
                                         const struct pallas_fp (*fixed_slots)[8],
                                         const struct pallas_fp (*adv_slots)[8],
                                         const struct pallas_fp (*special_slots)[8],
                                         const struct pallas_fp *y_mont,
                                         struct pallas_fp acc_mont[8],
                                         size_t count)
{
    if (!prog || !y_mont || !acc_mont || count == 0u || count > 8u)
        return ZCL_ERR(-1, "Invalid RPN batch argument");
    struct zcl_result vr = iw_rpn_validate(prog, fixed_slots, adv_slots, special_slots);
    if (!vr.ok) return vr;
    iw_rpn_fn fn = atomic_load_explicit(&g_rpn_eval, memory_order_relaxed);
    return fn(prog, fixed_slots, adv_slots, special_slots, y_mont, acc_mont, count);
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
