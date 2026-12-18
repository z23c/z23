// SPDX-License-Identifier: Apache-2.0
#ifndef ZSIMD_INTERNAL_H
#define ZSIMD_INTERNAL_H
#include "zsimd/zsimd.h"
#include <math.h>

typedef struct { const void *ptr; size_t bytes; } zs_span;
#define ZS_FLOATS(p,n) { (p), (n) * sizeof(float) }
#define ZS_XYZ(v,n) ZS_FLOATS((v).x,n), ZS_FLOATS((v).y,n), ZS_FLOATS((v).z,n)
#define ZS_VALID(m,n,s,w) zs_valid(m,n,s,sizeof(s)/sizeof((s)[0]),w)
bool zs_valid(zsimd_mode mode, size_t n, const zs_span spans[], size_t total, size_t writes);
bool zs_finite(const float row[4]);
bool zs_matrix(const zsimd_matrix *m);

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define ZS_X86
#include <immintrin.h>
#define ZS_TARGET __attribute__((target("avx2,fma")))
#define ZS_WIDTH 8
typedef __m256 zs_vec;
#define zs_load _mm256_loadu_ps
#define zs_store _mm256_storeu_ps
#define zs_set _mm256_set1_ps
#define zs_add _mm256_add_ps
#define zs_mul _mm256_mul_ps
#define zs_madd _mm256_fmadd_ps
#elif defined(__aarch64__) && defined(__ARM_NEON)
#define ZS_ARM
#include <arm_neon.h>
#define ZS_TARGET
#define ZS_WIDTH 4
typedef float32x4_t zs_vec;
#define zs_load vld1q_f32
#define zs_store vst1q_f32
#define zs_set vdupq_n_f32
#define zs_add vaddq_f32
#define zs_mul vmulq_f32
#define zs_madd(a,b,c) vfmaq_f32(c,a,b)
#endif

// Keep the scalar and vector plane tests in the same rounding order.
#if defined(__clang__)
#pragma clang fp contract(off)
#elif defined(__GNUC__)
#pragma GCC optimize ("fp-contract=off")
#endif
#endif
