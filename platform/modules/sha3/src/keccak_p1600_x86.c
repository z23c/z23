/* purpose: Run four-way and eight-way Keccak-p with x86 vector instructions. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT */
#include "keccak_p1600_internal.h"

#if ZCL_KECCAK_X86
#include "base/cleanse.h"
#include <cpuid.h>
#include <immintrin.h>

#include "keccak_p1600_round.h"

unsigned keccak_p1600_probe_x86(void)
{
    unsigned eax, ebx, ecx, edx;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx) ||
        (ecx & (bit_AVX | bit_OSXSAVE)) != (bit_AVX | bit_OSXSAVE))
        return 0;
    unsigned xcr0, high;
    __asm__ volatile("xgetbv" : "=a"(xcr0), "=d"(high) : "c"(0));
    if ((xcr0 & 0x06u) != 0x06u || !__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx))
        return 0;
    unsigned features = (ebx & bit_AVX2) ? KECCAK_AVX2 : 0;
    if ((xcr0 & 0xe6u) == 0xe6u && (ebx & bit_AVX512F)) {
        features |= KECCAK_AVX512F;
        if (ebx & bit_AVX512VL) features |= KECCAK_AVX512VL;
    }
    return features;
}

#define VEC __m256i
#define XOR(a, b) _mm256_xor_si256(a, b)
#define BROADCAST(v) _mm256_set1_epi64x((long long)(v))
#define LOAD(v, p) ((v) = _mm256_loadu_si256((const __m256i_u *)(p)))
#define STORE(p, v) _mm256_storeu_si256((__m256i_u *)(p), v)
#define ROT(v, n) ((n) == 0 ? (v) : _mm256_or_si256( \
    _mm256_slli_epi64(v, n), _mm256_srli_epi64(v, 64 - (n))))
#define XOR3(a, b, c) XOR(XOR(a, b), c)
#define THETA(a, b) XOR(a, ROT(b, 1))
#define RHO(a, b, n) ROT(XOR(a, b), n)
#define CHI(a, b, c) XOR(a, _mm256_andnot_si256(b, c))

__attribute__((target("avx2")))
void keccak_p1600_avx2_x4(uint64_t *const *states, unsigned first_round)
{
    KECCAK_BATCH_BODY(4);
}

#undef ROT
#undef XOR3
#undef CHI
#define ROT(v, n) _mm256_rol_epi64(v, n)
#define XOR3(a, b, c) _mm256_ternarylogic_epi64(a, b, c, 0x96)
#define CHI(a, b, c) _mm256_ternarylogic_epi64(a, b, c, 0xd2)

__attribute__((target("avx512f,avx512vl")))
void keccak_p1600_avx512vl_x4(uint64_t *const *states, unsigned first_round)
{
    KECCAK_BATCH_BODY(4);
}

#undef VEC
#undef XOR
#undef BROADCAST
#undef LOAD
#undef STORE
#undef ROT
#undef XOR3
#undef CHI
#define VEC __m512i
#define XOR(a, b) _mm512_xor_si512(a, b)
#define BROADCAST(v) _mm512_set1_epi64((long long)(v))
#define LOAD(v, p) ((v) = _mm512_loadu_si512(p))
#define STORE(p, v) _mm512_storeu_si512(p, v)
#define ROT(v, n) _mm512_rol_epi64(v, n)
#define XOR3(a, b, c) _mm512_ternarylogic_epi64(a, b, c, 0x96)
#define CHI(a, b, c) _mm512_ternarylogic_epi64(a, b, c, 0xd2)

__attribute__((target("avx512f")))
void keccak_p1600_avx512_x8(uint64_t *const *states, unsigned first_round)
{
    KECCAK_BATCH_BODY(8);
}
#endif
