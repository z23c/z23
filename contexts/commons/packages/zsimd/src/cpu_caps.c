// SPDX-License-Identifier: Apache-2.0
#include "zsimd_internal.h"

#if defined(ZS_ARM) && defined(__linux__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#endif

unsigned zsimd_caps(void)
{
    unsigned caps = ZSIMD_SCALAR;
#if defined(ZS_X86)
    __builtin_cpu_init();
    if (__builtin_cpu_supports("sse4.2")) caps |= ZSIMD_SSE42;
    if (__builtin_cpu_supports("avx2")) caps |= ZSIMD_AVX2;
    if (__builtin_cpu_supports("fma")) caps |= ZSIMD_FMA;
    if (__builtin_cpu_supports("avx512f")) caps |= ZSIMD_AVX512F;
#elif defined(ZS_ARM) && defined(__linux__)
    if (getauxval(AT_HWCAP) & HWCAP_ASIMD) caps |= ZSIMD_NEON;
#elif defined(ZS_ARM)
    caps |= ZSIMD_NEON;
#endif
    return caps;
}

enum zsimd_feature zsimd_backend(zsimd_mode mode)
{
    if (mode != ZSIMD_AUTO) return ZSIMD_SCALAR;
    unsigned caps = zsimd_caps();
    if ((caps & ZSIMD_AVX2) && (caps & ZSIMD_FMA)) return ZSIMD_AVX2;
    if (caps & ZSIMD_NEON) return ZSIMD_NEON;
    return ZSIMD_SCALAR;
}
