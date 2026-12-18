/* purpose: Select Keccak-p kernels using CPU and operating-system feature support. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT */
#include "sha3/sha3.h"
#include "keccak_p1600_internal.h"
#include <stdatomic.h>

#if ZCL_KECCAK_ARM && defined(__APPLE__)
#include <sys/sysctl.h>
#elif ZCL_KECCAK_ARM && defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

static unsigned probe_cpu(void)
{
#if ZCL_KECCAK_X86
    return keccak_p1600_probe_x86();
#elif ZCL_KECCAK_ARM && defined(__APPLE__)
    int enabled = 0;
    size_t size = sizeof(enabled);
    return sysctlbyname("hw.optional.arm.FEAT_SHA3", &enabled, &size, NULL, 0) == 0 && enabled
        ? KECCAK_ARM_SHA3 : 0;
#elif ZCL_KECCAK_ARM && defined(__linux__) && defined(HWCAP_SHA3)
    return (getauxval(AT_HWCAP) & HWCAP_SHA3) ? KECCAK_ARM_SHA3 : 0;
#else
    return 0;
#endif
}

unsigned keccak_p1600_cpu_features(void)
{
    static const unsigned probing = 1u << 30, ready = 1u << 31;
    static atomic_uint cached;
    unsigned value = atomic_load_explicit(&cached, memory_order_acquire);
    if (!(value & ready)) {
        unsigned expected = 0;
        if (atomic_compare_exchange_strong_explicit(&cached, &expected, probing,
                memory_order_relaxed, memory_order_relaxed)) {
            value = ready | probe_cpu();
            atomic_store_explicit(&cached, value, memory_order_release);
        } else {
            do {
                value = atomic_load_explicit(&cached, memory_order_acquire);
            } while (!(value & ready));
        }
    }
    return value & ~ready;
}

const char *keccak_simd_active_backend(void)
{
    unsigned features = keccak_p1600_cpu_features();
    if (features & KECCAK_AVX512F) return "avx512-x8";
    if (features & KECCAK_AVX2) return "avx2-x4";
#if ZCL_KECCAK_ARM
    return features & KECCAK_ARM_SHA3 ? "armsha3-x2" : "neon-x2";
#else
    return "scalar";
#endif
}

void keccak_p1600_scalar_batch(uint64_t *const *states, unsigned width, unsigned first_round)
{
    for (unsigned i = 0; i < width; ++i) keccak_p1600_scalar(states[i], first_round);
}

static void permute_single(uint64_t state[25], unsigned first_round)
{
#if ZCL_KECCAK_ARM
    if (keccak_p1600_cpu_features() & KECCAK_ARM_SHA3) {
#if ZCL_KECCAK_ARM_X1
        keccak_p1600_armsha3_x1(state, first_round);
#else
        uint64_t *states[2] = {state, state};
        keccak_p1600_armsha3_x2(states, first_round);
#endif
        return;
    }
#endif
    keccak_p1600_scalar(state, first_round);
}

static void permute_batch(uint64_t *const *states, unsigned width, unsigned first_round)
{
#if ZCL_KECCAK_X86
    if (width >= 4) {
        unsigned features = keccak_p1600_cpu_features();
        if (width == 8 && (features & KECCAK_AVX512F)) {
            keccak_p1600_avx512_x8(states, first_round);
            return;
        }
        if (features & (KECCAK_AVX2 | KECCAK_AVX512VL)) {
            keccak_batch_kernel kernel = (features & KECCAK_AVX512VL)
                ? keccak_p1600_avx512vl_x4 : keccak_p1600_avx2_x4;
            for (unsigned i = 0; i < width; i += 4) kernel(states + i, first_round);
            return;
        }
    }
#elif ZCL_KECCAK_ARM
    keccak_batch_kernel kernel = (keccak_p1600_cpu_features() & KECCAK_ARM_SHA3)
        ? keccak_p1600_armsha3_x2 : keccak_p1600_neon_x2;
    for (unsigned i = 0; i < width; i += 2) kernel(states + i, first_round);
    return;
#endif
    keccak_p1600_scalar_batch(states, width, first_round);
}

void keccak_p1600_12(uint64_t state[25]) { permute_single(state, 12); }
void keccak_p1600_24(uint64_t state[25]) { permute_single(state, 0); }
void keccak_p1600_12_x2(uint64_t *const states[2]) { permute_batch(states, 2, 12); }
void keccak_p1600_24_x2(uint64_t *const states[2]) { permute_batch(states, 2, 0); }
void keccak_p1600_12_x4(uint64_t *const states[4]) { keccak_p1600_batch_x4(states, 12); }
void keccak_p1600_24_x4(uint64_t *const states[4]) { keccak_p1600_batch_x4(states, 0); }
void keccak_p1600_12_x8(uint64_t *const states[8]) { keccak_p1600_batch_x8(states, 12); }
void keccak_p1600_24_x8(uint64_t *const states[8]) { keccak_p1600_batch_x8(states, 0); }

void keccak_p1600_batch_x4(uint64_t *const *states, unsigned first_round)
{
    permute_batch(states, 4, first_round);
}

void keccak_p1600_batch_x8(uint64_t *const *states, unsigned first_round)
{
    permute_batch(states, 8, first_round);
}
