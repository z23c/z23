/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * purpose: Declare the Keccak-p kernels, round constants, and CPU features. */
#ifndef ZCL_KECCAK_P1600_INTERNAL_H
#define ZCL_KECCAK_P1600_INTERNAL_H

#include <stdint.h>

extern const uint64_t keccak_p1600_rc[24];

/* Internal kernels accept a first round of 0 or 12. */
typedef void (*keccak_batch_kernel)(uint64_t *const *, unsigned);
void keccak_p1600_scalar(uint64_t state[25], unsigned first_round);
void keccak_p1600_scalar_batch(uint64_t *const *states, unsigned width, unsigned first_round);
void keccak_p1600_batch_x4(uint64_t *const *states, unsigned first_round);
void keccak_p1600_batch_x8(uint64_t *const *states, unsigned first_round);

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define ZCL_KECCAK_X86 1
unsigned keccak_p1600_probe_x86(void);
void keccak_p1600_avx2_x4(uint64_t *const *states, unsigned first_round);
void keccak_p1600_avx512vl_x4(uint64_t *const *states, unsigned first_round);
void keccak_p1600_avx512_x8(uint64_t *const *states, unsigned first_round);
#else
#define ZCL_KECCAK_X86 0
#endif

#if defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
#define ZCL_KECCAK_ARM 1
void keccak_p1600_neon_x2(uint64_t *const *states, unsigned first_round);
void keccak_p1600_armsha3_x2(uint64_t *const *states, unsigned first_round);
#else
#define ZCL_KECCAK_ARM 0
#endif

enum keccak_cpu_feature {
    KECCAK_AVX2 = 1u,
    KECCAK_AVX512F = 2u,
    KECCAK_AVX512VL = 4u,
    KECCAK_ARM_SHA3 = 8u
};
unsigned keccak_p1600_cpu_features(void);

#endif
