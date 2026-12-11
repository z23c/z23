/* purpose: Run lane-parallel Keccak-p on Arm Advanced SIMD and optional SHA-3 instructions. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT */
#include "keccak_p1600_internal.h"

#if ZCL_KECCAK_ARM
#include "base/cleanse.h"
#include <arm_neon.h>

#include "keccak_p1600_round.h"

#define VEC uint64x2_t
#define BROADCAST(v) vdupq_n_u64(v)
#define LOAD(v, p) ((v) = vld1q_u64(p))
#define STORE(p, v) vst1q_u64(p, v)
#define XOR(a, b) veorq_u64(a, b)
#define XOR3(a, b, c) XOR(XOR(a, b), c)
#define ROT(v, n) ((n) == 0 ? (v) : vsriq_n_u64(vshlq_n_u64(v, n), v, 64 - (n)))
#define THETA(a, b) XOR(a, ROT(b, 1))
#define RHO(a, b, n) ROT(XOR(a, b), n)
#define CHI(a, b, c) XOR(a, vbicq_u64(c, b))

void keccak_p1600_neon_x2(uint64_t *const *states, unsigned first_round)
{
    KECCAK_BATCH_BODY(2);
}

#undef XOR3
#undef THETA
#undef RHO
#undef CHI
#define XOR3(a, b, c) veor3q_u64(a, b, c)
#define THETA(a, b) vrax1q_u64(a, b)
#define RHO(a, b, n) vxarq_u64(a, b, (64 - (n)) % 64)
#define CHI(a, b, c) vbcaxq_u64(a, c, b)

__attribute__((target("+sha3")))
void keccak_p1600_armsha3_x2(uint64_t *const *states, unsigned first_round)
{
    KECCAK_BATCH_BODY(2);
}
#endif
