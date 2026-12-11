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

#if ZCL_KECCAK_ARM_X1
#define X1_RHO_COLUMN(a, x, r0, r1, r2, r3, r4) do { \
    a[x] = RHO(a[x], d[x], r0); \
    a[x + 5] = RHO(a[x + 5], d[x], r1); \
    a[x + 10] = RHO(a[x + 10], d[x], r2); \
    a[x + 15] = RHO(a[x + 15], d[x], r3); \
    a[x + 20] = RHO(a[x + 20], d[x], r4); \
} while (0)

#define X1_CHI_ROW(a, e, i, p0, p1, p2, p3, p4) do { \
    e[i] = CHI(a[p0], a[p1], a[p2]); \
    e[i + 1] = CHI(a[p1], a[p2], a[p3]); \
    e[i + 2] = CHI(a[p2], a[p3], a[p4]); \
    e[i + 3] = CHI(a[p3], a[p4], a[p0]); \
    e[i + 4] = CHI(a[p4], a[p0], a[p1]); \
} while (0)

/* Keep the 25 rotated lanes in registers at the Rho/Chi boundary. */
#define X1_STAGE(a) __asm__("" : \
    "+w"(a[0]), "+w"(a[1]), "+w"(a[2]), "+w"(a[3]), "+w"(a[4]), \
    "+w"(a[5]), "+w"(a[6]), "+w"(a[7]), "+w"(a[8]), "+w"(a[9]), \
    "+w"(a[10]), "+w"(a[11]), "+w"(a[12]), "+w"(a[13]), "+w"(a[14]), \
    "+w"(a[15]), "+w"(a[16]), "+w"(a[17]), "+w"(a[18]), "+w"(a[19]), \
    "+w"(a[20]), "+w"(a[21]), "+w"(a[22]), "+w"(a[23]), "+w"(a[24]))

#define X1_ROUND(a, e, rc) do { \
    VEC c[5] = {KECCAK_COLUMN(a, 0), KECCAK_COLUMN(a, 1), KECCAK_COLUMN(a, 2), \
                KECCAK_COLUMN(a, 3), KECCAK_COLUMN(a, 4)}; \
    VEC d[5] = {THETA(c[4], c[1]), THETA(c[0], c[2]), THETA(c[1], c[3]), \
                THETA(c[2], c[4]), THETA(c[3], c[0])}; \
    X1_RHO_COLUMN(a, 0, 0, 36, 3, 41, 18); \
    X1_RHO_COLUMN(a, 1, 1, 44, 10, 45, 2); \
    X1_RHO_COLUMN(a, 2, 62, 6, 43, 15, 61); \
    X1_RHO_COLUMN(a, 3, 28, 55, 25, 21, 56); \
    X1_RHO_COLUMN(a, 4, 27, 20, 39, 8, 14); \
    X1_STAGE(a); \
    /* Reverse row order keeps Apple Clang 17's two-round loop spill-free. */ \
    X1_CHI_ROW(a, e, 20, 2, 8, 14, 15, 21); \
    X1_CHI_ROW(a, e, 15, 4, 5, 11, 17, 23); \
    X1_CHI_ROW(a, e, 10, 1, 7, 13, 19, 20); \
    X1_CHI_ROW(a, e, 5, 3, 9, 10, 16, 22); \
    X1_CHI_ROW(a, e, 0, 0, 6, 12, 18, 24); \
    e[0] = XOR(e[0], BROADCAST(rc)); \
} while (0)

__attribute__((target("+sha3"), noinline))
void keccak_p1600_armsha3_x1(uint64_t state[25], unsigned first_round)
{
    VEC a[25], e[25];
    #pragma clang loop unroll(full)
    for (unsigned i = 0; i < 25; ++i) {
        a[i] = vcombine_u64(vld1_u64(&state[i]), vdup_n_u64(0));
    }
    for (unsigned r = first_round; r < 24; r += 2) {
        X1_ROUND(a, e, keccak_p1600_rc[r]);
        X1_ROUND(e, a, keccak_p1600_rc[r + 1]);
    }
    #pragma clang loop unroll(full)
    for (unsigned i = 0; i < 25; ++i) {
        vst1q_lane_u64(&state[i], a[i], 0);
    }
    /* Clear the physical lane and scratch registers after the output stores.
     * The ABI restores the caller's saved d8–d15 values in the epilogue. */
    __asm__ volatile(
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,"
                "16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n\t"
        "movi v\\n\\().16b, #0\n\t"
        ".endr"
        ::: "memory",
            "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
            "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
            "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
            "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31");
}
#endif
#endif
