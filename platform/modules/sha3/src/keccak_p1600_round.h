/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * SIMD lane-parallel round. Each vector contains the same Keccak lane
 * from independent states. The backend defines the vector operations. */

#define KECCAK_COLUMN(a, x) \
    XOR3(XOR3(a[x], a[x + 5], a[x + 10]), a[x + 15], a[x + 20])

#define KECCAK_RHO_PI_ROW(a, e, i, p0, r0, p1, r1, p2, r2, p3, r3, p4, r4) do { \
    VEC b0 = RHO(a[p0], d[p0 % 5], r0); \
    VEC b1 = RHO(a[p1], d[p1 % 5], r1); \
    VEC b2 = RHO(a[p2], d[p2 % 5], r2); \
    VEC b3 = RHO(a[p3], d[p3 % 5], r3); \
    VEC b4 = RHO(a[p4], d[p4 % 5], r4); \
    e[i] = CHI(b0, b1, b2); \
    e[i + 1] = CHI(b1, b2, b3); \
    e[i + 2] = CHI(b2, b3, b4); \
    e[i + 3] = CHI(b3, b4, b0); \
    e[i + 4] = CHI(b4, b0, b1); \
} while (0)

/* Keep fixed rotations visible to each compiler's immediate intrinsics. */
#define KECCAK_ROUND(a, e, rc) do { \
    VEC c[5] = {KECCAK_COLUMN(a, 0), KECCAK_COLUMN(a, 1), KECCAK_COLUMN(a, 2), \
                KECCAK_COLUMN(a, 3), KECCAK_COLUMN(a, 4)}; \
    VEC d[5] = {THETA(c[4], c[1]), THETA(c[0], c[2]), THETA(c[1], c[3]), \
                THETA(c[2], c[4]), THETA(c[3], c[0])}; \
    KECCAK_RHO_PI_ROW(a, e, 0, 0, 0, 6, 44, 12, 43, 18, 21, 24, 14); \
    KECCAK_RHO_PI_ROW(a, e, 5, 3, 28, 9, 20, 10, 3, 16, 45, 22, 61); \
    KECCAK_RHO_PI_ROW(a, e, 10, 1, 1, 7, 6, 13, 25, 19, 8, 20, 18); \
    KECCAK_RHO_PI_ROW(a, e, 15, 4, 27, 5, 36, 11, 10, 17, 15, 23, 56); \
    KECCAK_RHO_PI_ROW(a, e, 20, 2, 62, 8, 55, 14, 39, 15, 41, 21, 2); \
    e[0] = XOR(e[0], BROADCAST(rc)); \
} while (0)

/* Two rounds alternate work arrays without a state copy. */
#define KECCAK_BATCH_BODY(width) \
    VEC a[25], e[25]; \
    uint64_t lanes[width]; \
    for (unsigned i = 0; i < 25; ++i) { \
        for (unsigned j = 0; j < width; ++j) lanes[j] = states[j][i]; \
        LOAD(a[i], lanes); \
    } \
    for (unsigned r = first_round; r < 24; r += 2) { \
        KECCAK_ROUND(a, e, keccak_p1600_rc[r]); \
        KECCAK_ROUND(e, a, keccak_p1600_rc[r + 1]); \
    } \
    for (unsigned i = 0; i < 25; ++i) { \
        STORE(lanes, a[i]); \
        for (unsigned j = 0; j < width; ++j) states[j][i] = lanes[j]; \
    } \
    memory_cleanse(lanes, sizeof(lanes)); \
    memory_cleanse(a, sizeof(a)); \
    memory_cleanse(e, sizeof(e))
