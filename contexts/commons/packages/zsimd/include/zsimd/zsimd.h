// SPDX-License-Identifier: Apache-2.0
#ifndef ZSIMD_H
#define ZSIMD_H

#include <stddef.h>
#include <stdint.h>

enum zsimd_feature {
    ZSIMD_SCALAR = 1, ZSIMD_SSE42 = 2, ZSIMD_AVX2 = 4,
    ZSIMD_FMA = 8, ZSIMD_AVX512F = 16, ZSIMD_NEON = 32
};
typedef enum { ZSIMD_AUTO, ZSIMD_FORCE_SCALAR } zsimd_mode;
unsigned zsimd_caps(void);
enum zsimd_feature zsimd_backend(zsimd_mode mode);

typedef struct { const float *x, *y, *z; } zsimd_input;
typedef struct { float *x, *y, *z; } zsimd_output;
typedef struct { float row[4][4]; } zsimd_matrix;
typedef struct { float plane[6][4]; } zsimd_frustum;
typedef struct {
    const uint32_t *index[4];
    const float *weight[4];
} zsimd_influences;
typedef struct { float dt, drag, gravity[3]; } zsimd_step;

// Caller supplies finite samples and sufficient capacity. Invalid spans,
// writable overlaps and invalid parameters fail before any writes.
// Row-major xyz output, implicit w=1 for points and w=0 for vectors.
bool zsimd_transform(zsimd_mode mode, size_t n, zsimd_input in,
                     const zsimd_matrix *matrix, bool point, zsimd_output out);
// Inward planes. Touching counts as visible. Supply ceil(n/8) bytes,
// low bit first. Padding bits are cleared.
bool zsimd_cull(zsimd_mode mode, size_t n, zsimd_input center,
                zsimd_input half, const zsimd_frustum *planes, uint8_t *bits);
// Update velocity then position in place. Drag is a rate per second.
bool zsimd_integrate(zsimd_mode mode, size_t n, zsimd_output position,
                     zsimd_output velocity, zsimd_input acceleration, zsimd_step step);
// Every index must be below count, including zero-weight influences.
bool zsimd_skin(zsimd_mode mode, size_t n, zsimd_input in,
                zsimd_influences blend, const zsimd_matrix *bones,
                size_t count, zsimd_output out);
#endif
