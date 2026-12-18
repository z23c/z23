/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Apply Creator SDK transforms and vector operations to caller-owned batches. */
#include "../include/zmath/zmath.h"

#include <math.h>
#include <string.h>

/* Compiler vector types keep the optional backends independent of intrinsic
 * headers. ARMv7 uses the scalar path to preserve subnormal arithmetic. */
#if defined(__AVX2__) || (defined(__ARM_NEON) && defined(__aarch64__))
#if defined(__AVX2__)
#define ZMATH_LANES 8
#else
#define ZMATH_LANES 4
#endif

typedef float zmath_lanes __attribute__((vector_size(ZMATH_LANES * sizeof(float))));

/* Addition is component-wise, so it can operate on the interleaved layout
 * directly. memcpy permits unaligned caller storage without aliasing casts. */
static void add_chunk(struct zvec3 *out, const struct zvec3 *a, const struct zvec3 *b)
{
    static_assert(sizeof(struct zvec3) == 3 * sizeof(float));
    zmath_lanes va[3], vb[3];
    memcpy(va, a, sizeof(va));
    memcpy(vb, b, sizeof(vb));
    for (size_t block = 0; block < 3; ++block)
        va[block] += vb[block];
    memcpy(out, va, sizeof(va));
}

static void gather(const struct zvec3 *points, zmath_lanes *x, zmath_lanes *y, zmath_lanes *z)
{
    zmath_lanes vx, vy, vz;
    for (size_t i = 0; i < ZMATH_LANES; ++i) {
        vx[i] = points[i].x;
        vy[i] = points[i].y;
        vz[i] = points[i].z;
    }
    *x = vx;
    *y = vy;
    *z = vz;
}

static zmath_lanes project(const struct zmat4 *m, size_t row,
                           zmath_lanes x, zmath_lanes y, zmath_lanes z)
{
    return ((x * m->m[row] + y * m->m[row + 4]) + z * m->m[row + 8]) + m->m[row + 12];
}
#endif

void zmath_vec3_add_batch(struct zvec3 *out, const struct zvec3 *a,
                          const struct zvec3 *b, size_t count)
{
    size_t i = 0;
#if defined(__AVX2__) || (defined(__ARM_NEON) && defined(__aarch64__))
    for (; count - i >= ZMATH_LANES; i += ZMATH_LANES)
        add_chunk(out + i, a + i, b + i);
#endif
    for (; i < count; ++i)
        out[i] = zmath_vec3_add(a[i], b[i]);
}

void zmath_mat4_transform_points_batch(struct zvec3 *out, struct zmat4 matrix,
                                       const struct zvec3 *points, size_t count)
{
    size_t i = 0;
#if defined(__AVX2__) || (defined(__ARM_NEON) && defined(__aarch64__))
    for (; count - i >= ZMATH_LANES; i += ZMATH_LANES) {
        zmath_lanes x, y, z;
        gather(points + i, &x, &y, &z);
        zmath_lanes px = project(&matrix, 0, x, y, z);
        zmath_lanes py = project(&matrix, 1, x, y, z);
        zmath_lanes pz = project(&matrix, 2, x, y, z);
        zmath_lanes w = project(&matrix, 3, x, y, z);
        /* Use scalar division to preserve the point API's projective semantics. */
        for (size_t lane = 0; lane < ZMATH_LANES; ++lane) {
            float divisor = w[lane];
            if (divisor == 0.0f || !isfinite(divisor))
                divisor = 1.0f;
            out[i + lane] = (struct zvec3){px[lane] / divisor, py[lane] / divisor, pz[lane] / divisor};
        }
    }
#endif
    for (; i < count; ++i)
        out[i] = zmath_mat4_transform_point(matrix, points[i]);
}
