// SPDX-License-Identifier: Apache-2.0
#include "zsimd_internal.h"

static float dot(zsimd_input v, size_t i, const float r[4])
{
    return (v.x[i] * r[0] + v.y[i] * r[1]) + v.z[i] * r[2];
}

#ifdef ZS_WIDTH
ZS_TARGET static zs_vec transform_row(zsimd_input v, size_t i, const float r[4], bool point)
{
    zs_vec sum = zs_mul(zs_load(v.x+i), zs_set(r[0]));
    sum = zs_madd(zs_load(v.y+i), zs_set(r[1]), sum);
    sum = zs_madd(zs_load(v.z+i), zs_set(r[2]), sum);
    return point ? zs_add(sum, zs_set(r[3])) : sum;
}

ZS_TARGET static size_t transform_blocks(size_t n, zsimd_input in,
                                         const zsimd_matrix *m, bool point, zsimd_output out)
{
    size_t i = 0;
    for (; n-i >= ZS_WIDTH; i += ZS_WIDTH) {
        zs_store(out.x+i, transform_row(in, i, m->row[0], point));
        zs_store(out.y+i, transform_row(in, i, m->row[1], point));
        zs_store(out.z+i, transform_row(in, i, m->row[2], point));
    }
    return i;
}
#endif

bool zsimd_transform(zsimd_mode mode, size_t n, zsimd_input in,
                     const zsimd_matrix *m, bool point, zsimd_output out)
{
    zs_span spans[] = { ZS_XYZ(out,n), ZS_XYZ(in,n), {m,sizeof *m} };
    if (!ZS_VALID(mode,n,spans,3) || !zs_matrix(m)) return false;
    size_t i = 0;
#ifdef ZS_WIDTH
    if (zsimd_backend(mode) != ZSIMD_SCALAR)
        i = transform_blocks(n, in, m, point, out);
#endif
    for (; i < n; ++i) {
        out.x[i] = dot(in,i,m->row[0]) + (point ? m->row[0][3] : 0);
        out.y[i] = dot(in,i,m->row[1]) + (point ? m->row[1][3] : 0);
        out.z[i] = dot(in,i,m->row[2]) + (point ? m->row[2][3] : 0);
    }
    return true;
}

static bool visible(zsimd_input c, zsimd_input h, size_t i, const zsimd_frustum *f)
{
    for (unsigned k = 0; k < 6; ++k) {
        const float *p = f->plane[k];
        float radius = h.x[i]*fabsf(p[0]) + h.y[i]*fabsf(p[1]) + h.z[i]*fabsf(p[2]);
        if ((dot(c,i,p) + p[3]) + radius < 0) return false;
    }
    return true;
}

#ifdef ZS_WIDTH
ZS_TARGET static zs_vec plane_dot(zsimd_input v, size_t i, float x, float y, float z)
{
    zs_vec a = zs_mul(zs_load(v.x+i), zs_set(x));
    zs_vec b = zs_mul(zs_load(v.y+i), zs_set(y));
    return zs_add(zs_add(a,b), zs_mul(zs_load(v.z+i), zs_set(z)));
}

ZS_TARGET static unsigned outside(zs_vec distance)
{
#ifdef ZS_X86
    return (unsigned)_mm256_movemask_ps(_mm256_cmp_ps(distance,zs_set(0),_CMP_LT_OQ));
#else
    const uint32x4_t weights = {1,2,4,8};
    return vaddvq_u32(vandq_u32(vcltq_f32(distance,zs_set(0)), weights));
#endif
}

ZS_TARGET static size_t cull_blocks(size_t n, zsimd_input c, zsimd_input h,
                                    const zsimd_frustum *f, uint8_t *bits)
{
    size_t i = 0;
    for (; n-i >= ZS_WIDTH; i += ZS_WIDTH) {
        unsigned mask = (1u << ZS_WIDTH) - 1;
        for (unsigned k = 0; k < 6 && mask; ++k) {
            const float *p = f->plane[k];
            zs_vec d = plane_dot(c,i,p[0],p[1],p[2]);
            zs_vec r = plane_dot(h,i,fabsf(p[0]),fabsf(p[1]),fabsf(p[2]));
            mask &= ~outside(zs_add(zs_add(d,zs_set(p[3])),r));
        }
        if (i % 8 == 0) bits[i/8] = (uint8_t)mask;
        else bits[i/8] |= (uint8_t)(mask << 4);
    }
    return i;
}
#endif

bool zsimd_cull(zsimd_mode mode, size_t n, zsimd_input c, zsimd_input h,
                const zsimd_frustum *f, uint8_t *bits)
{
    zs_span spans[] = { {bits,n/8 + (n%8 != 0)}, ZS_XYZ(c,n), ZS_XYZ(h,n), {f,sizeof *f} };
    if (!ZS_VALID(mode,n,spans,1)) return false;
    for (unsigned k = 0; k < 6; ++k)
        if (!zs_finite(f->plane[k])) return false;
    size_t i = 0;
#ifdef ZS_WIDTH
    if (zsimd_backend(mode) != ZSIMD_SCALAR) i = cull_blocks(n,c,h,f,bits);
#endif
    for (; i < n; ++i) {
        if (i%8 == 0) bits[i/8] = 0;
        if (visible(c,h,i,f)) bits[i/8] |= (uint8_t)(1u << (i%8));
    }
    return true;
}
