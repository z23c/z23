// SPDX-License-Identifier: Apache-2.0
#include "zsimd_internal.h"

#ifdef ZS_WIDTH
ZS_TARGET static size_t advance_blocks(size_t n, float *p, float *v, const float *a,
                                       float gravity, float dt, float damping)
{
    size_t i = 0;
    for (; n-i >= ZS_WIDTH; i += ZS_WIDTH) {
        zs_vec accel = zs_add(zs_load(a+i), zs_set(gravity));
        zs_vec speed = zs_madd(accel,zs_set(dt),zs_load(v+i));
        speed = zs_mul(speed,zs_set(damping));
        zs_store(v+i, speed);
        zs_store(p+i, zs_madd(speed,zs_set(dt),zs_load(p+i)));
    }
    return i;
}
#endif

static void advance(bool vector, size_t n, float *p, float *v, const float *a,
                    float gravity, float dt, float damping)
{
    size_t i = 0;
#ifdef ZS_WIDTH
    if (vector) i = advance_blocks(n,p,v,a,gravity,dt,damping);
#else
    (void)vector;
#endif
    for (; i < n; ++i) {
        v[i] = (v[i] + (a[i] + gravity)*dt)*damping;
        p[i] += v[i]*dt;
    }
}

bool zsimd_integrate(zsimd_mode mode, size_t n, zsimd_output p,
                     zsimd_output v, zsimd_input a, zsimd_step s)
{
    zs_span spans[] = { ZS_XYZ(p,n), ZS_XYZ(v,n), ZS_XYZ(a,n) };
    if (!ZS_VALID(mode,n,spans,6)) return false;
    if (!isfinite(s.dt) || !isfinite(s.drag) || s.dt < 0 || s.drag < 0) return false;
    for (unsigned j = 0; j < 3; ++j)
        if (!isfinite(s.gravity[j])) return false;
    float damping = 1 / (1 + s.dt*s.drag);
    bool vector = zsimd_backend(mode) != ZSIMD_SCALAR;
    advance(vector,n,p.x,v.x,a.x,s.gravity[0],s.dt,damping);
    advance(vector,n,p.y,v.y,a.y,s.gravity[1],s.dt,damping);
    advance(vector,n,p.z,v.z,a.z,s.gravity[2],s.dt,damping);
    return true;
}

static bool skin_valid(zsimd_mode mode, size_t n, zsimd_input in,
                       zsimd_influences b, const zsimd_matrix *bones,
                       size_t count, zsimd_output out)
{
    if (!count || count > SIZE_MAX / sizeof *bones) return false;
    zs_span spans[15] = { ZS_XYZ(out,n), ZS_XYZ(in,n), {bones,count*sizeof *bones} };
    for (unsigned j = 0; j < 4; ++j) {
        spans[7+j] = (zs_span){b.index[j],n*sizeof(uint32_t)};
        spans[11+j] = (zs_span)ZS_FLOATS(b.weight[j],n);
    }
    if (!ZS_VALID(mode,n,spans,3)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!zs_matrix(&bones[i])) return false;
    for (unsigned j = 0; j < 4; ++j)
        for (size_t i = 0; i < n; ++i)
            if (b.index[j][i] >= count || !isfinite(b.weight[j][i])) return false;
    return true;
}

#ifdef ZS_WIDTH
// Transpose the selected rows locally so each lane can use a different bone.
ZS_TARGET static zs_vec skin_row(zsimd_input in, size_t i, unsigned row,
                                  const zsimd_matrix *bones, const uint32_t *index)
{
    float coeff[4][ZS_WIDTH];
    for (unsigned lane = 0; lane < ZS_WIDTH; ++lane) {
        const float *r = bones[index[i+lane]].row[row];
        for (unsigned k = 0; k < 4; ++k) coeff[k][lane] = r[k];
    }
    zs_vec sum = zs_mul(zs_load(in.x+i),zs_load(coeff[0]));
    sum = zs_madd(zs_load(in.y+i),zs_load(coeff[1]),sum);
    sum = zs_madd(zs_load(in.z+i),zs_load(coeff[2]),sum);
    return zs_add(sum,zs_load(coeff[3]));
}

ZS_TARGET static size_t skin_blocks(size_t n, zsimd_input in, zsimd_influences b,
                                    const zsimd_matrix *bones, float *out[3])
{
    size_t i = 0;
    for (; n-i >= ZS_WIDTH; i += ZS_WIDTH) {
        for (unsigned row = 0; row < 3; ++row) {
            zs_vec sum = zs_set(0);
            for (unsigned j = 0; j < 4; ++j) {
                zs_vec pos = skin_row(in,i,row,bones,b.index[j]);
                sum = zs_madd(pos,zs_load(b.weight[j]+i),sum);
            }
            zs_store(out[row]+i,sum);
        }
    }
    return i;
}
#endif

bool zsimd_skin(zsimd_mode mode, size_t n, zsimd_input in,
                zsimd_influences b, const zsimd_matrix *bones,
                size_t count, zsimd_output out)
{
    if (!skin_valid(mode,n,in,b,bones,count,out)) return false;
    float *dst[] = {out.x,out.y,out.z};
    size_t i = 0;
#ifdef ZS_WIDTH
    if (zsimd_backend(mode) != ZSIMD_SCALAR) i = skin_blocks(n,in,b,bones,dst);
#endif
    for (; i < n; ++i) {
        for (unsigned row = 0; row < 3; ++row) {
            float sum = 0;
            for (unsigned j = 0; j < 4; ++j) {
                const float *r = bones[b.index[j][i]].row[row];
                float pos = in.x[i]*r[0] + in.y[i]*r[1] + in.z[i]*r[2] + r[3];
                sum += b.weight[j][i]*pos;
            }
            dst[row][i] = sum;
        }
    }
    return true;
}
