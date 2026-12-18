// SPDX-License-Identifier: Apache-2.0
#include "zsimd/zsimd.h"
#include <assert.h>
#include <math.h>
#include <string.h>

enum { limit = 4099, bytes = (limit+7)/8 };
// Separate objects so every tested length ends at a sanitizer redzone.
static float x[limit], y[limit], z[limit], h[limit];
static float px[limit], py[limit], pz[limit], vx[limit], vy[limit], vz[limit];
static float rx[limit], ry[limit], rz[limit], ux[limit], uy[limit], uz[limit];
static uint32_t a[limit], b[limit], c[limit], d[limit];
static float w[limit], q[limit];
static uint8_t bits[bytes], ref[bytes];
static const zsimd_matrix matrix = {.row = {
    {1.23f,0.3f,-0.2f,2}, {0.25f,-1,0.4f,3}, {0.6f,0.7f,1,4}, {0,0,0,1}
}};
static const zsimd_frustum box = {.plane = {
    {1,0,0,1}, {-1,0,0,1}, {0,1,0,1}, {0,-1,0,1}, {0,0,1,1}, {0,0,-1,1}
}};

static void compare(size_t n, zsimd_output p, zsimd_output r)
{
    for (size_t i = 0; i < n; ++i) {
        assert(fabsf(p.x[i]-r.x[i]) < 1e-5f);
        assert(fabsf(p.y[i]-r.y[i]) < 1e-5f);
        assert(fabsf(p.z[i]-r.z[i]) < 1e-5f);
    }
}

static void culling(size_t n, zsimd_input in)
{
    size_t off = bytes - (n+7)/8;
    float *extent = h + (limit-n);
    zsimd_input half = {extent,extent,extent};
    zsimd_frustum f = box;
    for (unsigned k = 0; k < 2; ++k) {
        memset(bits,0xff,sizeof bits);
        assert(zsimd_cull(ZSIMD_FORCE_SCALAR,n,in,half,&f,ref+off));
        assert(zsimd_cull(ZSIMD_AUTO,n,in,half,&f,bits+off));
        assert(memcmp(bits+off,ref+off,bytes-off) == 0);
        if (n%8) assert((bits[bytes-1] >> (n%8)) == 0);
        if (!k) assert((bits[off] & 1) && (n == 1 || !(bits[off] & 2)));
        f.plane[2][0] = -0.73f;
        f.plane[2][2] = 0.58f;
    }
}

static void exercise(size_t n)
{
    size_t t = limit-n;
    zsimd_input in = {x+t,y+t,z+t};
    zsimd_output p = {px+t,py+t,pz+t}, r = {rx+t,ry+t,rz+t};
    zsimd_output v = {vx+t,vy+t,vz+t}, u = {ux+t,uy+t,uz+t};
    zsimd_influences blend = {{a+t,b+t,c+t,d+t},{w+t,q+t,w+t,q+t}};
    zsimd_matrix bones[4] = {matrix,matrix,matrix,matrix};
    for (unsigned j = 0; j < 4; ++j) bones[j].row[j%3][j] += j;
    for (size_t i = t; i < limit; ++i) {
        x[i] = (int)(i%37)*0.11f - 2;
        y[i] = (int)(i%23)*0.13f - 1;
        z[i] = (int)(i%31)*0.09f - 1;
        h[i] = 0.25f;
        a[i] = i%4;
        b[i] = (i+1)%4;
        c[i] = (i+2)%4;
        d[i] = (i+3)%4;
        w[i] = (i%5)*0.08f;
        q[i] = 0.5f-w[i];
        v.x[i-t] = u.x[i-t] = y[i];
        v.y[i-t] = u.y[i-t] = z[i];
        v.z[i-t] = u.z[i-t] = x[i];
    }
    x[t] = 1.25f;
    y[t] = z[t] = 0;
    if (n > 1) x[t+1] = -1.26f;
    culling(n,in);
    for (int point = 0; point <= 1; ++point) {
        assert(zsimd_transform(ZSIMD_FORCE_SCALAR,n,in,&matrix,point,r));
        assert(zsimd_transform(ZSIMD_AUTO,n,in,&matrix,point,p));
        compare(n,p,r);
        assert(r.y[0] == 0.3125f + 3*point);
    }
    assert(zsimd_skin(ZSIMD_FORCE_SCALAR,n,in,blend,bones,4,r));
    assert(zsimd_skin(ZSIMD_AUTO,n,in,blend,bones,4,p));
    compare(n,p,r);
    zsimd_step step = {0.017f,0.12f,{0.1f,-9.81f,0.3f}};
    assert(zsimd_integrate(ZSIMD_FORCE_SCALAR,n,r,u,in,step));
    assert(zsimd_integrate(ZSIMD_AUTO,n,p,v,in,step));
    compare(n,p,r);
    compare(n,v,u);
}

static void invalid(void)
{
    zsimd_input in = {x,y,z};
    zsimd_output p = {px,py,pz}, v = {vx,vy,vz};
    zsimd_matrix m = matrix;
    zsimd_frustum f = box;
    zsimd_influences blend = {{a,b,c,d},{w,q,w,q}};
    assert(!zsimd_transform(ZSIMD_AUTO,8,in,NULL,true,p));
    assert(!zsimd_transform(ZSIMD_AUTO,SIZE_MAX,in,&m,true,p));
    assert(!zsimd_transform(ZSIMD_AUTO,8,in,&m,true,(zsimd_output){x+1,py,pz}));
    assert(!zsimd_cull(ZSIMD_AUTO,8,in,in,&f,NULL));
    assert(!zsimd_cull(ZSIMD_AUTO,8,in,in,&f,(uint8_t *)x));
    assert(!zsimd_integrate(ZSIMD_AUTO,8,p,p,in,(zsimd_step){0}));
    assert(!zsimd_integrate(ZSIMD_AUTO,8,p,v,in,(zsimd_step){.dt=NAN}));
    for (int k = 0; k < 2; ++k) {
        m.row[3][3] = f.plane[5][3] = k ? NAN : INFINITY;
        assert(!zsimd_transform(ZSIMD_AUTO,8,in,&m,true,p));
        assert(!zsimd_cull(ZSIMD_AUTO,8,in,in,&f,bits));
    }
    px[0] = 123;
    d[7] = 4;
    zsimd_matrix bones[4] = {matrix,matrix,matrix,matrix};
    assert(!zsimd_skin(ZSIMD_AUTO,8,in,blend,bones,4,p));
    assert(px[0] == 123);
    blend.weight[0] = NULL;
    assert(!zsimd_skin(ZSIMD_AUTO,8,in,blend,bones,4,p));
}

int main(void)
{
    unsigned caps = zsimd_caps();
    assert(caps & ZSIMD_SCALAR);
    assert(zsimd_backend(ZSIMD_FORCE_SCALAR) == ZSIMD_SCALAR);
    if ((caps & ZSIMD_AVX2) && (caps & ZSIMD_FMA))
        assert(zsimd_backend(ZSIMD_AUTO) == ZSIMD_AVX2);
    if (caps & ZSIMD_NEON) assert(zsimd_backend(ZSIMD_AUTO) == ZSIMD_NEON);
    const size_t lengths[] = {1,7,8,15,16,4099};
    for (size_t i = 0; i < sizeof lengths/sizeof lengths[0]; ++i)
        exercise(lengths[i]);
    invalid();
    return 0;
}
