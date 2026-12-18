// SPDX-License-Identifier: Apache-2.0
#include "zsimd/zsimd.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

enum { n = 65536, repeats = 128 };
static float x[n], y[n], z[n], extent[n];
static float px[n], py[n], pz[n], vx[n], vy[n], vz[n];
static uint8_t bits[n/8];
static const zsimd_frustum box = {.plane = {
    {1,0,0,1}, {-1,0,0,1}, {0,1,0,1}, {0,-1,0,1}, {0,0,1,1}, {0,0,-1,1}
}};
typedef struct { double cull, integrate; uint64_t digest; } result;

static uint64_t checksum(void)
{
    uint64_t value = 0;
    const float *fields[] = {px,py,pz,vx,vy,vz};
    for (size_t i = 0; i < sizeof bits; ++i)
        value = value*131 + bits[i];
    for (unsigned j = 0; j < 6; ++j)
        for (size_t i = 0; i < n; ++i)
            value = value*131 + (uint64_t)((fields[j][i]+128)*65536);
    return value;
}

static bool measure(zsimd_mode mode, result *r)
{
    zsimd_input in = {x,y,z}, half = {extent,extent,extent};
    zsimd_output p = {px,py,pz}, v = {vx,vy,vz};
    const zsimd_step step = {0.125f,8,{0,-8,0}};
    for (size_t i = 0; i < n; ++i) {
        px[i] = x[i];
        py[i] = y[i];
        pz[i] = z[i];
        vx[i] = vy[i] = vz[i] = 0;
    }
    clock_t start = clock();
    for (unsigned j = 0; j < repeats; ++j)
        if (!zsimd_cull(mode,n,in,half,&box,bits)) return false;
    clock_t middle = clock();
    for (unsigned j = 0; j < repeats; ++j)
        if (!zsimd_integrate(mode,n,p,v,in,step)) return false;
    clock_t end = clock();
    if (start == (clock_t)-1 || middle <= start || end <= middle) return false;
    double scale = 1e6 / CLOCKS_PER_SEC / repeats;
    r->cull = (middle-start)*scale;
    r->integrate = (end-middle)*scale;
    r->digest = checksum();
    return true;
}

int main(int argc, char **argv)
{
    zsimd_mode mode = ZSIMD_AUTO;
    if (argc == 2 && !strcmp(argv[1],"--scalar")) mode = ZSIMD_FORCE_SCALAR;
    else if (argc != 1) {
        fprintf(stderr,"usage: zsimd [--scalar]\n");
        return 1;
    }
    for (size_t i = 0; i < n; ++i) {
        x[i] = ((int)(i%61)-30)/16.0f;
        y[i] = ((int)(i%53)-26)/16.0f;
        z[i] = ((int)(i%43)-21)/16.0f;
        extent[i] = 0.25f;
    }
    result baseline, selected;
    if (!measure(ZSIMD_FORCE_SCALAR,&baseline) || !measure(mode,&selected)
        || baseline.digest != selected.digest) {
        fprintf(stderr,"zsimd measurement failed or results differ\n");
        return 1;
    }
    enum zsimd_feature backend = zsimd_backend(mode);
    const char *name = backend == ZSIMD_AVX2 ? "AVX2" :
                       backend == ZSIMD_NEON ? "NEON" : "SCALAR";
    fprintf(stderr,"N=%d backend=%s caps=0x%x\n",n,name,zsimd_caps());
    fprintf(stderr,"cull scalar=%.2f us selected=%.2f us speedup=%.2fx\n",
            baseline.cull,selected.cull,baseline.cull/selected.cull);
    fprintf(stderr,"integrate scalar=%.2f us selected=%.2f us speedup=%.2fx\n",
            baseline.integrate,selected.integrate,baseline.integrate/selected.integrate);
    printf("zsimd_digest=%016" PRIx64 "\n",selected.digest);
    return 0;
}
