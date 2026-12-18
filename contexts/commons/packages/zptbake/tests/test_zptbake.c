/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zptbake/zptbake.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const zpt_triangle small[]={
    {.p={{-1,-1,0},{1,-1,0},{-1,1,0}},.uv2={{0,0},{1,0},{0,1}},.rho=.8},
    {.p={{-.1,-.1,1},{.1,-.1,1},{-.1,.1,1}},.emission=10},
    {.p={{.1,.1,1},{-.1,.1,1},{.1,-.1,1}},.emission=10}
};

static double estimate(const zpt_triangle *mesh, size_t n, uint32_t seed,
                       uint32_t count, bool nee)
{
    zpt_texel c;
    zpt_job j={1,1,0,0,1,1,0,count,seed,nee};
    assert(zptbake(mesh,n,j,&c,1));
    assert(c.samples==count);
    return c.sum/count;
}

static double furnace(void)
{
    const zpt_vec p[]={{-1,-1,0},{1,-1,0},{1,1,0},{-1,1,0},
                       {-1,-1,2},{1,-1,2},{1,1,2},{-1,1,2}};
    const int faces[][4]={{0,1,2,3},{4,7,6,5},{0,4,5,1},
                          {1,5,6,2},{2,6,7,3},{3,7,4,0}};
    zpt_triangle box[12];
    for (int i=0; i<6; ++i) {
        const int *f=faces[i];
        for (int k=0; k<2; ++k)
            box[2*i+k]=(zpt_triangle){.p={p[f[0]],p[f[k+1]],p[f[k+2]]},
                                      .emission=2,.rho=.7};
    }
    box[0].uv2[1]=(zpt_uv){1,0};
    box[0].uv2[2]=(zpt_uv){1,1};
    double value=estimate(box,12,123,16384,true);
    assert(fabs(value/(2/(1-.7))-1)<.02);
    return value;
}

typedef struct { double mean, variance; } Stats;
static Stats measure(bool nee)
{
    double sum=0, square=0;
    for (uint32_t seed=0; seed<256; ++seed) {
        double v=estimate(small,3,seed,1024,nee);
        sum+=v;
        square+=v*v;
    }
    double m=sum/256;
    return (Stats){m,square/256-m*m};
}

static double compare(void)
{
    Stats mis=measure(true), bsdf=measure(false);
    assert(fabs(mis.mean/bsdf.mean-1)<.02);
    assert(mis.variance>0 && bsdf.variance>5*mis.variance);
    assert(mis.mean>.097 && mis.mean<.102);
    zpt_triangle blocked[4]={small[0],small[1],small[2],
        {.p={{-1,-1,.5},{1,-1,.5},{0,1,.5}}}};
    assert(estimate(blocked,4,0,256,true)==0);
    return mis.mean;
}

static uint64_t tiled(void)
{
    zpt_texel a[64], b[64];
    zpt_job j={8,8,0,0,8,8,0,97,19,true};
    assert(zptbake(small,3,j,a,64));
    j.w=j.h=4;
    for (j.y=0; j.y<8; j.y+=4)
        for (j.x=0; j.x<8; j.x+=4) {
            j.first=0;
            j.count=31;
            assert(zptbake(small,3,j,b,64));
            j.first=31;
            j.count=66;
            assert(zptbake(small,3,j,b,64));
        }
    assert(a[0].position.x==-.875 && a[0].position.y==-.875);
    assert(a[0].normal.z==1 && a[63].samples==0);
    uint64_t digest=UINT64_C(14695981039346656037);
    for (int i=0; i<64; ++i) {
        assert(!memcmp(&a[i].sum,&b[i].sum,sizeof(double)));
        assert(!memcmp(&a[i].correction,&b[i].correction,sizeof(double)));
        assert(a[i].samples==b[i].samples);
        digest=(digest^(uint64_t)(a[i].sum*1e8))*UINT64_C(1099511628211);
    }
    return digest;
}

static void dilation(void)
{
    zpt_texel a[25]={0};
    a[12]=(zpt_texel){.samples=4,.sum=7,.normal={0,1,0}};
    zpt_texel original=a[12];
    assert(zptbake_dilate(a,25,5,5,1));
    assert(!memcmp(&original,&a[12],sizeof original));
    for (int i=0; i<25; ++i) {
        if (i==12) continue;
        if (i%5>=1 && i%5<=3 && i/5>=1 && i/5<=3)
            assert(a[i].gutter==1 && a[i].sum==7 && a[i].samples==4);
        else assert(!a[i].samples);
    }
    assert(!zptbake_dilate(a,25,5,5,1));
    zpt_texel b[25]={0};
    b[12]=original;
    assert(zptbake_dilate(b,25,5,5,2));
    assert(b[0].gutter==2 && b[24].sum==7);
}

static void guards(void)
{
    zpt_texel a={.sum=42};
    zpt_job j={1,1,0,0,1,1,0,1,0,true};
    zpt_triangle t=small[0];
    assert(!zptbake(NULL,1,j,&a,1));
    assert(!zptbake(&t,1,j,NULL,1));
    assert(!zptbake(&t,1,j,(zpt_texel *)&t,1));
    assert(!zptbake(&t,SIZE_MAX,j,&a,1));
    assert(!zptbake(&t,1,j,&a,0));
    assert(!zptbake_dilate(NULL,1,1,1,1));
    assert(!zptbake_dilate(&a,1,SIZE_MAX,2,1));
    t.uv2[0].v=NAN;
    assert(!zptbake(&t,1,j,&a,1));
    t=small[0];
    t.p[0].x=NAN;
    assert(!zptbake(&t,1,j,&a,1));
    t=small[0];
    t.rho=NAN;
    assert(!zptbake(&t,1,j,&a,1));
    j.first=UINT32_MAX;
    assert(!zptbake(small,3,j,&a,1));
    j.first=1;
    assert(!zptbake(small,3,j,&a,1));
    assert(a.sum==42);
    a.sum=NAN;
    assert(!zptbake_dilate(&a,1,1,1,1));
}

int main(void)
{
    guards();
    dilation();
    uint64_t digest=tiled();
    digest^=(uint64_t)(furnace()*1e8);
    digest^=(uint64_t)(compare()*1e10);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
