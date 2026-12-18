/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoronoifrac/zvoronoifrac.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zvf_shard out[ZVF_SITES];
static const zvf_body block = {.low={-2,1,2},.high={1,5,7}};
static const zvf_vec sites[] = {
    {-1.1,2.2,3.7},{0.4,4.4,6.1},{-.8,2.9,6.3},{.3,1.4,4.2},
    {-1.7,3.8,4.9},{-.2,3.3,2.2},{.6,4.1,3.7},{-.1,2.1,5.5},
    {-1.9,1.4,2.3},{.8,2.6,6.7},{-.4,4.8,5.9},{-.7,3.2,5.2},
    {-1.3,4.2,2.6},{.7,1.8,2.7},{-.4,1.3,6.8},{-1.5,2.2,4.2}
};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t bits = (uint64_t)llround(x*1e7);
    for (int i=0; i<8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void tensor(const zvf_shard *s, const double d[3], double sum[3][3])
{
    const double (*a)[3] = s->inertia;
    double x = a[0][0], y = a[1][1], z = a[2][2];
    double u = a[0][1], v = a[0][2], w = a[1][2];
    assert(x>0 && x*y>u*u);
    assert(x*y*z+2*u*v*w-x*w*w-y*v*v-z*u*u>0);
    double r2 = d[0]*d[0]+d[1]*d[1]+d[2]*d[2];
    for (int i=0; i<3; ++i)
        for (int j=0; j<3; ++j) {
            assert(a[i][j]==a[j][i]);
            sum[i][j] += a[i][j]+s->volume*((i==j ? r2:0)-d[i]*d[j]);
            record(a[i][j]);
        }
}

static void conservation(size_t n)
{
    assert(zvf_fracture(&block,sites,n,out,ZVF_SITES));
    double volume = 0, moment[3] = {0}, sum[3][3] = {0};
    const double expected[] = {205,170,125};
    for (size_t k=0; k<n; ++k) {
        const zvf_shard *s = &out[k];
        assert(s->volume>0);
        volume += s->volume;
        record(s->volume);
        double d[] = {s->centroid.x+.5,s->centroid.y-3,s->centroid.z-4.5};
        for (int i=0; i<3; ++i) moment[i] += s->volume*d[i];
        tensor(s,d,sum);
        for (size_t j=0; j<n; ++j) {
            assert(s->area[j]>=0 && s->area[j]==out[j].area[k]);
            record(s->area[j]);
        }
    }
    assert(fabs(volume-60)<1e-11);
    for (int i=0; i<3; ++i) {
        assert(fabs(moment[i]/volume)<1e-11);
        for (int j=0; j<3; ++j)
            assert(fabs(sum[i][j]-(i==j ? expected[i]:0))<1e-10);
    }
}

static void analytic(void)
{
    zvf_body b = {.high={1,1,1}};
    zvf_vec p[8];
    for (int i=0; i<8; ++i)
        p[i] = (zvf_vec){i&1 ? .75:.25,i&2 ? .75:.25,i&4 ? .75:.25};
    assert(zvf_fracture(&b,p,8,out,8));
    for (int i=0; i<8; ++i) {
        assert(fabs(out[i].volume-.125)<1e-14);
        assert(out[i].count==6);
        for (int j=0; j<8; ++j) {
            int m = i^j;
            assert(out[i].area[j]==((m==1 || m==2 || m==4) ? .25:0));
        }
    }
    b.count = 1;
    b.cuts[0] = (zvf_plane){{1,0,0},{1,1,1}};
    assert(zvf_fracture(&b,p,1,out,1));
    assert(fabs(out->volume-1.0/6)<1e-14);
    assert(fabs(out->centroid.x-.25)<1e-14);
    assert(fabs(out->inertia[0][0]-1.0/80)<1e-14);
    assert(fabs(out->inertia[1][2]-1.0/480)<1e-14);
}

static void impact(void)
{
    zvf_vec p[16], q[16], c = {0,2,3};
    assert(!zvf_seed(&block,c,1,2,3,11,p,16));
    assert(!zvf_seed(&block,c,1,2,1,11,NULL,16));
    assert(!zvf_seed(&block,c,NAN,2,1,11,p,16));
    assert(!zvf_seed(&block,c,1,2,1,11,p,SIZE_MAX));
    assert(zvf_seed(&block,c,1,2,1,11,p,16)==16);
    assert(zvf_seed(&block,c,1,2,1,11,q,16)==16);
    for (int i=0; i<16; ++i) {
        double x = p[i].x, y = p[i].y-2, z = p[i].z-3;
        assert(x*x+y*y+z*z<=.25);
        assert(x==q[i].x && p[i].y==q[i].y && p[i].z==q[i].z);
        record(x);
    }
    assert(zvf_fracture(&block,p,16,out,16));
}

static void guards(void)
{
    zvf_body b = block;
    zvf_vec p[2] = {sites[0],sites[0]};
    assert(!zvf_fracture(NULL,p,1,out,1));
    assert(!zvf_fracture(&b,NULL,1,out,1));
    assert(!zvf_fracture(&b,p,1,NULL,1));
    assert(!zvf_fracture(&b,p,2,out,1));
    assert(!zvf_fracture(&b,p,SIZE_MAX,out,SIZE_MAX));
    assert(!zvf_fracture(&b,p,1,out,SIZE_MAX));
    assert(!zvf_fracture(&b,&out->centroid,1,out,1));
    assert(!zvf_seed(&b,p[0],1,1,0,0,&b.low,1));
    assert(!zvf_fracture(&b,p,2,out,2));
    p[1].z = NAN;
    assert(!zvf_fracture(&b,p,2,out,2));
    b.high.x = 1e300;
    assert(!zvf_fracture(&b,p,1,out,1));
}

int main(void)
{
    conservation(2);
    conservation(8);
    conservation(16);
    analytic();
    impact();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
