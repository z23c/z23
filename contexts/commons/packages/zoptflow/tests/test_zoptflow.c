/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zoptflow/zoptflow.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { W = 96, H = 80, N = W*H };
static double a[N], b[N], work[2*N];
static zoptflow_vector f[N], back[N];
static unsigned char mask[N];
static const zoptflow_pair images = {W,H,a,b,N};
static const zoptflow_options options = {3,5,12,1e-6};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint32_t value = (uint32_t)(int32_t)lround(x*1000);
    for (int i = 0; i < 4; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static double texture(double x, double y)
{
    return sin(0.24*x+0.07*y) + cos(0.26*y-0.09*x)
         + 0.6*sin(0.19*x-0.22*y) + 0.4*cos(0.16*x+0.25*y);
}

static void translation(double dx, double dy)
{
    for (int y = 0; y < H; ++y)
        for (int x = 0; x < W; ++x) {
            f[y*W+x] = (zoptflow_vector){NAN,NAN,NAN};
            a[y*W+x] = texture(x,y);
            b[y*W+x] = texture(x-dx,y-dy);
        }
    zoptflow_options o = options;
    if (dx > 4) o.iterations = 4;
    assert(zoptflow_lk(images,o,f,N,work,2*N));
    double error = 0;
    int count = 0;
    for (int y = 10; y < H-10; ++y)
        for (int x = 10; x < W-10; ++x) {
            zoptflow_vector v = f[y*W+x];
            assert(v.confidence >= options.min_eigenvalue);
            error += hypot(v.dx-dx,v.dy-dy);
            record(v.dx);
            record(v.dy);
            ++count;
        }
    assert(error/count < 0.05);
    o.min_eigenvalue = 1e6;
    assert(zoptflow_lk(images,o,f,N,work,2*N));
    assert(f[N/2+W/2].confidence == 0);
}

static void degenerate(void)
{
    for (int k = 0; k < 2; ++k) {
        for (int i = 0; i < N; ++i) {
            a[i] = 7 + k*(i%W);
            b[i] = a[i]-k;
        }
        assert(zoptflow_lk(images,options,f,N,work,2*N));
        for (int i = 0; i < N; ++i)
            assert(f[i].dx == 0 && f[i].dy == 0 && f[i].confidence == 0);
    }
}

/* For the two steps, only four columns have a nonzero derivative. */
static double step_energy(int side)
{
    double sum = 0;
    for (int i = 0; i < side*side; ++i) {
        int x = i%side;
        double u = f[i].dx;
        if (x == 2 || x == 3 || x == side-4 || x == side-3)
            sum += (u-0.5)*(u-0.5);
        if (x) sum += (u-f[i-1].dx)*(u-f[i-1].dx);
        if (i >= side) sum += (u-f[i-side].dx)*(u-f[i-side].dx);
    }
    return 0.25*sum;
}

static void propagation(void)
{
    enum { S = 21, M = S*S };
    zoptflow_pair p = {S,S,a,b,M};
    memset(f,0,sizeof f);
    for (int i = 0; i < M; ++i) {
        int x = i%S;
        a[i] = (x >= 3) + (x >= S-3);
        b[i] = a[i] - 0.25*(x == 2 || x == 3 || x == S-4 || x == S-3);
    }
    double energy;
    assert(zoptflow_hs(p,0.5,0,f,M,&energy));
    assert(energy == 4*S*0.25*0.25);
    for (int k = 0; k < 400; ++k) {
        double previous = energy;
        assert(zoptflow_hs(p,0.5,1,f,M,&energy));
        assert(energy <= previous);
        assert(fabs(energy-step_energy(S)) < 1e-12);
        if (!k) assert(f[M/2].dx < 0.01);
    }
    assert(energy < 1e-5);
    for (int i = 0; i < M; ++i) {
        assert(fabs(f[i].dx-0.5) < 0.002 && f[i].dy == 0);
        record(f[i].dx);
    }
}

static void occlusion(void)
{
    for (int i = 0; i < N; ++i) {
        f[i] = (zoptflow_vector){1.5,0,1};
        back[i] = (zoptflow_vector){i%W >= 32 && i%W < 40 ? 0 : -1.5,0,1};
    }
    assert(zoptflow_check(W,H,f,back,N,0.5,mask,N));
    for (int i = 0; i < N; ++i) {
        int x = i%W;
        assert(mask[i] == ((x >= 30 && x < 39) || x >= W-2));
        record(mask[i]);
    }
    assert(zoptflow_check(W,H,back,f,N,0.5,mask,N));
    for (int i = 0; i < N; ++i) {
        int x = i%W;
        assert(mask[i] == (x < 2 || (x >= 32 && x < 40)));
    }
}

static void missing(void)
{
    f[0].confidence = 0;
    back[9].confidence = 0;
    assert(zoptflow_check(W,H,f,back,N,0.5,mask,N));
    assert(mask[0] && !mask[1]);
    assert(!mask[6] && mask[7] && mask[8] && !mask[9]);
}

static void bad_lk(void)
{
    zoptflow_pair p = images;
    assert(zoptflow_workspace(INT_MAX,INT_MAX) == 0);
    assert(zoptflow_workspace(W,H) == 2*N);
    zoptflow_options o = options;
    o.levels = 20;
    assert(!zoptflow_lk(p,o,f,N,work,2*N));
    o = options;
    o.min_eigenvalue = NAN;
    assert(!zoptflow_lk(p,o,f,N,work,2*N));
    assert(!zoptflow_lk(p,options,NULL,N,work,2*N));
    assert(!zoptflow_lk(p,options,f,N,work,2*N-1));
    assert(!zoptflow_lk(p,options,f,N-1,work,2*N));
    assert(!zoptflow_lk(p,options,f,N,a+1,2*N));
    p.capacity--;
    assert(!zoptflow_lk(p,options,f,N,work,2*N));
    p = images;
    p.first = NULL;
    assert(!zoptflow_lk(p,options,f,N,work,2*N));
    p = images;
    p.width = INT_MAX;
    assert(!zoptflow_lk(p,options,f,N,work,2*N));
    a[0] = NAN;
    assert(!zoptflow_lk(images,options,f,N,work,2*N));
    a[0] = 0;
}

static void bad_fields(void)
{
    double e;
    assert(!zoptflow_hs(images,0,1,f,N,&e));
    assert(!zoptflow_hs(images,NAN,1,f,N,&e));
    assert(!zoptflow_hs(images,1,1,f,N,NULL));
    assert(!zoptflow_hs(images,1,1,f,N,&f[1].dx));
    assert(!zoptflow_check(W,H,f,back,N,NAN,mask,N));
    assert(!zoptflow_check(W,H,f,back,N,1,mask,N-1));
    assert(!zoptflow_check(W,H,f,f,N,1,mask,N));
    assert(!zoptflow_check(W,H,NULL,back,N,1,mask,N));
    f[N-1].dy = NAN;
    assert(!zoptflow_check(W,H,f,back,N,1,mask,N));
    assert(!zoptflow_hs(images,1,1,f,N,&e));
}

int main(void)
{
    translation(1.35,-0.75);
    translation(4.5,0);
    degenerate();
    propagation();
    occlusion();
    missing();
    bad_lk();
    bad_fields();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
