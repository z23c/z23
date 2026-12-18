/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zssao/zssao.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { width = 9, count = 81, center = 40 };
static double depth[count], light[count], tmp[count], out[count];
static zssao_vec normal[count], bent[count];
static const zssao_vec front = {0,0,1};
static const zssao_view view = {width,width,count,depth,normal};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    assert(isfinite(x) && fabs(x) <= 1.000001);
    uint64_t q = (uint64_t)llround((x+1)*1e9);
    for (unsigned i = 0; i < 4; ++i) {
        digest = (digest ^ (uint8_t)q)*UINT64_C(1099511628211);
        q >>= 8;
    }
}

static void plane(void)
{
    for (int i = 0; i < count; ++i) {
        depth[i] = 8;
        normal[i] = front;
    }
    assert(zssao_compute(view,1,4,16,light,bent,count));
    for (int i = 0; i < count; ++i) {
        assert(fabs(light[i]-1) < 1e-6);
        assert(hypot(bent[i].x,bent[i].y) < 1e-12);
        assert(fabs(bent[i].z-1) < 1e-12);
        record(light[i]);
    }
}

static void corner(void)
{
    double t = sqrt(0.5);
    for (int i = 0; i < count; ++i) {
        int x = i%width - 4;
        depth[i] = 8 - fabs((double)x);
        normal[i] = (zssao_vec){x > 0 ? -t : t,0,t};
    }
    assert(zssao_compute(view,1,4,128,light,bent,count));
    zssao_vec n = bent[center];
    assert(fabs(light[center]-0.5) < 1e-6);
    assert(fabs(n.x) < 1e-10 && fabs(n.y) < 1e-10 && fabs(n.z-1) < 1e-10);
    assert(fabs(t*n.x+t*n.z-t) < 1e-10);
    record(light[center]);
    record(n.z);
    /* Unequal horizons on a front-facing floor. */
    for (int i = 0; i < count; ++i) {
        depth[i] = i%width < 4 ? 1 : 8;
        normal[i] = front;
    }
    assert(zssao_compute(view,0.0001,4,256,light,bent,count));
    assert(fabs(light[center]-0.5) < 0.01);
    assert(fabs(bent[center].x-t) < 0.01 && fabs(bent[center].z-t) < 0.01);
    record(bent[center].x);
}

static void cavity(void)
{
    for (int i = 0; i < count; ++i) {
        depth[i] = i == center ? 100 : 1;
        normal[i] = front;
    }
    assert(zssao_compute(view,1,4,64,light,bent,count));
    double v = light[center];
    assert(v > 0 && v < 0.0002);
    assert(zssao_bounce(v,0) == v);
    assert(zssao_bounce(v,0.01) > v);
    assert(zssao_bounce(v,0.8) > zssao_bounce(v,0.4));
    assert(zssao_bounce(0,1) == 0 && zssao_bounce(1,1) == 1);
    double expected = ((1.708*0.5 - 4.1534)*0.5 + 3.4455)*0.5;
    assert(fabs(zssao_bounce(0.5,1)-expected) < 1e-12);
    record(v);
    record(zssao_bounce(v,0.8));
}

static void edges(bool by_depth)
{
    for (int i = 0; i < count; ++i) {
        bool high = by_depth ? i%width >= 4 : i/width >= 4;
        depth[i] = high && by_depth ? 5 : 1;
        normal[i] = high && !by_depth ? (zssao_vec){1,0,0} : front;
        light[i] = (high ? 0.8 : 0.2) + (i%2 ? 0.1 : -0.1);
    }
    assert(zssao_filter(view,light,tmp,out,count,2,1,0.1,0.1));
    for (int i = 0; i < count; ++i) {
        bool high = by_depth ? i%width >= 4 : i/width >= 4;
        assert(fabs(out[i] - (high ? 0.8 : 0.2)) < 0.03);
        record(out[i]);
    }
}

static void guards(void)
{
    zssao_view bad = view;
    bad.depth = NULL;
    assert(!zssao_compute(bad,1,1,4,light,bent,count));
    bad = view;
    bad.width = SIZE_MAX;
    assert(!zssao_filter(bad,light,tmp,out,count,2,1,1,1));
    bad = view;
    bad.capacity--;
    assert(!zssao_compute(bad,1,1,4,light,bent,count));
    assert(!zssao_compute(view,1,1,4,light,NULL,count));
    assert(!zssao_compute(view,1,1,4,depth,bent,count));
    assert(!zssao_compute(view,NAN,1,4,light,bent,count));
    assert(!zssao_filter(view,light,tmp,tmp+1,count,2,1,1,1));
    assert(!zssao_filter(view,light,tmp,out,count-1,2,1,1,1));
    assert(!zssao_filter(view,NULL,tmp,out,count,2,1,1,1));
    assert(!zssao_filter(view,light,tmp,out,count,2,1,NAN,1));
    assert(isnan(zssao_bounce(0,NAN)));
    normal[0].x = NAN;
    assert(!zssao_compute(view,1,1,4,light,bent,count));
    normal[0] = front;
    light[0] = NAN;
    assert(!zssao_filter(view,light,tmp,out,count,2,1,1,1));
    depth[0] = NAN;
    assert(!zssao_compute(view,1,1,4,light,bent,count));
}

int main(void)
{
    plane();
    corner();
    cavity();
    edges(true);
    edges(false);
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
