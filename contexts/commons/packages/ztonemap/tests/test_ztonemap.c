/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztonemap/ztonemap.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double v)
{
    assert(isfinite(v) && fabs(v) < 1e10);
    digest = (digest ^ (uint64_t)llround(v*1e6))*UINT64_C(1099511628211);
}

static void near(ztm_rgb x, ztm_rgb y, double error)
{
    assert(fabs(x.r-y.r) < error);
    assert(fabs(x.g-y.g) < error);
    assert(fabs(x.b-y.b) < error);
}

static void bounded(ztm_rgb x)
{
    assert(x.r >= 0 && x.r <= 1);
    assert(x.g >= 0 && x.g <= 1);
    assert(x.b >= 0 && x.b <= 1);
}

typedef ztm_rgb (*curve)(ztm_rgb);

static void ramp(curve f, bool strict)
{
    ztm_rgb prev = f((ztm_rgb){0});
    near(prev, (ztm_rgb){0}, 1e-15);
    for (int i = -2048; i <= 1536; ++i) {
        double x = exp2(i/128.0);
        ztm_rgb y = f((ztm_rgb){x,x,x});
        bounded(y);
        assert(y.r >= prev.r && y.g >= prev.g && y.b >= prev.b);
        if (strict) assert(y.r > prev.r && y.g > prev.g && y.b > prev.b);
        record(y.g);
        prev = y;
    }
    for (int i = -1074; i < 1024; ++i) {
        double x = exp2(i);
        bounded(f((ztm_rgb){x, 0, 0.1*x}));
    }
    bounded(f((ztm_rgb){NAN, DBL_MAX, INFINITY}));
}

static void highlights(curve f)
{
    double spread = 1;
    ztm_rgb prev = {0};
    for (int i = 4; i <= 1000; ++i) {
        ztm_rgb y = f((ztm_rgb){i,0,0});
        assert(y.r > prev.r && y.g > prev.g && y.b > prev.b);
        prev = y;
        bounded(y);
        double diff = fmax(y.r, fmax(y.g,y.b))-fmin(y.r, fmin(y.g,y.b));
        assert(diff <= spread);
        spread = diff;
    }
    assert(spread < 0.00002);
    near(f((ztm_rgb){1000,0,0}), (ztm_rgb){1,1,1}, 0.001);
    near(f((ztm_rgb){0,1000,0}), (ztm_rgb){1,1,1}, 0.001);
    near(f((ztm_rgb){0,0,1000}), (ztm_rgb){1,1,1}, 0.001);
}

static void transfer(void)
{
    assert(ztm_pq_eotf(0) == 0 && ztm_pq_eotf(1) == 10000);
    assert(fabs(ztm_pq_oetf(0)-7.309559025783966e-7) < 1e-18);
    assert(fabs(ztm_pq_oetf(100)-0.508078421517399) < 1e-13);
    assert(fabs(ztm_pq_eotf(0.5)-92.2457089940653) < 1e-10);
    assert(ztm_pq_eotf(NAN) == 0 && ztm_pq_oetf(INFINITY) == 1);
    double prev = -1;
    for (int i = 0; i <= 100000; ++i) {
        double nits = i/10.0;
        double v = ztm_pq_oetf(nits);
        assert(v > prev && v <= 1);
        assert(fabs(ztm_pq_eotf(v)-nits) < 1e-10);
        prev = v;
        record(v);
    }
    near(ztm_to_rec2020((ztm_rgb){1,0,0}),
         (ztm_rgb){0.627403895934699,0.069097289358232,0.01639143887515}, 1e-14);
}

static ztm_rgb affine(ztm_rgb x)
{
    return (ztm_rgb){0.1+2*x.g-x.b, 3*x.r+x.g/2, -x.b+x.r-0.7};
}

static void interpolation(void)
{
    ztm_rgb id[125], color[125], cross[8];
    for (int i = 0; i < 125; ++i) {
        id[i] = (ztm_rgb){(i%5)/4.0, (i/5%5)/4.0, (i/25)/4.0};
        color[i] = affine(id[i]);
    }
    for (int i = 0; i < 8; ++i)
        cross[i] = (ztm_rgb){(i&3)==3, (i&6)==6, (i&5)==5};
    for (int i = 0; i <= 4096; ++i) {
        ztm_rgb x = {i/4096.0, (i*103%4097)/4096.0, (i*571%4097)/4096.0};
        ztm_rgb y;
        assert(ztm_lut(id,125,5,x,&y));
        near(y,x,1e-12);
        assert(ztm_lut(color,125,5,x,&y));
        near(y,affine(x),1e-10);
        record(y.b);
        assert(ztm_lut(cross,8,2,x,&y));
        near(y,(ztm_rgb){fmin(x.r,x.g), fmin(x.g,x.b), fmin(x.r,x.b)},1e-12);
        near(ztm_to_srgb(ztm_to_rec2020(x)),x,1e-13);
    }
    ztm_rgb x = {0.6,0.4,0.2};
    assert(!ztm_lut(NULL,125,5,x,id));
    assert(!ztm_lut(id,125,5,x,NULL));
    assert(!ztm_lut(id,124,5,x,id));
    assert(!ztm_lut(id,SIZE_MAX,SIZE_MAX,x,id));
    assert(!ztm_lut(id,125,5,(ztm_rgb){NAN,0,0},id));
    assert(ztm_lut(id,125,5,x,&id[7]));
    near(id[7],x,1e-12);
    id[0].r = NAN;
    assert(!ztm_lut(id,125,5,(ztm_rgb){0},&x));
    assert(x.r == 0.6);
}

static void adaptation(double target);

static void exposure(void)
{
    ztm_rgb frame[100] = {0};
    for (int i = 10; i < 95; ++i) frame[i] = (ztm_rgb){1.5,1.5,1.5};
    for (int i = 95; i < 100; ++i) frame[i] = (ztm_rgb){DBL_MAX,0,0};
    ztm_histogram h;
    double target, raw;
    assert(ztm_meter(frame,100,&h));
    assert(h.bins[0] == 10 && h.bins[32] == 85 && h.bins[63] == 5);
    assert(ztm_target(&h,0.1,0.95,&target));
    assert(fabs(target-0.18/sqrt(2)) < 1e-14);
    assert(ztm_target(&h,0,1,&raw) && raw > target);
    adaptation(target);
    assert(!ztm_meter(NULL,1,&h) && !ztm_meter(frame,1,NULL));
    assert(!ztm_meter(frame,SIZE_MAX,&h));
    frame[1].b = NAN;
    assert(!ztm_meter(frame,2,&h) && h.bins[32] == 85);
    assert(!ztm_target(NULL,0,1,&raw) && !ztm_target(&h,0,1,NULL));
    assert(!ztm_target(&h,NAN,1,&raw) && !ztm_target(&h,0.9,0.1,&raw));
    h.bins[0] = SIZE_MAX;
    assert(!ztm_target(&h,0,1,&raw));
}

int main(void)
{
    ramp(ztm_agx,true);
    ramp(ztm_aces,true);
    ramp(ztm_agx_reference,false);
    ramp(ztm_aces_reference,false);
    ramp(ztm_aces_hill,false);
    near(ztm_agx_reference((ztm_rgb){0.18,0.5,0.9}),
         (ztm_rgb){0.533269369462823,0.682599681477719,0.778856717998021},1e-13);
    double mid = (1.0245786-0.000090537)/(0.983729+0.432951+0.238081);
    near(ztm_aces_hill((ztm_rgb){1,1,1}), (ztm_rgb){mid,mid,0.99999*mid},1e-14);
    highlights(ztm_agx);
    highlights(ztm_aces);
    assert(fabs(ztm_aces_reference((ztm_rgb){1,0,0}).r-2.54/3.16) < 1e-15);
    transfer();
    interpolation();
    exposure();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

static void adaptation(double target)
{
    double fast = 2, slow = target;
    for (int i = 0; i < 240; ++i) {
        double a = ztm_adapt(fast,target,0.1);
        double b = ztm_adapt(slow,2,0.1);
        assert(a <= fast && a >= target && b >= slow && b <= 2);
        if (!i) assert(fast-a > b-slow);
        fast = a;
        slow = b;
        record(a);
        record(b);
    }
    assert(fabs(fast-target) < 1e-14 && fabs(slow-2) < 1e-9);
    assert(ztm_adapt(1,2,0) == 1 && ztm_adapt(1,2,DBL_MAX) == 2);
    assert(ztm_adapt(1,NAN,1) == 0);
}
