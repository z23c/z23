/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbloom/zbloom.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zbloom_plane plane;
static uint64_t digest = UINT64_C(14695981039346656037);

static double energy(plane p)
{
    double sum = 0;
    for (size_t i = 0; i < p.width*p.height; ++i) {
        double v = p.data[i];
        assert(v >= 0 && v < 1e6);
        sum += v;
        uint64_t q = (uint64_t)(v*1e8 + .5);
        for (unsigned j = 0; j < 8; ++j) {
            digest = (digest ^ (q & 255)) * UINT64_C(1099511628211);
            q >>= 8;
        }
    }
    return sum;
}

static void flat(void)
{
    double a[64], b[16], work[21];
    plane f = {a,8,8,64}, c = {b,4,4,16};
    for (int i = 0; i < 64; ++i) a[i] = 37.125;
    for (int k = 0; k < 2; ++k) {
        assert(zbloom_down(f,c,k));
        for (int i = 0; i < 16; ++i) assert(fabs(b[i]-37.125) < 1e-12);
        assert(zbloom_up(c,f,1));
        assert(zbloom_chain(f,work,21,3,.7,k));
        for (int i = 0; i < 64; ++i) assert(fabs(a[i]-37.125) < 1e-12);
        energy(f);
    }
}

static void impulse(void)
{
    double a[64] = {1}, b[16];
    plane f = {a,8,8,64}, c = {b,4,4,16};
    assert(zbloom_down(f,c,false));
    assert(b[0] == .0625 && b[1] == .015625 && b[15] == .0390625);
    assert(energy(c) == .25);
    for (int i = 0; i < 16; ++i) b[i] = i == 0;
    assert(zbloom_up(c,f,1));
    assert(a[0] == .4375*.4375 && energy(f) == 4);
    for (int k = 0; k < 4; ++k) {
        for (int i = 0; i < 64; ++i) a[i] = i == 36+k%2+8*(k/2) ? 10000 : 0;
        assert(zbloom_down(f,c,false));
        double sum = energy(c), peak = b[10];
        assert(zbloom_down(f,c,true));
        assert(energy(c) < sum/100 && b[10] < peak/100);
    }
}

static void conservation(void)
{
    double a[128], work[42];
    plane p = {a,16,8,128};
    for (int k = 0; k < 2; ++k) {
        for (int j = 0; j <= 4; ++j) {
            for (int i = 0; i < 128; ++i) a[i] = (13*i+5)%47;
            double before = energy(p);
            assert(zbloom_chain(p,work,42,3,.25*j,k));
            double after = energy(p);
            assert(after <= before);
            if (!k || !j) assert(after == before);
            if (!j) assert(a[0] == 5);
        }
    }
}

static double curve(double x)
{
    double y;
    assert(zbloom_bright((plane){&x,1,1,1},(plane){&y,1,1,1},4,2));
    return y;
}

static void knee(void)
{
    assert(curve(1) == 0 && curve(4) == .5 && curve(10) == 6);
    double h = 1e-6;
    for (int k = 0; k <= 1; ++k) {
        double x = 2+4*k, y = curve(x);
        assert(y == 2*k);
        assert(fabs(curve(x-h)-y) < 2*h && fabs(curve(x+h)-y) < 2*h);
        assert(fabs((y-curve(x-h))/h-k) < 2e-7);
        assert(fabs((curve(x+h)-y)/h-k) < 2e-7);
    }
}

static void hard_threshold(void)
{
    double a[4] = {0,3,4,7}, b[4], out = 1;
    plane p = {a,2,2,4}, q = {b,2,2,4};
    assert(zbloom_bright(p,q,4,0));
    assert(b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 3);
    assert(zbloom_bright(p,q,7,0));
    assert(zbloom_down(q,(plane){&out,1,1,1},true));
    assert(out == 0);
}

static void triangle(void)
{
    double a[3];
    zbloom_lens lens = {.blades=3, .scale=2};
    assert(zbloom_glare((plane){a,3,1,3},lens,0));
    /* With u = 2(x+1)/3, the normalized slice density is 2u on [0,1].
       Integrating 2u exp(3iu) gives |F|² = 4((cos 3-1)²+(3-sin 3)²)/81. */
    assert(fabs(a[2]/a[1] - .5991735775230462) < 1e-12);
}

static void optics(void)
{
    double a[81];
    plane p = {a,9,9,81};
    zbloom_lens l = {.scale=1};
    assert(zbloom_glare(p,l,0));
    assert(fabs(energy(p)-1) < 1e-12);
    assert(fabs(a[41]/a[40]-4*.4400505857449335*.4400505857449335) < 1e-12);
    assert(fabs(a[41]-a[49]) < 1e-12);
    l.scale = 5;
    assert(zbloom_glare(p,l,0));
    double far = .06683312417585005 / 10;
    assert(fabs(a[44]/a[40] - far*far) < 1e-15);
    l.scale = 1;
    l.blades = 4;
    assert(zbloom_glare(p,l,0));
    double t = 1/sqrt(2);
    assert(fabs(a[41]/a[40] - sin(t)*sin(t)/(t*t)) < 1e-12);
    l.ghost_x = 2;
    l.dispersion = .5;
    for (int c = -1; c <= 1; ++c) {
        assert(zbloom_glare(p,l,c));
        assert(fabs(energy(p)-1) < 1e-12);
        for (int i = 0; i < 81; ++i) assert(a[i] <= a[42+c]);
    }
    l.blades = 2;
    assert(!zbloom_glare(p,l,0));
    l.blades = 5;
    l.scale = NAN;
    assert(!zbloom_glare(p,l,0));
}

static void guards(void)
{
    double a[16] = {1}, b[16] = {};
    plane p = {a,4,4,16}, q = {b,2,2,4};
    assert(!zbloom_down(p,(plane){NULL,2,2,4},false));
    assert(!zbloom_down(p,(plane){a+1,2,2,4},false));
    assert(!zbloom_down(p,(plane){b,2,2,3},false));
    assert(!zbloom_down((plane){a,SIZE_MAX,2,SIZE_MAX},q,false));
    assert(!zbloom_up(q,p,NAN) && !zbloom_up(q,p,1.01) && !zbloom_up(q,p,-.01));
    assert(!zbloom_bright(p,p,1,.5));
    assert(!zbloom_chain(p,b,4,2,.5,true));
    assert(!zbloom_chain(p,a+2,5,2,.5,true));
    assert(!zbloom_chain(p,b,16,64,.5,false));
    assert(!zbloom_chain(p,b,16,100,.5,false));
    assert(!zbloom_chain(p,NULL,16,1,.5,false));
    assert(a[0] == 1);
    a[1] = NAN;
    assert(!zbloom_down(p,q,false));
    a[1] = DBL_MAX;
    assert(!zbloom_up(q,p,.5));
}

int main(void)
{
    flat();
    impulse();
    conservation();
    knee();
    hard_threshold();
    triangle();
    optics();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
