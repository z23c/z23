/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbilateral/zbilateral.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { side = 32, pixels = side*side };
static zb_sample input[pixels];
static zb_vec truth[pixels];
static zb_pixel a[pixels], b[pixels];
static const zb_vec up = {0,1,0}, right = {1,0,0};

static zb_vec gray(double x)
{
    return (zb_vec){x,x,x};
}

static void close_rgb(zb_vec v, zb_vec w, double tol)
{
    assert(fabs(v.x-w.x) < tol);
    assert(fabs(v.y-w.y) < tol);
    assert(fabs(v.z-w.z) < tol);
}

static void flat(void)
{
    for (size_t i = 0; i < pixels; ++i) {
        truth[i] = (zb_vec){17.125,4.3,0.012};
        input[i] = (zb_sample){truth[i],{0.6,0,0.8},7.125,0,0};
    }
}

static void constant(void)
{
    flat();
    zb_config c = zb_defaults(side,side);
    for (c.levels = 0; c.levels <= 5; ++c.levels) {
        assert(zb_filter(c,pixels,input,NULL,a));
        for (size_t i = 0; i < pixels; ++i) {
            zb_band v = a[i].band[c.levels%2];
            close_rgb(v.rgb,truth[i],1e-12);
            assert(v.variance == 0);
        }
    }
}

static uint64_t noise(void)
{
    zb_config c = zb_defaults(side,side);
    flat();
    for (size_t i = 0; i < pixels; ++i) {
        truth[i] = gray(8);
        input[i].rgb = gray((i+i/side)%2 ? 9 : 7);
    }
    zb_metrics m, repeat;
    assert(zb_filter(c,pixels,input,NULL,a));
    assert(zb_measure(c,pixels,input,a,truth,&m));
    assert(fabs(m.input_variance-1) < 1e-12);
    assert(m.output_variance < m.input_variance/10);
    assert(m.rmse < 0.1);
    assert(zb_filter(c,pixels,input,NULL,b));
    assert(zb_measure(c,pixels,input,b,truth,&repeat));
    assert(repeat.digest == m.digest);
    b[0].band[1].rgb.x += 1;
    assert(zb_measure(c,pixels,input,b,truth,&repeat));
    assert(repeat.digest != m.digest);
    return m.digest;
}

static void corner(void)
{
    for (size_t i = 0; i < pixels; ++i) {
        bool wall = i%side >= side/2;
        truth[i] = wall ? (zb_vec){0,0.2126,0} : (zb_vec){0.7152,0,0};
        input[i] = (zb_sample){truth[i],wall ? right : up,wall ? 5 : 1,0,0};
    }
    zb_config c = zb_defaults(side,side);
    for (int k = 0; k < 3; ++k) {
        assert(zb_filter(c,pixels,input,NULL,a));
        for (size_t i = 0; i < pixels; ++i) {
            close_rgb(a[i].band[1].rgb,truth[i],1e-6);
            input[i].depth = k == 0 || i%side < side/2 ? 1 : 5;
            if (k == 1) input[i].normal = up;
        }
    }
}

static void history(void)
{
    zb_config c = zb_defaults(2,1);
    c.levels = 0;
    zb_pixel *prev = NULL, *out = a;
    double last = 2;
    for (int n = 1; n <= 8; ++n) {
        for (int i = 0; i < 2; ++i) {
            double d = n == 1 ? (i ? 1 : -1) : 0;
            input[i] = (zb_sample){gray(4+d),up,2,0,0};
            truth[i] = gray(4);
        }
        assert(zb_filter(c,2,input,prev,out));
        zb_metrics m;
        assert(zb_measure(c,2,input,out,truth,&m));
        assert(m.output_variance < last);
        assert(fabs(m.output_variance-1.0/(n*n)) < 1e-12);
        last = m.output_variance;
        assert(out[0].count == (unsigned)n);
        assert(fabs(out[0].mu1-(4-1.0/n)) < 1e-12);
        assert(fabs(out[0].mu2-(16-7.0/n)) < 1e-12);
        double t = (n-1.0)/(n*n);
        double expected = n >= 4 ? t : ((4-n)*last+(n-1)*t)/3;
        assert(fabs(out[0].band[0].variance-expected) < 1e-12);
        prev = out;
        out = out == a ? b : a;
    }
    input[0].dx = 1;
    input[1].dx = 1;
    assert(zb_filter(c,2,input,prev,out));
    close_rgb(out[0].mean,gray(4+1.0/9),1e-12);
    assert(out[1].count == 1);
    input[0] = (zb_sample){gray(21),up,5,0,0};
    input[1] = (zb_sample){gray(12),right,2,0,0};
    c.levels = 5;
    assert(zb_filter(c,2,input,prev,out));
    for (int i = 0; i < 2; ++i) {
        assert(out[i].count == 1);
        close_rgb(out[i].band[1].rgb,input[i].rgb,1e-12);
        assert(fabs(out[i].mu2-input[i].rgb.x*input[i].rgb.x) < 1e-12);
    }
}

static void propagation(void)
{
    zb_config c = zb_defaults(2,1);
    c.levels = 1;
    for (int i = 0; i < 2; ++i) {
        input[i] = (zb_sample){gray(4),up,2,0,0};
        a[i] = (zb_pixel){.mean=gray(4), .normal=up, .depth=2,
                          .mu1=4, .mu2=17, .count=3};
    }
    assert(zb_filter(c,2,input,a,b));
    assert(fabs(b[0].band[0].variance-0.75) < 1e-12);
    assert(fabs(b[0].band[1].variance-0.75*(36+16)/100) < 1e-12);
}

static void guards(void)
{
    flat();
    zb_config c = zb_defaults(2,1);
    assert(!zb_filter(zb_defaults(0,1),2,input,NULL,a));
    assert(!zb_filter(zb_defaults(SIZE_MAX,2),SIZE_MAX,input,NULL,a));
    assert(!zb_filter(c,1,input,NULL,a));
    assert(!zb_filter(c,2,NULL,NULL,a));
    assert(!zb_filter(c,2,input,NULL,NULL));
    assert(!zb_filter(c,2,input,a,a));
    assert(!zb_filter(c,2,input,a,a+1));
    assert(!zb_filter(c,2,input,NULL,(void *)input));
    input[1].dx = NAN;
    assert(!zb_filter(c,2,input,NULL,a));
    input[1].dx = 0;
    input[1].rgb.z = INFINITY;
    assert(!zb_filter(c,2,input,NULL,a));
    flat();
    assert(zb_filter(c,2,input,NULL,a));
    a[1].mu2 = NAN;
    assert(!zb_filter(c,2,input,a,b));
    assert(!zb_measure(c,2,input,a,truth,NULL));
    assert(!zb_measure(c,2,input,a,truth,(void *)a));
    c.phi_z = INFINITY;
    assert(!zb_filter(c,2,input,NULL,a));
    c = zb_defaults(1,1);
    c.levels = 6;
    assert(!zb_filter(c,2,input,NULL,a));
}

int main(void)
{
    constant();
    corner();
    history();
    propagation();
    guards();
    printf("%016" PRIx64 "\n",noise());
    return 0;
}
