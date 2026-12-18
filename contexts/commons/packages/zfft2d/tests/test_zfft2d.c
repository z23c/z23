/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfft2d/zfft2d.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef zfft2d_complex pair;
enum { cap = 64*64 };
static pair a[cap], b[cap], c[cap];
static zfft2d_sample surface[cap];
static const double tau = 6.28318530717958647693;

static double energy(const pair *v, size_t count)
{
    double sum = 0;
    for (size_t i = 0; i < count; ++i) sum += v[i].re*v[i].re + v[i].im*v[i].im;
    return sum;
}

static void close_pair(pair p, pair q)
{
    assert(hypot(p.re-q.re,p.im-q.im) < 1e-12);
}

static void transforms(size_t n, bool square)
{
    size_t count = square ? n*n : n;
    for (size_t i = 0; i < count; ++i)
        a[i] = b[i] = (pair){sin(i*0.71)/n,cos(i*0.17)/n};
    bool (*fft)(pair *,size_t,size_t,bool) = square ? zfft2d_fft2 : zfft2d_fft;
    assert(fft(a,count,n,false));
    assert(fabs(energy(a,count)/count-energy(b,count)) < 1e-12);
    pair roots[64];
    for (size_t i = 0; i < n; ++i)
        roots[i] = (pair){cos(tau*i/n),-sin(tau*i/n)};
    for (size_t k = 0; k < count; ++k) {
        pair sum = {0,0};
        for (size_t i = 0; i < count; ++i) {
            pair w = roots[((k%n)*(i%n)+(k/n)*(i/n))%n];
            sum.re += b[i].re*w.re - b[i].im*w.im;
            sum.im += b[i].im*w.re + b[i].re*w.im;
        }
        close_pair(a[k],sum);
    }
    assert(fft(a,count,n,true));
    for (size_t i = 0; i < count; ++i) close_pair(a[i],b[i]);
}

static void convolution(void)
{
    enum { n = 8 };
    for (size_t i = 0; i < n*n; ++i) {
        a[i] = (pair){sin(i),cos(i)};
        b[i] = (pair){cos(2*i),sin(3*i)};
    }
    for (size_t i = 0; i < n*n; ++i) {
        c[i] = (pair){0,0};
        for (size_t j = 0; j < n*n; ++j) {
            pair v = b[(i+n-j)%n+n*((i/n+n-j/n)%n)];
            c[i].re += a[j].re*v.re-a[j].im*v.im;
            c[i].im += a[j].im*v.re+a[j].re*v.im;
        }
    }
    assert(zfft2d_convolve(a,b,n*n,n));
    for (size_t i = 0; i < n*n; ++i) close_pair(a[i],c[i]);
}

static void traveling(double time)
{
    enum { n = 16, count = n*n };
    double g = 9.81, k = sqrt(5), speed = sqrt(g/k);
    memset(a,0,sizeof a);
    a[2*n+1].re = count/2;
    assert(zfft2d_evolve(a,b,count,n,tau,g,time));
    assert(zfft2d_surface(b,c,surface,count,n,tau,-1));
    for (size_t i = 0; i < count; ++i) {
        double phase = tau*((i%n)+2*(i/n))/n + k*speed*time;
        double u = cos(phase), v = sin(phase), norm = sqrt(1+5*v*v);
        zfft2d_sample s = surface[i];
        assert(fabs(s.height-u) < 1e-10);
        assert(fabs(s.slope_x+v) < 1e-11);
        assert(fabs(s.slope_z+2*v) < 1e-11);
        assert(fabs(s.dx-v/k) < 1e-11);
        assert(fabs(s.dz-2*v/k) < 1e-11);
        assert(fabs(s.nx-v/norm) < 1e-11);
        assert(fabs(s.ny-1/norm) < 1e-11);
        assert(fabs(s.nz-2*v/norm) < 1e-11);
        assert(fabs(s.jacobian-(1-k*u)) < 1e-11);
        assert(fabs(s.foam-fmin(1,fmax(0,k*u-1))) < 1e-11);
    }
}

static uint64_t ocean(uint64_t seed)
{
    enum { n = 64 };
    zfft2d_sea sea = {100,9.81,8,-3,0.00001};
    assert(zfft2d_phillips(a,cap,n,sea,seed));
    assert(a[0].re == 0 && a[0].im == 0);
    assert(zfft2d_evolve(a,b,cap,n,sea.patch,sea.gravity,4.5));
    for (size_t i = 0; i < cap; ++i) {
        size_t j = (n-i%n)%n+n*((n-i/n)%n);
        assert(b[i].re == b[j].re && b[i].im == -b[j].im);
        double k = tau*hypot(fmin(i%n,n-i%n),fmin(i/n,n-i/n))/sea.patch;
        double p = 4.5*sqrt(sea.gravity*k);
        double re = (a[i].re+a[j].re)*cos(p)-(a[i].im+a[j].im)*sin(p);
        double im = (a[i].re-a[j].re)*sin(p)+(a[i].im-a[j].im)*cos(p);
        assert(hypot(b[i].re-re,b[i].im-im) < 1e-10);
    }
    assert(zfft2d_surface(b,c,surface,cap,n,sea.patch,-1.2));
    assert(zfft2d_fft2(b,cap,n,true));
    for (size_t i = 0; i < cap; ++i) {
        assert(fabs(b[i].im) < 1e-12);
        assert(b[i].re == surface[i].height);
    }
    uint64_t hash;
    assert(zfft2d_digest(surface,cap,n,&hash));
    return hash;
}

static void guards(void)
{
    assert(!zfft2d_fft(a,cap,7,false));
    assert(!zfft2d_fft(a,cap,0,false));
    assert(!zfft2d_fft(NULL,cap,8,false));
    assert(!zfft2d_fft(a,7,8,false));
    assert(!zfft2d_fft2(a,SIZE_MAX,SIZE_MAX,false));
    assert(!zfft2d_fft2(a,63,8,false));
    assert(!zfft2d_fft2(a,cap,6,false));
    assert(!zfft2d_convolve(a,a+1,64,8));
    a[0].re = NAN;
    assert(!zfft2d_fft2(a,cap,8,false));
    a[0].re = DBL_MAX;
    assert(!zfft2d_convolve(a,b,cap,8));
}

static void sea_guards(void)
{
    zfft2d_sea sea = {10,9.81,0,0,1};
    assert(!zfft2d_phillips(a,cap,8,sea,1));
    sea.wind_x = 1;
    sea.patch = 0;
    assert(!zfft2d_phillips(a,cap,8,sea,1));
    memset(a,0,sizeof a);
    assert(!zfft2d_evolve(a,a,cap,8,1,1,0));
    assert(!zfft2d_evolve(a,b,cap,8,1,1,NAN));
    assert(!zfft2d_evolve(a,b,cap,8,DBL_MIN,1,0));
    assert(!zfft2d_surface(a,a,surface,cap,8,1,1));
    assert(!zfft2d_surface(a,b,NULL,cap,8,1,1));
    assert(!zfft2d_surface(a,b,surface,63,8,1,1));
    a[1].re = 1;
    assert(!zfft2d_surface(a,b,surface,cap,8,1,1));
    uint64_t hash;
    surface[0].foam = NAN;
    assert(!zfft2d_digest(surface,cap,8,&hash));
}

int main(void)
{
    size_t sizes[] = {8,16,64};
    for (size_t i = 0; i < 3; ++i) {
        transforms(sizes[i],false);
        transforms(sizes[i],true);
    }
    convolution();
    traveling(0);
    traveling(2.75);
    guards();
    sea_guards();
    uint64_t hash = ocean(42);
    assert(hash == ocean(42));
    assert(hash != ocean(43));
    printf("%016" PRIx64 "\n",hash);
    return 0;
}
