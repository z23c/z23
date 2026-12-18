/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfft2d/zfft2d.h"
#include <math.h>
#include <string.h>

typedef zfft2d_complex pair;
static const double tau = 6.28318530717958647693;

static bool shape(size_t cap, size_t n)
{
    return n && n <= ZFFT2D_MAX && !(n & (n - 1)) && cap >= n * n;
}

static bool separate(const void *a, size_t bytes, const void *b, size_t other)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && (x < y ? y - x >= bytes : x - y >= other);
}

static bool valid(const pair *a, size_t count)
{
    if (!a) return false;
    for (size_t i = 0; i < count; ++i)
        if (!(fabs(a[i].re) <= 1e110 && fabs(a[i].im) <= 1e110)) return false;
    return true;
}

static pair mul(pair a, pair b)
{
    return (pair){a.re*b.re - a.im*b.im, a.im*b.re + a.re*b.im};
}

static void transform(pair *a, size_t n, size_t step, bool inverse)
{
    for (size_t i = 1, j = 0; i < n; ++i) {
        size_t bit = n >> 1;
        while (j & bit) {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if (i < j) {
            pair tmp = a[i*step];
            a[i*step] = a[j*step];
            a[j*step] = tmp;
        }
    }
    for (size_t width = 2; width <= n; width *= 2) {
        size_t half = width/2;
        for (size_t k = 0; k < half; ++k) {
            double angle = (inverse ? tau : -tau) * k / width;
            pair w = {cos(angle), sin(angle)};
            if (k && 2*k == half) w.re = 0;
            for (size_t j = k; j < n; j += width) {
                pair u = a[j*step], v = mul(w, a[(j+half)*step]);
                a[j*step] = (pair){u.re+v.re, u.im+v.im};
                a[(j+half)*step] = (pair){u.re-v.re, u.im-v.im};
            }
        }
    }
    if (inverse)
        for (size_t i = 0; i < n; ++i) {
            a[i*step].re /= n;
            a[i*step].im /= n;
        }
}

static void grid(pair *a, size_t n, bool inverse)
{
    for (size_t i = 0; i < n; ++i) transform(a+i*n, n, 1, inverse);
    for (size_t i = 0; i < n; ++i) transform(a+i, n, n, inverse);
}

bool zfft2d_fft(pair *a, size_t cap, size_t n, bool inverse)
{
    if (!n || n > ZFFT2D_MAX || (n & (n-1)) || cap < n || !valid(a,n)) return false;
    transform(a,n,1,inverse);
    return true;
}

bool zfft2d_fft2(pair *a, size_t cap, size_t n, bool inverse)
{
    if (!shape(cap,n) || !valid(a,n*n)) return false;
    grid(a,n,inverse);
    return true;
}

bool zfft2d_convolve(pair *a, pair *b, size_t cap, size_t n)
{
    if (!shape(cap,n) || !separate(a,n*n*sizeof *a,b,n*n*sizeof *b) ||
        !valid(a,n*n) || !valid(b,n*n)) return false;
    grid(a,n,false);
    grid(b,n,false);
    for (size_t i = 0; i < n*n; ++i) a[i] = mul(a[i],b[i]);
    grid(a,n,true);
    return true;
}

static bool scale_ok(double x)
{
    return x >= 1e-12 && x <= 1e12;
}

static double wave(size_t i, size_t n, double patch)
{
    return tau * (i <= n/2 ? (double)i : -(double)(n-i)) / patch;
}

static size_t mirror(size_t i, size_t n)
{
    return (n-i%n)%n + n*((n-i/n)%n);
}

static double uniform(uint64_t *state)
{
    *state = *state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return ((*state >> 12) + 0.5) * 0x1p-52;
}

bool zfft2d_phillips(pair *h0, size_t cap, size_t n, zfft2d_sea s, uint64_t seed)
{
    if (!h0 || !shape(cap,n) || !scale_ok(s.patch) || !scale_ok(s.gravity) ||
        !scale_ok(s.amplitude) || !(fabs(s.wind_x) <= 1e12) ||
        !(fabs(s.wind_z) <= 1e12)) return false;
    double speed = hypot(s.wind_x,s.wind_z);
    if (!scale_ok(speed)) return false;
    double length = speed*speed/s.gravity;
    h0[0] = (pair){0,0};
    for (size_t i = 1; i < n*n; ++i) {
        double x = wave(i%n,n,s.patch), z = wave(i/n,n,s.patch);
        double k2 = x*x + z*z;
        double dir = (x*s.wind_x + z*s.wind_z)/(sqrt(k2)*speed);
        double power = s.amplitude * exp(-1/(k2*length*length))*dir*dir/(k2*k2);
        double radius = n*n * sqrt(-power*log(uniform(&seed)));
        double angle = tau*uniform(&seed);
        h0[i] = (pair){radius*cos(angle),radius*sin(angle)};
    }
    return true;
}

bool zfft2d_evolve(const pair *h0, pair *h, size_t cap, size_t n,
                   double patch, double gravity, double time)
{
    if (!shape(cap,n) || !scale_ok(patch) || !scale_ok(gravity) ||
        !(fabs(time) <= 1e12) || !separate(h0,n*n*sizeof *h0,h,n*n*sizeof *h) ||
        !valid(h0,n*n)) return false;
    for (size_t i = 0; i < n*n; ++i) {
        size_t j = mirror(i,n);
        if (j < i) continue;
        double k = hypot(wave(i%n,n,patch),wave(i/n,n,patch));
        double angle = time*sqrt(gravity*k);
        pair phase = {cos(angle),sin(angle)};
        pair a = mul(h0[i],phase), b = mul(h0[j],phase);
        h[i] = (pair){a.re+b.re,a.im-b.im};
        h[j] = (pair){h[i].re,-h[i].im};
    }
    return true;
}

static bool hermitian(const pair *h, size_t n)
{
    if (!valid(h,n*n)) return false;
    for (size_t i = 0; i < n*n; ++i) {
        pair b = h[mirror(i,n)];
        if (h[i].re != b.re || h[i].im != -b.im) return false;
    }
    return true;
}

enum field { HEIGHT, DX, DZ, SX, SZ, DXX, DXZ, DZZ, FIELDS };

static pair component(pair h, size_t i, size_t n, double patch, enum field f)
{
    double x = wave(i%n,n,patch), z = wave(i/n,n,patch);
    double inv = i ? 1/hypot(x,z) : 0;
    /* Odd multipliers vanish on their self-paired Nyquist axis. */
    if (i%n == n/2) x = 0;
    if (i/n == n/2) z = 0;
    switch (f) {
    case DX: return mul(h,(pair){0,-x*inv});
    case DZ: return mul(h,(pair){0,-z*inv});
    case SX: return mul(h,(pair){0,x});
    case SZ: return mul(h,(pair){0,z});
    case DXX: return mul(h,(pair){x*x*inv,0});
    case DXZ: return mul(h,(pair){x*z*inv,0});
    case DZZ: return mul(h,(pair){z*z*inv,0});
    default: return h;
    }
}

static void write_field(zfft2d_sample *s, enum field f, double v)
{
    switch (f) {
    case HEIGHT: s->height = v; break;
    case DX: s->dx = v; break;
    case DZ: s->dz = v; break;
    case SX: s->slope_x = v; break;
    case SZ: s->slope_z = v; break;
    case DXX: s->dxx = v; break;
    case DXZ: s->dxz = v; break;
    case DZZ: s->dzz = v; break;
    default: break;
    }
}

static void finish(zfft2d_sample *s, double chop)
{
    double cross = chop*s->dxz;
    s->jacobian = (1+chop*s->dxx)*(1+chop*s->dzz) - cross*cross;
    s->foam = fmin(1,fmax(0,-s->jacobian));
    s->ny = 1/hypot(1,hypot(s->slope_x,s->slope_z));
    s->nx = -s->slope_x*s->ny;
    s->nz = -s->slope_z*s->ny;
}

bool zfft2d_surface(const pair *h, pair *work, zfft2d_sample *out, size_t cap,
                    size_t n, double patch, double chop)
{
    if (!shape(cap,n) || !scale_ok(patch) || !(fabs(chop) <= 1e6)) return false;
    size_t bytes = n*n*sizeof *work, samples = n*n*sizeof *out;
    if (!separate(h,bytes,work,bytes) || !separate(h,bytes,out,samples) ||
        !separate(work,bytes,out,samples) || !hermitian(h,n)) return false;
    for (enum field f = HEIGHT; f < FIELDS; ++f) {
        for (size_t i = 0; i < n*n; ++i) work[i] = component(h[i],i,n,patch,f);
        grid(work,n,true);
        for (size_t i = 0; i < n*n; ++i) write_field(out+i,f,work[i].re);
    }
    for (size_t i = 0; i < n*n; ++i) finish(out+i,chop);
    return true;
}

bool zfft2d_digest(const zfft2d_sample *out, size_t cap, size_t n, uint64_t *digest)
{
    if (!shape(cap,n) || !separate(out,n*n*sizeof *out,digest,sizeof *digest)) return false;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n*n; ++i) {
        const zfft2d_sample *s = out+i;
        double v[] = {s->height,s->dx,s->dz,s->slope_x,s->slope_z,s->dxx,s->dxz,
                      s->dzz,s->jacobian,s->foam,s->nx,s->ny,s->nz};
        for (size_t j = 0; j < sizeof v/sizeof *v; ++j) {
            if (!isfinite(v[j])) return false;
            uint64_t word;
            static_assert(sizeof word == sizeof(double));
            double value = v[j] == 0 ? 0 : v[j];
            memcpy(&word,&value,sizeof word);
            for (unsigned k = 0; k < 8; ++k) {
                hash = (hash ^ (uint8_t)word)*UINT64_C(1099511628211);
                word >>= 8;
            }
        }
    }
    *digest = hash;
    return true;
}
