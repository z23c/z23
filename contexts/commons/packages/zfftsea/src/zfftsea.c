/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zfftsea/zfftsea.h"
#include <math.h>

#define TAU 6.28318530717958647693

static bool grid(size_t n, size_t count)
{
    return n >= 2 && !(n & (n-1)) && n <= SIZE_MAX / sizeof(sea_point) / n
        && n*n <= count;
}

static bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!a || !b || na > UINTPTR_MAX-x || nb > UINTPTR_MAX-y) return false;
    return x < y ? y-x >= na : x-y >= nb;
}

static sea_complex mul(sea_complex a, sea_complex b)
{
    return (sea_complex){a.re*b.re-a.im*b.im, a.re*b.im+a.im*b.re};
}

static void transform(sea_complex *v, size_t n, size_t stride, double sign)
{
    for (size_t i=1, j=0; i<n; ++i) {
        size_t bit = n/2;
        while (j & bit) {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if (i < j) {
            sea_complex t = v[i*stride];
            v[i*stride] = v[j*stride];
            v[j*stride] = t;
        }
    }
    for (size_t h=1; h<n; h*=2) {
        for (size_t j=0; j<h; ++j) {
            double phase = sign * (TAU/2) * (double)j / (double)h;
            sea_complex w = {cos(phase), sin(phase)};
            for (size_t i=j; i<n; i+=2*h) {
                sea_complex a = v[i*stride], b = mul(w,v[(i+h)*stride]);
                v[i*stride] = (sea_complex){a.re+b.re,a.im+b.im};
                v[(i+h)*stride] = (sea_complex){a.re-b.re,a.im-b.im};
            }
        }
    }
}

bool sea_fft(sea_complex *v, size_t count, size_t n, bool inverse)
{
    if (!v || !grid(n,count)) return false;
    for (size_t i=0; i<n*n; ++i)
        if (!isfinite(v[i].re) || !isfinite(v[i].im)) return false;
    double sign = inverse ? 1 : -1;
    for (size_t i=0; i<n; ++i) transform(v+i*n,n,1,sign);
    for (size_t i=0; i<n; ++i) transform(v+i,n,n,sign);
    for (size_t i=0; i<n*n; ++i) {
        if (inverse) {
            v[i].re /= (double)(n*n);
            v[i].im /= (double)(n*n);
        }
        if (!isfinite(v[i].re) || !isfinite(v[i].im)) return false;
    }
    return true;
}

double sea_omega(double gravity, double k)
{
    if (!(gravity > 0) || !(k >= 0) || !isfinite(gravity) || !isfinite(k)) return NAN;
    return sqrt(gravity)*sqrt(k);
}

static double spectrum(sea_config c, double k, double omega, double dir)
{
    double g = c.gravity, u = c.wind_speed;
    if (c.model == SEA_PHILLIPS) {
        double r = g/(u*u*k);
        return c.scale * dir*dir * exp(-r*r) / (k*k*k*k);
    }
    double peak = 0.877*g/u;
    double sigma = omega <= peak ? 0.07 : 0.09;
    double d = (omega-peak)/(sigma*peak);
    double bump = pow(3.3,exp(-0.5*d*d));
    double s = 0.0081*g*g * exp(-1.25*pow(peak/omega,4)) * bump / pow(omega,5);
    /* Convert angular frequency and direction to Cartesian wavenumbers. */
    return c.scale*s*(4/TAU)*dir*dir*omega/(2*k*k);
}

static double phase(uint64_t seed, size_t i)
{
    uint64_t z = seed + UINT64_C(0x9e3779b97f4a7c15)*(i+1);
    z = (z^(z>>30))*UINT64_C(0xbf58476d1ce4e5b9);
    z = (z^(z>>27))*UINT64_C(0x94d049bb133111eb);
    return TAU*(double)((z^(z>>31))>>11)*0x1p-53;
}

enum { Z, X, Y, VZ, VX, VY, ZX, ZY, XX, XY, YY };

static sea_complex imaginary(sea_complex z, double factor)
{
    return (sea_complex){-factor*z.im, factor*z.re};
}

static void mode(sea_config c, double time, sea_complex *v, size_t i, size_t j)
{
    size_t n=c.n, x=i%n, y=i/n;
    double dk = TAU/c.length;
    double a = dk*((double)x - (x>n/2 ? (double)n : 0));
    double b = dk*((double)y - (y>n/2 ? (double)n : 0));
    double k = hypot(a,b), w = sea_omega(c.gravity,k);
    double dir = (a*cos(c.heading)+b*sin(c.heading))/k;
    double speed = dir < 0 ? w : -w;
    double theta = phase(c.seed,i) + speed*time;
    double energy = spectrum(c,k,w,dir);
    if (c.model == SEA_JONSWAP) energy *= 0.5;
    double amp = sqrt(energy)*dk*(double)(n*n);
    sea_complex z = {amp*cos(theta), amp*sin(theta)};
    sea_complex dz = imaginary(z,speed);
    sea_complex dx = imaginary(z,c.chop*a/k), dy = imaginary(z,c.chop*b/k);
    sea_complex m[SEA_PLANES] = {
        z, dx, dy, dz, imaginary(dx,speed), imaginary(dy,speed),
        imaginary(z,a), imaginary(z,b), imaginary(dx,a), imaginary(dx,b), imaginary(dy,b)
    };
    for (size_t p=0; p<SEA_PLANES; ++p) {
        v[p*n*n+i] = m[p];
        v[p*n*n+j] = (sea_complex){m[p].re,-m[p].im};
    }
}

static bool surface(const sea_complex *v, size_t stride, double limit, sea_point *out)
{
    double f[SEA_PLANES];
    for (size_t p=0; p<SEA_PLANES; ++p) f[p]=v[p*stride].re;
    double a=1+f[XX], b=f[XY], d=1+f[YY];
    double j=a*d-b*b, x=b*f[ZY]-d*f[ZX], y=b*f[ZX]-a*f[ZY];
    double norm=hypot(hypot(x,y),j);
    if (!isfinite(norm) || norm==0) return false;
    *out=(sea_point){{f[X],f[Y],f[Z]}, {f[VX],f[VY],f[VZ]},
                     {x/norm,y/norm,j/norm}, j, j<=limit};
    return true;
}

static bool valid(sea_config c)
{
    double params[]={c.length,c.gravity,c.wind_speed,c.heading,c.scale,c.chop,c.foam_limit};
    for (size_t i=0;i<sizeof params/sizeof *params;++i)
        if (!isfinite(params[i])) return false;
    return c.length>0 && c.gravity>0 && c.wind_speed>0 && c.scale>=0 &&
           (c.model==SEA_PHILLIPS || c.model==SEA_JONSWAP);
}

static bool frame_ready(sea_config c, double time, sea_buffers b)
{
    size_t n=c.n;
    if (!valid(c) || !isfinite(time) || !grid(n,b.count)) return false;
    size_t len=n*n;
    if (len>SIZE_MAX/sizeof(sea_complex)/SEA_PLANES || b.capacity/SEA_PLANES<len)
        return false;
    if (!separate(b.points,len*sizeof *b.points,b.scratch,len*SEA_PLANES*sizeof *b.scratch))
        return false;
    return true;
}

bool sea_frame(sea_config c, double time, sea_buffers b)
{
    if (!frame_ready(c,time,b)) return false;
    size_t n=c.n, len=n*n;
    for (size_t i=0;i<len;++i) {
        size_t x=i%n, y=i/n, j=((n-y)%n)*n+(n-x)%n;
        if (!i || x==n/2 || y==n/2) {
            for (size_t p=0;p<SEA_PLANES;++p) b.scratch[p*len+i]=(sea_complex){0};
        } else if (i<j) mode(c,time,b.scratch,i,j);
    }
    for (size_t p=0;p<SEA_PLANES;++p)
        if (!sea_fft(b.scratch+p*len,len,n,true)) return false;
    for (size_t i=0;i<len;++i)
        if (!surface(b.scratch+i,len,c.foam_limit,b.points+i)) return false;
    return true;
}

static double wrap(double x, double length, size_t n)
{
    double t=fmod(x,length)/length;
    return (t-floor(t))*(double)n;
}

static sea_vec blend(sea_vec a, sea_vec b, double t)
{
    return (sea_vec){a.x*(1-t)+b.x*t,a.y*(1-t)+b.y*t,a.z*(1-t)+b.z*t};
}

static sea_point mix(sea_point a, sea_point b, double t)
{
    return (sea_point){blend(a.displacement,b.displacement,t),blend(a.velocity,b.velocity,t),
        blend(a.normal,b.normal,t),a.jacobian*(1-t)+b.jacobian*t,t<0.5?a.foam:b.foam};
}

static bool finite_vec(sea_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

bool sea_sample(const sea_point *p, size_t count, size_t n, double length,
                double x, double y, sea_point *out)
{
    if (!grid(n,count) || !(length>0) || !isfinite(length) ||
        !isfinite(x) || !isfinite(y)) return false;
    if (!separate(p,n*n*sizeof *p,out,sizeof *out)) return false;
    double u=wrap(x,length,n), v=wrap(y,length,n);
    size_t i=(size_t)u%n, j=(size_t)v%n, k=(i+1)%n, l=(j+1)%n;
    sea_point a=mix(p[j*n+i],p[j*n+k],u-floor(u));
    sea_point b=mix(p[l*n+i],p[l*n+k],u-floor(u));
    sea_point s=mix(a,b,v-floor(v));
    if (!finite_vec(s.displacement) || !finite_vec(s.velocity) ||
        !finite_vec(s.normal) || !isfinite(s.jacobian)) return false;
    *out=s;
    return true;
}
